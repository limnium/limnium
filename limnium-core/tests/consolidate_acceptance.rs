//! Deterministic synthetic two-Mac consolidation acceptance test (#28).
//!
//! Replays the flagship scenario on a generated corpus:
//! * Machine A (older snapshot) with Documents/Tax + Desktop + families;
//! * Machine B recovered as a flat dump with recovery-generated names,
//!   untrusted mtimes, exact duplicates and near-duplicate variants;
//! * today's iCloud copy (exact copies + newer files).
//!
//! Asserts the issue's acceptance criteria:
//! 1. exact duplicates collapse to one identity;
//! 2. near-duplicate clusters recover >= 95% of the true variants;
//! 3. recovered files with an oracle match regain their original path;
//! 4. zero data loss at every step;
//! 5. analyze/reconstruct (the dry-run phases) materialize nothing outside
//!    the vault.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use limnium_core::{
    analyze, merge, reconstruct, AnalyzeReport, MergePolicy, MergeReport, Provenance,
    SnapshotOptions, Vault,
};

const FAMILIES: usize = 12;
const BASE_LEN: usize = 280_000;
const CHUNK_AVG: u32 = 48_000;
const MTIME_MAC_A: u64 = 1_654_041_600; // 2022-06-01
const MTIME_ICLOUD: u64 = 1_768_435_200; // 2026-01-15
const MTIME_RECOVERED: u64 = 964_224_000; // 2000-07-21 (untrusted)

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-consolidate-{}-{name}-{n}",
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
    // Scramble the seed first so different seeds sit at unrelated
    // points of the state space (no overlapping byte streams).
    let mut state = mix(seed ^ 0xD1B5_4A32_D192_ED03);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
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

fn variant_of(base: &[u8], offset: usize, len: usize, seed: u64) -> Vec<u8> {
    let mut out = base.to_vec();
    let patch = doc_bytes(seed, len);
    out[offset..offset + len].copy_from_slice(&patch);
    out
}

fn snapshot_dir_contents(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(dir).expect("read_dir") {
            let entry = entry.expect("entry");
            let path = entry.path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let rel = path
                    .strip_prefix(root)
                    .expect("strip prefix")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&path).expect("read file"));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// Type-tagged inventory of every entry under `root` (path -> dir?, size).
fn tree_inventory(root: &Path) -> BTreeMap<PathBuf, (bool, u64)> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, (bool, u64)>) {
        for entry in fs::read_dir(dir).expect("read_dir") {
            let entry = entry.expect("entry");
            let path = entry.path();
            let rel = path.strip_prefix(root).expect("strip prefix").to_path_buf();
            let meta = fs::metadata(&path).expect("metadata");
            if meta.is_dir() {
                out.insert(rel, (true, 0));
                walk(root, &path, out);
            } else {
                out.insert(rel, (false, meta.len()));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

struct Fixture {
    mac_a: PathBuf,
    recovered: PathBuf,
    icloud: PathBuf,
    tax_path: String,
    photo_path: String,
    /// Files on disk per source dir, keyed by snapshot-relative path.
    contents: [BTreeMap<String, Vec<u8>>; 3],
    /// Exact-duplicate content -> all `(seq, path)` occurrences.
    exact_expected: BTreeMap<Vec<u8>, BTreeSet<(u64, String)>>,
    /// Family base path and its recovered variant filenames.
    families: Vec<(String, Vec<String>)>,
    /// Recovered filename -> (original path, exact match?).
    recovered_to_original: BTreeMap<String, (String, bool)>,
    recovered_unmatched: String,
    /// Every path that belongs to some family (for cluster-purity checks).
    family_paths: BTreeMap<String, usize>,
}

type ExactMap = BTreeMap<Vec<u8>, BTreeSet<(u64, String)>>;

fn build_shared_docs(
    mac_a: &Path,
    recovered: &Path,
    icloud: &Path,
    exact_expected: &mut ExactMap,
    recovered_to_original: &mut BTreeMap<String, (String, bool)>,
) -> (String, String) {
    let tax = doc_bytes(11_001, 360_000);
    let photo = doc_bytes(11_002, 240_000);
    let tax_path = "Documents/Tax/2022-return.pdf".to_string();
    let photo_path = "Desktop/photo.jpg".to_string();
    let rec_tax = "f012345.pdf".to_string();
    let rec_photo = "f900000.jpg".to_string();

    write_with_mtime(&mac_a.join(&tax_path), &tax, MTIME_MAC_A);
    write_with_mtime(&mac_a.join(&photo_path), &photo, MTIME_MAC_A);
    write_with_mtime(&recovered.join(&rec_tax), &tax, MTIME_RECOVERED + 1);
    write_with_mtime(&recovered.join(&rec_photo), &photo, MTIME_RECOVERED + 2);
    write_with_mtime(&icloud.join(&tax_path), &tax, MTIME_ICLOUD);

    exact_expected.entry(tax.clone()).or_default().extend([
        (1, tax_path.clone()),
        (2, rec_tax.clone()),
        (3, tax_path.clone()),
    ]);
    exact_expected
        .entry(photo.clone())
        .or_default()
        .extend([(1, photo_path.clone()), (2, rec_photo.clone())]);
    recovered_to_original.insert(rec_tax, (tax_path.clone(), true));
    recovered_to_original.insert(rec_photo, (photo_path.clone(), true));
    (tax_path, photo_path)
}

fn build_families(
    mac_a: &Path,
    recovered: &Path,
    icloud: &Path,
    exact_expected: &mut ExactMap,
    recovered_to_original: &mut BTreeMap<String, (String, bool)>,
    family_paths: &mut BTreeMap<String, usize>,
) -> Vec<(String, Vec<String>)> {
    let mut families = Vec::new();
    for i in 0..FAMILIES {
        let base = doc_bytes(20_000 + i as u64, BASE_LEN);
        let base_path = format!("Documents/Families/doc-{i:02}.bin");
        let v1_name = format!("f{:06}_v1.bin", 10_000 + i);
        let v2_name = format!("f{:06}_v2.bin", 10_000 + i);
        let v1 = variant_of(&base, BASE_LEN / 4, 1024, 30_000 + i as u64);
        let v2 = variant_of(&base, (3 * BASE_LEN) / 4, 2048, 40_000 + i as u64);

        write_with_mtime(&mac_a.join(&base_path), &base, MTIME_MAC_A + i as u64);
        write_with_mtime(&icloud.join(&base_path), &base, MTIME_ICLOUD + i as u64);
        write_with_mtime(
            &recovered.join(&v1_name),
            &v1,
            MTIME_RECOVERED + 10 + (i as u64) * 2,
        );
        write_with_mtime(
            &recovered.join(&v2_name),
            &v2,
            MTIME_RECOVERED + 11 + (i as u64) * 2,
        );

        exact_expected
            .entry(base.clone())
            .or_default()
            .extend([(1, base_path.clone()), (3, base_path.clone())]);
        recovered_to_original.insert(v1_name.clone(), (base_path.clone(), false));
        recovered_to_original.insert(v2_name.clone(), (base_path.clone(), false));
        let variants = vec![v1_name, v2_name];
        for variant in &variants {
            family_paths.insert(variant.clone(), i);
        }
        family_paths.insert(base_path.clone(), i);
        families.push((base_path, variants));
    }
    families
}

fn build_uniques(mac_a: &Path, recovered: &Path, icloud: &Path, rec_unmatched: &str) {
    // Unique files across sources (must not collapse or cluster).
    write_with_mtime(
        &mac_a.join("Documents/unique-macA.bin"),
        &doc_bytes(50_001, 180_000),
        MTIME_MAC_A,
    );
    write_with_mtime(
        &recovered.join(rec_unmatched),
        &doc_bytes(50_002, 120_000),
        MTIME_RECOVERED + 90,
    );
    write_with_mtime(
        &icloud.join("Documents/unique-icloud.bin"),
        &doc_bytes(50_003, 150_000),
        MTIME_ICLOUD,
    );
    // Same path, different (small/inline) content across A and iCloud.
    write_with_mtime(
        &mac_a.join("Desktop/notes.txt"),
        b"old notes from macA\n",
        MTIME_MAC_A,
    );
    write_with_mtime(
        &icloud.join("Desktop/notes.txt"),
        b"new notes from icloud\n",
        MTIME_ICLOUD,
    );
}

fn build_corpus(work: &Path) -> Fixture {
    let mac_a = work.join("macA");
    let recovered = work.join("macB-recovered");
    let icloud = work.join("icloud-now");
    for dir in [&mac_a, &recovered, &icloud] {
        fs::create_dir_all(dir).expect("source dir");
    }
    let mut exact_expected: ExactMap = BTreeMap::new();
    let mut recovered_to_original = BTreeMap::new();
    let (tax_path, photo_path) = build_shared_docs(
        &mac_a,
        &recovered,
        &icloud,
        &mut exact_expected,
        &mut recovered_to_original,
    );
    let mut family_paths = BTreeMap::new();
    let families = build_families(
        &mac_a,
        &recovered,
        &icloud,
        &mut exact_expected,
        &mut recovered_to_original,
        &mut family_paths,
    );
    let rec_unmatched = "f999999.tmp".to_string();
    build_uniques(&mac_a, &recovered, &icloud, &rec_unmatched);

    let contents = [
        snapshot_dir_contents(&mac_a),
        snapshot_dir_contents(&recovered),
        snapshot_dir_contents(&icloud),
    ];
    Fixture {
        mac_a,
        recovered,
        icloud,
        tax_path,
        photo_path,
        contents,
        exact_expected,
        families,
        recovered_to_original,
        recovered_unmatched: rec_unmatched,
        family_paths,
    }
}

fn assert_vault_intact(
    vault: &mut Vault,
    work: &Path,
    contents: &[BTreeMap<String, Vec<u8>>],
    suffix: &str,
) {
    let outcome = vault.verify(None, None).expect("verify");
    assert!(
        outcome.failed.is_empty(),
        "verify reported failures: {:?}",
        outcome.failed
    );
    for (idx, expected) in contents.iter().enumerate() {
        let seq = (idx + 1) as u64;
        let dest = work.join(format!("check-{suffix}-{seq}"));
        let _ = fs::remove_dir_all(&dest);
        vault.restore(seq, None, &dest, true).expect("restore");
        let actual = snapshot_dir_contents(&dest);
        assert_eq!(
            actual, *expected,
            "snapshot {seq} must restore every source byte (zero data loss)"
        );
    }
}

fn assert_analysis_acceptance(report: &AnalyzeReport, fixture: &Fixture) {
    assert_eq!(report.snapshots_scanned, 3);
    // Exact duplicates collapse to one identity: one exact group per
    // content with >= 2 copies, with exactly the expected members.
    for (content, expected_members) in &fixture.exact_expected {
        let matching: Vec<_> = report
            .exact_groups
            .iter()
            .filter(|g| {
                g.members.len() == expected_members.len()
                    && g.members
                        .iter()
                        .all(|m| expected_members.contains(&(m.seq, m.path.clone())))
            })
            .collect();
        assert_eq!(
            matching.len(),
            1,
            "content of {} bytes must collapse into exactly one exact group; \
             expected members {expected_members:?}, got {:?}",
            content.len(),
            report.exact_groups
        );
    }
    let total_exact_members: usize = report.exact_groups.iter().map(|g| g.members.len()).sum();
    let expected_exact_members: usize = fixture.exact_expected.values().map(BTreeSet::len).sum();
    assert_eq!(
        total_exact_members, expected_exact_members,
        "no unexpected exact groups: {:?}",
        report.exact_groups
    );

    // Near-duplicate clusters recover >= 95% of the true variants and
    // stay pure (a cluster never mixes families or unique files).
    let mut recovered_variants = 0usize;
    let mut total_variants = 0usize;
    for (base_path, variants) in &fixture.families {
        for variant in variants {
            total_variants += 1;
            let in_cluster = report.near_clusters.iter().any(|cluster| {
                cluster.members.iter().any(|m| m.path == *variant)
                    && cluster.members.iter().any(|m| m.path == *base_path)
            });
            if in_cluster {
                recovered_variants += 1;
            }
        }
    }
    assert!(
        recovered_variants * 100 >= 95 * total_variants,
        "near-dup cluster recall must be >= 95%: {recovered_variants}/{total_variants} variants recovered"
    );
    for cluster in &report.near_clusters {
        let family = cluster.members.iter().map(|m| {
            fixture
                .family_paths
                .get(&m.path)
                .copied()
                .unwrap_or(usize::MAX)
        });
        let first = family.clone().next().unwrap_or(usize::MAX);
        assert!(
            first != usize::MAX && family.clone().all(|f| f == first),
            "near cluster mixes families/unique files: {:?}",
            cluster.members
        );
        assert!(
            cluster.members.len() >= 2 && cluster.min_jaccard >= 0.25,
            "near cluster must meet the threshold: {cluster:?}"
        );
    }
}

fn assert_reconstruct_acceptance(
    plan: &limnium_core::ReconstructPlan,
    fixture: &Fixture,
    recovered_seq: u64,
) {
    assert_eq!(plan.recovered_seq, recovered_seq);
    assert_eq!(
        plan.matched_exact + plan.matched_near + plan.unmatched,
        fixture.contents[1].len(),
        "every recovered file must be accounted for in the plan"
    );
    for (recovered_path, (original_path, exact)) in &fixture.recovered_to_original {
        let entry = plan
            .entries
            .iter()
            .find(|e| e.recovered_path == *recovered_path)
            .unwrap_or_else(|| panic!("missing reconstruct entry for {recovered_path}"));
        assert_eq!(
            entry.target_path, *original_path,
            "recovered {recovered_path} must regain its original path"
        );
        assert_eq!(
            entry.provenance,
            if *exact {
                Provenance::Known
            } else {
                Provenance::Inferred
            },
            "provenance for {recovered_path}"
        );
        assert!(
            entry.oracle_seq.is_some(),
            "oracle seq for {recovered_path}"
        );
        assert!(
            entry.timeline_ms.is_some(),
            "provenance timeline for {recovered_path}"
        );
        assert!(
            entry.jaccard.is_some_and(|j| j >= 0.25),
            "jaccard evidence for {recovered_path}: {:?}",
            entry.jaccard
        );
    }
    let unmatched = plan
        .entries
        .iter()
        .find(|e| e.recovered_path == fixture.recovered_unmatched)
        .expect("unmatched entry");
    assert_eq!(unmatched.provenance, Provenance::Untrusted);
    assert_eq!(
        unmatched.target_path,
        format!("_unmatched/{}", fixture.recovered_unmatched)
    );
    let expected_near = fixture
        .recovered_to_original
        .values()
        .filter(|(_, exact)| !*exact)
        .count();
    assert!(
        plan.matched_near * 100 >= 95 * expected_near,
        "near reconstruct recall: matched_near={} of {expected_near} true variants",
        plan.matched_near
    );
}

fn assert_losers_restorable(
    vault: &mut Vault,
    work: &Path,
    report: &MergeReport,
    contents: &[BTreeMap<String, Vec<u8>>],
) {
    let mut restored = 0usize;
    for (decision_idx, decision) in report.decisions.iter().enumerate() {
        for (loser_idx, loser) in decision.losers.iter().enumerate() {
            let expected = contents[(loser.seq - 1) as usize]
                .get(&loser.path)
                .unwrap_or_else(|| panic!("loser {} not in source map", loser.path));
            let dest = work.join(format!("loser-{decision_idx}-{loser_idx}"));
            let _ = fs::remove_dir_all(&dest);
            vault
                .restore(loser.seq, Some(&loser.path), &dest, true)
                .expect("restore loser");
            let file_name = Path::new(&loser.path).file_name().expect("loser file name");
            let read = fs::read(dest.join(file_name)).expect("read restored loser");
            assert_eq!(
                read, *expected,
                "loser {}@{} must stay recoverable in the vault",
                loser.path, loser.seq
            );
            let _ = fs::remove_dir_all(&dest);
            restored += 1;
        }
    }
    assert!(restored >= 1, "merge report must record losers");
}

fn assert_merge_acceptance(
    vault: &mut Vault,
    work: &Path,
    report: &MergeReport,
    fixture: &Fixture,
) {
    let staged = work.join("staged");
    assert!(staged.join(".limnium-merge-report.json").is_file());
    let parsed: MergeReport = serde_json::from_str(
        &fs::read_to_string(staged.join(".limnium-merge-report.json")).expect("report file"),
    )
    .expect("merge report JSON");
    assert_eq!(
        parsed, *report,
        "written decision report equals returned report"
    );
    assert!(
        report.materialized_files >= 1,
        "merge must materialize a clean tree"
    );

    // Exact duplicates collapse to one identity: the tax PDF's three
    // copies (macA, recovered, iCloud) form one exact decision with one
    // winner at the original path and two losers; likewise the photo.
    let rec_tax = "f012345.pdf";
    let rec_photo = "f900000.jpg";
    let tax_decision = report
        .decisions
        .iter()
        .find(|d| {
            d.kind == "exact"
                && d.winners.len() + d.losers.len() == 3
                && d.winners
                    .iter()
                    .chain(d.losers.iter())
                    .any(|m| m.path == rec_tax)
        })
        .expect("three-way exact decision for the tax PDF");
    assert_eq!(tax_decision.winners.len(), 1);
    assert_eq!(tax_decision.winners[0].path, fixture.tax_path);
    assert_eq!(tax_decision.winners[0].seq, 3, "iCloud copy is newest");
    assert_eq!(tax_decision.losers.len(), 2);

    let photo_decision = report
        .decisions
        .iter()
        .find(|d| {
            d.kind == "exact"
                && d.winners
                    .iter()
                    .chain(d.losers.iter())
                    .any(|m| m.path == rec_photo)
        })
        .expect("exact decision for the photo");
    assert_eq!(photo_decision.winners.len(), 1);
    assert_eq!(photo_decision.winners[0].path, fixture.photo_path);
    assert_ne!(
        photo_decision.losers.len(),
        0,
        "exact group must record the losing copy"
    );

    assert!(
        report.decisions.iter().any(|d| d.kind == "near"),
        "near-duplicate clusters must appear in the decision report"
    );
    assert_losers_restorable(vault, work, report, &fixture.contents);
    assert_vault_intact(vault, work, &fixture.contents, "post-merge");
}

#[test]
fn two_mac_consolidation_acceptance() {
    let work = workdir("two-mac");
    let fixture = build_corpus(&work);
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let opts = SnapshotOptions {
        avg_chunk_size: Some(CHUNK_AVG),
        ..SnapshotOptions::default()
    };
    let s1 = vault
        .snapshot(&fixture.mac_a, "macA", &opts)
        .expect("snapshot macA");
    let s2 = vault
        .snapshot(&fixture.recovered, "macB-recovered", &opts)
        .expect("snapshot recovered");
    let s3 = vault
        .snapshot(&fixture.icloud, "icloud-now", &opts)
        .expect("snapshot icloud");
    assert_eq!((s1.seq, s2.seq, s3.seq), (1, 2, 3));

    // Baseline: all three source snapshots restore byte-exact.
    assert_vault_intact(&mut vault, &work, &fixture.contents, "baseline");

    // Analyze is a pure read: nothing materializes anywhere outside the
    // vault (including the source directories and the work tree).
    let before_analyze = tree_inventory(&work);
    let report = analyze(&vault, &[], 0.25).expect("analyze");
    assert_eq!(
        tree_inventory(&work),
        before_analyze,
        "analyze must not materialize anything outside the vault"
    );
    assert_analysis_acceptance(&report, &fixture);

    // Reconstruct is a pure read too; no staging/output dir appears.
    let before_reconstruct = tree_inventory(&work);
    let plan = reconstruct(&vault, s2.seq, &[s1.seq, s3.seq], 0.25).expect("reconstruct");
    assert_eq!(
        tree_inventory(&work),
        before_reconstruct,
        "reconstruct must not materialize anything outside the vault"
    );
    assert_reconstruct_acceptance(&plan, &fixture, s2.seq);

    // Zero data loss after the read-only phases.
    assert_vault_intact(&mut vault, &work, &fixture.contents, "post-read");

    // Merge is the only phase that writes (staging), with a decision
    // report; losers stay in the vault.
    let staged = work.join("staged");
    let merge_report =
        merge(&mut vault, &[], MergePolicy::NewestWins, &staged, 0.25).expect("merge");
    assert!(staged.is_dir(), "merge materializes staging only");
    assert_merge_acceptance(&mut vault, &work, &merge_report, &fixture);

    // The flat pristine outputs (source dirs) were never modified.
    for (idx, dir) in [&fixture.mac_a, &fixture.recovered, &fixture.icloud]
        .iter()
        .enumerate()
    {
        assert_eq!(
            snapshot_dir_contents(dir),
            fixture.contents[idx],
            "source dir {} must be untouched by analyze/reconstruct/merge",
            dir.display()
        );
    }
}
