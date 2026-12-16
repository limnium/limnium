//! Cost-aware scrub/verify (#6): tier-aware modes, verified-at journal,
//! deterministic sampling coverage, retrieval cap, and repair hook.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use limnium_core::scrub::{journal_path, load_journal, ScrubMode, ScrubOptions, VerifiedJournal};
use limnium_core::{SnapshotOptions, Vault};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-scrub-test-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    let mut state = 0x9E37_79B9_7F4A_7C15u64
        ^ (seed as u64)
            .wrapping_mul(0xBF58_476D_1CE4_E5B9)
            .wrapping_add(0x94D0_49BB_1331_11EB);
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xff) as u8
        })
        .collect()
}

fn slab_files(vault_dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(vault_dir)
        .expect("read vault dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension().is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("bin") || ext.eq_ignore_ascii_case("slab")
                })
        })
        .collect()
}

fn seed_vault(work: &Path, vault_dir: &Path, files: usize) -> Vault {
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    for i in 0..files {
        std::fs::write(
            src.join(format!("f{i}.bin")),
            pattern(180_000, (i + 1) as u8),
        )
        .expect("write");
    }
    let mut vault = Vault::open(vault_dir).expect("open vault");
    let opts = SnapshotOptions {
        avg_chunk_size: Some(32 * 1024),
        ..SnapshotOptions::default()
    };
    vault.snapshot(&src, "s1", &opts).expect("snapshot");
    vault
}

#[test]
fn hashes_mode_zero_reads_and_no_journal_touch() {
    let work = workdir("hashes-missing");
    let vault_dir = work.join("vault");
    let mut vault = seed_vault(&work, &vault_dir, 3);
    let opts = ScrubOptions {
        mode: ScrubMode::Hashes,
        ..ScrubOptions::default()
    };
    let report = vault.scrub(&opts).expect("hashes scrub");
    assert_eq!(report.mode, "hashes");
    assert_eq!(report.manifests_checked, 1);
    assert!(report.failed.is_empty(), "clean manifest: {report:?}");
    assert_eq!(report.slabs_read, 0);
    assert_eq!(report.retrieval_bytes, 0);
    assert!(report.universe > 0, "manifest universe: {report:?}");
    assert!(report.manifest_root.is_some(), "manifest root: {report:?}");
    assert!(
        !journal_path(&vault_dir).exists(),
        "hashes mode must not stamp the verified-at journal"
    );

    // Remove every slab: an all-cold / unmounted vault must still
    // pass hash-only verification (zero slab GETs).
    let slabs = slab_files(&vault_dir);
    assert_ne!(slabs.len(), 0, "vault must have slabs");
    for slab in &slabs {
        std::fs::remove_file(slab).expect("remove slab");
    }
    let again = vault.scrub(&opts).expect("hashes scrub without slabs");
    assert!(
        again.failed.is_empty(),
        "hashes mode must not read slab bytes: {again:?}"
    );
    assert_eq!(again.slabs_read, 0);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn hashes_mode_catches_manifest_and_catalog_corruption() {
    let work = workdir("hashes-corrupt");
    let vault_dir = work.join("vault");
    let mut vault = seed_vault(&work, &vault_dir, 2);
    let manifest_name = vault.snapshots()[0].manifest.clone();
    let manifest_path = vault_dir.join("snapshots").join(&manifest_name);
    let original = std::fs::read(&manifest_path).expect("manifest");

    // Flip a byte inside the manifest's slab-index section: the
    // recomputed root must disagree with the catalog root.
    let index_offset = {
        use limnifs_core::{
            parse_feature_flags_section, parse_manifest_header, parse_metadata_reference,
            parse_slab_index, ManifestCursor,
        };
        let mut cursor = ManifestCursor::new(&original);
        parse_manifest_header(&mut cursor).expect("header");
        parse_feature_flags_section(&mut cursor).expect("flags");
        parse_metadata_reference(&mut cursor).expect("meta ref");
        let start = cursor.position();
        parse_slab_index(&mut cursor).expect("slab index");
        start
    };
    let mut damaged = original.clone();
    let flip_at = index_offset + 8;
    damaged[flip_at] ^= 0xFF;
    std::fs::write(&manifest_path, &damaged).expect("write damaged manifest");
    let opts = ScrubOptions {
        mode: ScrubMode::Hashes,
        ..ScrubOptions::default()
    };
    let report = vault.scrub(&opts).expect("hashes scrub");
    assert_ne!(
        report.failed.len(),
        0,
        "corrupt manifest slab index must fail: {report:?}"
    );

    // Restore the manifest, then corrupt the catalog root on disk and
    // reopen: the manifest root no longer matches the catalog.
    std::fs::write(&manifest_path, &original).expect("restore manifest");
    let catalog_path = vault_dir.join("catalog.json");
    let mut catalog: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&catalog_path).expect("read catalog"))
            .expect("catalog json");
    let root = catalog["snapshots"][0]["root"]
        .as_str()
        .expect("root hex")
        .to_string();
    let first = if root.starts_with('0') { '1' } else { '0' };
    let flipped = format!("{first}{}", root.get(1..).unwrap_or(""));
    catalog["snapshots"][0]["root"] = serde_json::json!(flipped);
    std::fs::write(
        &catalog_path,
        serde_json::to_string_pretty(&catalog).expect("catalog json"),
    )
    .expect("write catalog");
    drop(vault);
    let mut vault = Vault::open(&vault_dir).expect("reopen");
    let report = vault.scrub(&opts).expect("hashes scrub");
    assert_ne!(
        report.failed.len(),
        0,
        "catalog root mismatch must fail: {report:?}"
    );
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn sample_mode_prefers_unverified_and_covers_after_runs() {
    let work = workdir("sample-coverage");
    let vault_dir = work.join("vault");
    let mut vault = seed_vault(&work, &vault_dir, 6);
    let universe_image = vault.drop_prefix_universe(None).expect("universe");
    let total = universe_image.len();
    assert!(
        total >= 8,
        "corpus must produce a multi-drop universe: {total}"
    );
    let sample = |seed: u64| ScrubOptions {
        seed,
        mode: ScrubMode::Sample,
        percent: Some(1.0),
        ..ScrubOptions::default()
    };

    // First two runs must pick different never-verified drops.
    let first = vault.scrub(&sample(1)).expect("sample 1");
    let second = vault.scrub(&sample(2)).expect("sample 2");
    assert_eq!(first.mode, "sample");
    assert!(first.sampled, "report marks sampled: {first:?}");
    assert_eq!(first.verified, first.drops.len(), "clean vault: {first:?}");
    assert_eq!(
        second.verified,
        second.drops.len(),
        "clean vault: {second:?}"
    );
    assert_ne!(
        first.drops, second.drops,
        "sampler must prefer a fresh unverified drop over the stamped one"
    );

    // 300 deterministic 1%-sampled runs must cover >= 95% of the
    // universe (coupon-collector sanity, sped up by weak-tail bias).
    let mut covered: BTreeSet<u64> = BTreeSet::new();
    covered.extend(first.drops.iter().copied());
    covered.extend(second.drops.iter().copied());
    for run in 3..=300u64 {
        let report = vault.scrub(&sample(run)).expect("sample run");
        assert_ne!(report.drops.len(), 0, "run {run} must sample a drop");
        covered.extend(report.drops.iter().copied());
    }
    let hit = universe_image
        .iter()
        .filter(|p| covered.contains(p))
        .count();
    let coverage = hit as f64 / total as f64;
    assert!(
        coverage >= 0.95,
        "1% sampling over 300 runs must cover >=95%: {coverage} ({hit}/{total})"
    );

    let journal = load_journal(&vault_dir);
    assert_ne!(journal.drops.len(), 0, "journal records verified drops");
    assert_ne!(journal.slabs.len(), 0, "journal records verified slabs");
    assert!(journal.updated_ms > 0, "journal timestamp set");
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn retrieval_cap_is_never_exceeded_and_dry_run_projects() {
    let work = workdir("budget");
    let vault_dir = work.join("vault");
    // One source, two snapshots: snapshot 2 carries the unchanged
    // file's drops from slab 1 and adds a new drop in slab 2, so the
    // latest snapshot's universe spans two slabs.
    let src = work.join("src_a");
    std::fs::create_dir_all(&src).expect("src_a");
    std::fs::write(src.join("a.bin"), pattern(150_000, 2)).expect("write a");
    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "a", &SnapshotOptions::default())
        .expect("snap a");
    std::fs::write(src.join("b.bin"), pattern(150_000, 5)).expect("write b");
    vault
        .snapshot(&src, "b", &SnapshotOptions::default())
        .expect("snap b");
    let slabs = slab_files(&vault_dir);
    assert!(slabs.len() >= 2, "expected >= 2 slabs: {slabs:?}");
    let total_bytes: u64 = slabs
        .iter()
        .map(|p| std::fs::metadata(p).map_or(0, |m| m.len()))
        .sum();
    let cap_bytes = total_bytes / 2;
    let cap_gb = cap_bytes as f64 / 1_000_000_000.0;
    let opts = ScrubOptions {
        mode: ScrubMode::Full,
        max_retrieval_gb: Some(cap_gb),
        ..ScrubOptions::default()
    };
    let report = vault.scrub(&opts).expect("budgeted scrub");
    assert!(
        report.retrieval_bytes <= cap_bytes,
        "retrieval cap exceeded: {} > {cap_bytes}",
        report.retrieval_bytes
    );
    assert!(
        report.retrieval_gb <= cap_gb + 1e-12,
        "reported GB exceeds cap: {} > {cap_gb}",
        report.retrieval_gb
    );
    assert_ne!(
        report.deferred_budget, 0,
        "cap must defer drops: {report:?}"
    );
    assert!(
        report.verified >= 1,
        "some drops fit under the cap: {report:?}"
    );

    // Dry-run projects the same cap-respecting plan without reading.
    let dry = vault
        .scrub(&ScrubOptions {
            dry_run: true,
            ..opts.clone()
        })
        .expect("dry-run scrub");
    assert!(dry.dry_run, "dry_run flag echoed");
    assert_eq!(dry.retrieval_bytes, report.retrieval_bytes);
    assert_eq!(dry.slabs_read, 0);
    assert_eq!(dry.verified, 0);
    assert!(dry.local_only, "local vault is zero-cost: {dry:?}");
    assert!(
        (dry.projected_cost_usd - 0.0).abs() < 1e-12,
        "all-local vault costs 0: {dry:?}"
    );

    // A zero cap admits no slab at all.
    let zero = vault
        .scrub(&ScrubOptions {
            mode: ScrubMode::Full,
            max_retrieval_gb: Some(0.0),
            ..ScrubOptions::default()
        })
        .expect("zero-cap scrub");
    assert_eq!(zero.retrieval_bytes, 0);
    assert_eq!(zero.verified, 0);
    assert_ne!(
        zero.deferred_budget, 0,
        "zero cap defers everything: {zero:?}"
    );
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn dry_run_writes_no_journal_and_repair_hook_fixes_failed_slab() {
    let work = workdir("repair-hook");
    let vault_dir = work.join("vault");
    let mut vault = seed_vault(&work, &vault_dir, 2);

    let dry = vault
        .scrub(&ScrubOptions {
            mode: ScrubMode::Full,
            dry_run: true,
            ..ScrubOptions::default()
        })
        .expect("dry-run");
    assert!(dry.dry_run);
    assert_eq!(dry.verified, 0);
    assert_eq!(dry.slabs_read, 0);
    assert!(
        !dry.drops.is_empty(),
        "projection lists planned drops: {dry:?}"
    );
    assert!(
        !journal_path(&vault_dir).exists(),
        "dry-run must not write the verified-at journal"
    );

    // Create parity sidecars, then corrupt the first slab.
    let created = vault.parity_create(4, 2, false).expect("parity create");
    assert!(created.slabs >= 1, "parity sidecars created");
    let slabs = slab_files(&vault_dir);
    let target = &slabs[0];
    let mut bytes = std::fs::read(target).expect("read slab");
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    std::fs::write(target, &bytes).expect("corrupt slab");

    let bad = vault.scrub(&ScrubOptions::default()).expect("full scrub");
    assert_ne!(bad.failed.len(), 0, "bitrot must be detected: {bad:?}");
    assert!(bad.repaired.is_none(), "repair was not requested: {bad:?}");

    let fixed = vault
        .scrub(&ScrubOptions {
            repair: true,
            ..ScrubOptions::default()
        })
        .expect("scrub with repair");
    assert_ne!(
        fixed.failed.len(),
        0,
        "findings are still reported: {fixed:?}"
    );
    let repair = fixed.repaired.as_ref().expect("repair report present");
    assert!(
        repair.repaired >= 1,
        "parity repair must reconstruct: {repair:?}"
    );
    assert!(repair.failed.is_empty(), "repair failures: {repair:?}");

    let clean = vault
        .scrub(&ScrubOptions::default())
        .expect("scrub after repair");
    assert!(
        clean.failed.is_empty(),
        "repaired slab verifies clean: {clean:?}"
    );
    let no_repair = vault
        .scrub(&ScrubOptions {
            repair: true,
            ..ScrubOptions::default()
        })
        .expect("clean scrub with repair");
    assert!(
        no_repair.repaired.is_none(),
        "no failures -> repair hook is not invoked: {no_repair:?}"
    );
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn verified_journal_defaults_are_backward_compatible() {
    let journal: VerifiedJournal = serde_json::from_str("{}").expect("empty journal object");
    assert!(journal.drops.is_empty(), "missing drops map defaults empty");
    assert!(journal.slabs.is_empty(), "missing slabs map defaults empty");
    assert_eq!(journal.version, 1, "default version");
}
