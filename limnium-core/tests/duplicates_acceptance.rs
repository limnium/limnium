//! Deterministic synthetic fixtures for the duplicate/similarity
//! foundation (#96, #111). Every test builds its own unique temp
//! directory and cleans only that directory.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use limnium_core::duplicates::{
    scan_duplicates, scan_duplicates_with_progress, scan_live_duplicates, scan_vault_duplicates,
    select_exact_cleanup, ChunkSizes, DuplicateKind, DuplicateMember, DuplicateOptions,
    DuplicatePolicy, MemberOrigin,
};
use limnium_core::{SnapshotOptions, Vault, VaultError};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-duplicates-test-{}-{name}-{n}",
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

fn options(perceptual: bool) -> DuplicateOptions {
    DuplicateOptions {
        min_jaccard: 0.25,
        chunk_sizes: ChunkSizes::from_avg(16_384).expect("chunk sizes"),
        perceptual,
        ..DuplicateOptions::default()
    }
}

fn snapshot_options() -> SnapshotOptions {
    SnapshotOptions {
        avg_chunk_size: Some(16_384),
        ..SnapshotOptions::default()
    }
}

fn member_paths(cluster: &limnium_core::duplicates::DuplicateCluster) -> Vec<&str> {
    cluster
        .members
        .iter()
        .map(|member| member.path.as_str())
        .collect()
}

fn rel_member_paths(
    cluster: &limnium_core::duplicates::DuplicateCluster,
    root_canon: &Path,
) -> Vec<String> {
    let root = root_canon.display().to_string().replace('\\', "/");
    let prefix = format!("{root}/");
    cluster
        .members
        .iter()
        .map(|member| {
            let path = member.path.replace('\\', "/");
            path.strip_prefix(&prefix).unwrap_or(&path).to_string()
        })
        .collect()
}

fn is_snapshot_member(member: &DuplicateMember) -> bool {
    matches!(member.origin, MemberOrigin::Snapshot { .. })
}

#[test]
#[allow(clippy::too_many_lines)]
fn exact_near_empty_symlink_and_hardlink_clusters_are_deterministic() {
    let work = workdir("live-clusters");
    let root = work.join("live");
    let exact = doc_bytes(1, 300_000);
    write(&root.join("exact_a.bin"), &exact);
    write(&root.join("dir/exact_b.bin"), &exact);
    let base = doc_bytes(2, 600_000);
    write(&root.join("near_orig.bin"), &base);
    // A 5 KB deletion near the middle: chunk boundaries resynchronise, so
    // the variant shares almost every chunk with the larger original.
    let mut variant = Vec::with_capacity(595_000);
    variant.extend_from_slice(&base[..280_000]);
    variant.extend_from_slice(&base[285_000..]);
    write(&root.join("near_edit.bin"), &variant);
    write(&root.join("unique.bin"), &doc_bytes(3, 150_000));
    write(&root.join("empty1.dat"), b"");
    write(&root.join("empty2.dat"), b"");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join("exact_a.bin"), root.join("link.bin"))
            .expect("symlink");
        fs::hard_link(root.join("exact_a.bin"), root.join("hard_alias.bin")).expect("hardlink");
    }

    let root_canon = fs::canonicalize(&root).expect("canonical root");
    let report = scan_live_duplicates(std::slice::from_ref(&root), &options(false)).expect("scan");
    assert_eq!(report.files_scanned, 7, "regular files only: {report:?}");
    assert_eq!(report.exact_clusters.len(), 2, "exact pair + empty pair");
    assert_eq!(report.exact_reclaimable_bytes, 300_000);
    assert_eq!(report.near_clusters.len(), 1, "near variant cluster");
    assert!(
        report.perceptual_clusters.is_empty(),
        "no images in this fixture"
    );
    assert_eq!(report.skipped_symlinks, u64::from(cfg!(unix)));
    assert_eq!(report.skipped_hardlinks, u64::from(cfg!(unix)));
    assert!(report.errors.is_empty(), "errors: {:?}", report.errors);
    assert!(!report.truncated);

    let exact_cluster = report
        .exact_clusters
        .iter()
        .find(|cluster| cluster.reclaimable_bytes == 300_000)
        .expect("exact cluster");
    assert_eq!(exact_cluster.kind, DuplicateKind::Exact);
    assert!(exact_cluster.auto_selectable, "trust law: exact is safe");
    assert_eq!(
        rel_member_paths(exact_cluster, &root_canon),
        vec!["dir/exact_b.bin".to_string(), "exact_a.bin".to_string()],
        "members sorted deterministically by path"
    );
    assert_eq!(exact_cluster.suggested_policy, DuplicatePolicy::NewestWins);
    assert_eq!(exact_cluster.suggested_keep.len(), 1);
    assert_eq!(exact_cluster.evidence.len(), 2);
    assert!(exact_cluster.evidence[0].detail.contains("byte-identical"));
    assert!(exact_cluster.members.iter().all(|m| m.chunks > 1));

    let empty_cluster = report
        .exact_clusters
        .iter()
        .find(|cluster| cluster.reclaimable_bytes == 0)
        .expect("empty exact cluster");
    assert_eq!(
        rel_member_paths(empty_cluster, &root_canon),
        vec!["empty1.dat".to_string(), "empty2.dat".to_string()]
    );
    assert!(empty_cluster
        .members
        .iter()
        .all(|m| m.size == 0 && m.chunks == 0));

    let near = &report.near_clusters[0];
    assert_eq!(near.kind, DuplicateKind::Near);
    assert!(!near.auto_selectable, "trust law: similar requires review");
    assert_eq!(
        rel_member_paths(near, &root_canon),
        vec!["near_edit.bin".to_string(), "near_orig.bin".to_string()]
    );
    assert!(near.min_jaccard.unwrap_or(0.0) <= near.max_jaccard.unwrap_or(1.0));
    assert!(near.max_jaccard.unwrap_or(0.0) >= 0.25);
    assert!(near.shared_chunks.unwrap_or(0) > 0);
    assert!(near.max_jaccard.unwrap_or(0.0) < 1.0, "not byte-identical");
    assert_eq!(
        near.reclaimable_bytes, 595_000,
        "keep the largest (600000); the smaller copy is the potential saving"
    );
    assert_eq!(
        near.suggested_policy,
        DuplicatePolicy::LargestWins,
        "sizes differ; largest is the likely original"
    );
    assert_eq!(near.suggested_keep.len(), 1);
    assert!(near.suggested_keep[0].ends_with("near_orig.bin"));
    assert!(
        near.evidence
            .iter()
            .any(|item| item.kind == "chunks"
                && item.detail.contains("shared content-defined chunks"))
    );
    assert!(
        report.similar_potential_bytes >= near.reclaimable_bytes,
        "similar potential includes near clusters"
    );

    // Deterministic: identical inputs give an identical report (ids,
    // ordering, evidence).
    let again = scan_live_duplicates(std::slice::from_ref(&root), &options(false)).expect("rescan");
    assert_eq!(report, again);
    assert_eq!(
        report
            .exact_clusters
            .iter()
            .map(|cluster| cluster.id.as_str())
            .collect::<Vec<_>>(),
        again
            .exact_clusters
            .iter()
            .map(|cluster| cluster.id.as_str())
            .collect::<Vec<_>>()
    );

    // Trust law selection: exact duplicates only, never similar.
    let selection = select_exact_cleanup(&report, DuplicatePolicy::NewestWins);
    assert_eq!(selection.clusters_selected, 2, "both exact clusters");
    assert_eq!(selection.review_only_clusters, 1);
    assert_eq!(selection.candidates.len(), 2, "one loser per exact cluster");
    assert_eq!(selection.kept.len(), 2);
    let exact_paths: Vec<&str> = report
        .exact_clusters
        .iter()
        .flat_map(|cluster| cluster.members.iter())
        .map(|member| member.path.as_str())
        .collect();
    for candidate in &selection.candidates {
        assert!(
            exact_paths.contains(&candidate.path.as_str()),
            "selected loser must belong to an exact cluster: {}",
            candidate.path
        );
        assert!(!candidate.path.contains("near_"));
    }
    for policy in [DuplicatePolicy::KeepAll, DuplicatePolicy::DecideLater] {
        let none = select_exact_cleanup(&report, policy);
        assert!(none.candidates.is_empty(), "{policy:?} selects nobody");
        assert_eq!(none.clusters_selected, 0);
    }
    let largest = select_exact_cleanup(&report, DuplicatePolicy::LargestWins);
    assert_eq!(largest.candidates.len(), 2);
    assert_eq!(largest.review_only_clusters, 1);
}

fn ppm(width: usize, height: usize, inverted: bool) -> Vec<u8> {
    let mut out = format!("P6\n{width} {height}\n255\n").into_bytes();
    for y in 0..height {
        for x in 0..width {
            let r = ((x * 200) / width.max(1) + 20) as u8;
            let g = ((y * 180) / height.max(1) + 30) as u8;
            let b = (((x + y) * 120) / (width + height).max(1) + 40) as u8;
            if inverted {
                out.extend_from_slice(&[255 - r, 255 - g, 255 - b]);
            } else {
                out.extend_from_slice(&[r, g, b]);
            }
        }
    }
    out
}

#[test]
#[allow(clippy::too_many_lines)]
fn perceptual_clusters_ppm_images_and_respects_filters_and_bounds() {
    let work = workdir("perceptual");
    let root = work.join("live");
    write(&root.join("photo1.ppm"), &ppm(64, 64, false));
    write(&root.join("photo2.ppm"), &ppm(32, 32, false));
    write(&root.join("other.ppm"), &ppm(64, 64, true));
    write(&root.join("a.txt"), b"same text");
    write(&root.join("b.txt"), b"same text");
    write(&root.join("c.bin"), &doc_bytes(7, 20_000));

    let root_canon = fs::canonicalize(&root).expect("canonical root");
    let report = scan_live_duplicates(std::slice::from_ref(&root), &options(true)).expect("scan");
    assert_eq!(report.perceptual_clusters.len(), 1, "{report:?}");
    let images = &report.perceptual_clusters[0];
    assert_eq!(images.kind, DuplicateKind::Perceptual);
    assert!(!images.auto_selectable, "perceptual is review-only");
    assert_eq!(
        rel_member_paths(images, &root_canon),
        vec!["photo1.ppm".to_string(), "photo2.ppm".to_string()],
        "resized photo clusters; the inverted image does not"
    );
    assert!(images.max_hamming.unwrap_or(99) <= 24);
    assert!(images
        .evidence
        .iter()
        .any(|item| item.kind == "perceptual" && item.detail.contains("Hamming")));
    assert_eq!(images.suggested_policy, DuplicatePolicy::LargestWins);
    assert_eq!(images.suggested_keep.len(), 1);
    assert!(images.suggested_keep[0].ends_with("photo1.ppm"));
    assert_eq!(
        report.exact_clusters.len(),
        1,
        "a.txt + b.txt are exact duplicates"
    );

    // Disabling perceptual clustering removes only perceptual clusters.
    let mut no_perceptual = options(false);
    no_perceptual.min_file_size = 0;
    let plain = scan_live_duplicates(std::slice::from_ref(&root), &no_perceptual).expect("plain");
    assert!(plain.perceptual_clusters.is_empty(), "expected empty");
    assert_eq!(plain.exact_clusters.len(), 1);

    // Extension filter: only .txt files scanned and clustered.
    let mut txt_only = options(true);
    txt_only.extensions = vec![".TXT".to_string()];
    let txt = scan_live_duplicates(std::slice::from_ref(&root), &txt_only).expect("txt");
    assert_eq!(txt.files_scanned, 2);
    assert!(txt.perceptual_clusters.is_empty(), "expected empty");
    assert_eq!(txt.exact_clusters.len(), 1);
    assert_eq!(
        rel_member_paths(&txt.exact_clusters[0], &root_canon),
        vec!["a.txt".to_string(), "b.txt".to_string()]
    );
    assert!(txt.skipped_filtered >= 3);

    // Size filters.
    let mut min_big = options(true);
    min_big.min_file_size = 10_000;
    min_big.extensions = vec!["bin".to_string()];
    let big = scan_live_duplicates(std::slice::from_ref(&root), &min_big).expect("min size");
    assert_eq!(big.files_scanned, 1, "c.bin only");
    assert!(big.exact_clusters.is_empty(), "expected empty");
    let mut max_small = options(true);
    max_small.max_file_size = Some(1_000);
    let small = scan_live_duplicates(std::slice::from_ref(&root), &max_small).expect("max size");
    assert_eq!(small.files_scanned, 2, "a.txt and b.txt only");
    assert_eq!(small.skipped_oversized, 4);

    // max_files bounds the scan and marks it truncated.
    let mut bounded = options(false);
    bounded.max_files = Some(2);
    let capped = scan_live_duplicates(std::slice::from_ref(&root), &bounded).expect("bounded");
    assert!(capped.truncated);
    assert_eq!(capped.files_scanned, 2);

    // Progress callback: totals converge and cancellation aborts cleanly.
    let mut progress = Vec::new();
    let with_progress = scan_duplicates_with_progress(
        None,
        std::slice::from_ref(&root),
        &[],
        &options(true),
        &mut |update| {
            progress.push(update);
            true
        },
    )
    .expect("progress scan");
    assert!(!progress.is_empty(), "expected empty");
    let last = progress.last().copied().expect("progress updates");
    assert_eq!(last.files_done, last.files_total);
    assert_eq!(last.bytes_done, last.bytes_total);
    assert_eq!(last.files_total, with_progress.files_scanned as u64);
    let mut calls = 0usize;
    let cancelled = scan_duplicates_with_progress(
        None,
        std::slice::from_ref(&root),
        &[],
        &options(true),
        &mut |_update| {
            calls += 1;
            false
        },
    );
    assert!(matches!(cancelled, Err(VaultError::Cancelled)));
    assert_eq!(calls, 1, "cancelled on the first progress report");

    // Symlink roots are refused; missing roots surface a clear error.
    #[cfg(unix)]
    {
        let alias = work.join("alias-root");
        std::os::unix::fs::symlink(&root, &alias).expect("symlink root");
        let error = scan_live_duplicates(&[alias], &options(false)).expect_err("symlink root");
        assert!(matches!(error, VaultError::InvalidInput(_)));
    }
    let missing = work.join("does-not-exist");
    let error = scan_live_duplicates(&[missing], &options(false)).expect_err("missing root");
    assert!(matches!(error, VaultError::InvalidInput(_)));

    let _ = DuplicateKind::Perceptual;
    let _ = is_snapshot_member;
}

fn physical(relative: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/perceptual")
        .join(relative);
    fs::read(&path).unwrap_or_else(|error| panic!("fixture {}: {error}", path.display()))
}

#[test]
fn perceptual_clusters_png_and_jpeg_images() {
    let work = workdir("perceptual-png-jpeg");
    let png_root = work.join("png");
    write(&png_root.join("photo1.png"), &physical("gradient-64.png"));
    write(
        &png_root.join("photo2.png"),
        &physical("gradient-rgba-48.png"),
    );
    write(&png_root.join("notes.txt"), b"not an image");
    let png_canon = fs::canonicalize(&png_root).expect("canonical png root");
    let png_report =
        scan_live_duplicates(std::slice::from_ref(&png_root), &options(true)).expect("png scan");
    assert_eq!(png_report.perceptual_clusters.len(), 1, "{png_report:?}");
    let png_cluster = &png_report.perceptual_clusters[0];
    assert_eq!(png_cluster.kind, DuplicateKind::Perceptual);
    assert!(!png_cluster.auto_selectable, "perceptual is review-only");
    assert_eq!(
        rel_member_paths(png_cluster, &png_canon),
        vec!["photo1.png".to_string(), "photo2.png".to_string()]
    );

    let jpeg_root = work.join("jpeg");
    write(&jpeg_root.join("photo1.jpg"), &physical("gradient-64.jpg"));
    write(&jpeg_root.join("photo2.jpeg"), &physical("gradient-32.jpg"));
    let jpeg_canon = fs::canonicalize(&jpeg_root).expect("canonical jpeg root");
    let jpeg_report =
        scan_live_duplicates(std::slice::from_ref(&jpeg_root), &options(true)).expect("jpeg scan");
    assert_eq!(jpeg_report.perceptual_clusters.len(), 1, "{jpeg_report:?}");
    let jpeg_cluster = &jpeg_report.perceptual_clusters[0];
    assert_eq!(jpeg_cluster.kind, DuplicateKind::Perceptual);
    assert!(!jpeg_cluster.auto_selectable, "perceptual is review-only");
    assert_eq!(
        rel_member_paths(jpeg_cluster, &jpeg_canon),
        vec!["photo1.jpg".to_string(), "photo2.jpeg".to_string()]
    );
    assert!(jpeg_cluster.max_hamming.unwrap_or(99) <= 24);

    // Disabling perceptual scanning drops the cluster.
    let png_plain =
        scan_live_duplicates(std::slice::from_ref(&png_root), &options(false)).expect("plain");
    assert!(png_plain.perceptual_clusters.is_empty(), "expected empty");
}

#[test]
#[allow(clippy::too_many_lines)]
fn perceptual_clusters_webp_and_gif_images() {
    let work = workdir("perceptual-webp-gif");

    // WebP: lossless 64px and 32px gradients cluster; an inverted PPM does
    // not; a malformed WebP is a clean per-file error, not a panic.
    let webp_root = work.join("webp");
    write(
        &webp_root.join("photo1.webp"),
        &physical("gradient-64.webp"),
    );
    write(
        &webp_root.join("photo2.webp"),
        &physical("gradient-32.webp"),
    );
    write(&webp_root.join("other.ppm"), &ppm(64, 64, true));
    write(
        &webp_root.join("broken.webp"),
        b"RIFF\x10\x00\x00\x00WEBPVP8L",
    );
    let webp_canon = fs::canonicalize(&webp_root).expect("canonical webp root");
    let webp_report =
        scan_live_duplicates(std::slice::from_ref(&webp_root), &options(true)).expect("webp scan");
    assert_eq!(webp_report.perceptual_clusters.len(), 1, "{webp_report:?}");
    let webp_cluster = &webp_report.perceptual_clusters[0];
    assert_eq!(webp_cluster.kind, DuplicateKind::Perceptual);
    assert!(!webp_cluster.auto_selectable, "perceptual is review-only");
    assert_eq!(
        rel_member_paths(webp_cluster, &webp_canon),
        vec!["photo1.webp".to_string(), "photo2.webp".to_string()]
    );
    assert!(
        webp_report
            .errors
            .iter()
            .any(|issue| issue.path.ends_with("broken.webp") && issue.error.contains("WebP")),
        "malformed WebP must surface as a per-file error: {:?}",
        webp_report.errors
    );

    // GIF: 48px, 24px and the first frame of an animated GIF cluster;
    // the inverted PPM does not; malformed GIF is a clean error.
    let gif_root = work.join("gif");
    write(&gif_root.join("photo1.gif"), &physical("gradient-48.gif"));
    write(&gif_root.join("photo2.gif"), &physical("gradient-24.gif"));
    write(
        &gif_root.join("anim.gif"),
        &physical("gradient-48-anim.gif"),
    );
    write(&gif_root.join("other.ppm"), &ppm(64, 64, true));
    write(&gif_root.join("broken.gif"), b"GIF89a");
    let gif_canon = fs::canonicalize(&gif_root).expect("canonical gif root");
    let gif_report =
        scan_live_duplicates(std::slice::from_ref(&gif_root), &options(true)).expect("gif scan");
    assert_eq!(gif_report.perceptual_clusters.len(), 1, "{gif_report:?}");
    let gif_cluster = &gif_report.perceptual_clusters[0];
    assert_eq!(gif_cluster.kind, DuplicateKind::Perceptual);
    assert!(!gif_cluster.auto_selectable, "perceptual is review-only");
    assert_eq!(
        rel_member_paths(gif_cluster, &gif_canon),
        vec![
            "anim.gif".to_string(),
            "photo1.gif".to_string(),
            "photo2.gif".to_string()
        ]
    );
    assert!(
        gif_report
            .errors
            .iter()
            .any(|issue| issue.path.ends_with("broken.gif") && issue.error.contains("GIF")),
        "malformed GIF must surface as a per-file error: {:?}",
        gif_report.errors
    );

    // Disabling perceptual scanning drops both clusters; only the
    // malformed-input errors remain.
    let webp_plain =
        scan_live_duplicates(std::slice::from_ref(&webp_root), &options(false)).expect("plain");
    assert!(
        webp_plain.perceptual_clusters.is_empty(),
        "perceptual clusters must be empty when disabled"
    );
    let gif_plain =
        scan_live_duplicates(std::slice::from_ref(&gif_root), &options(false)).expect("plain");
    assert!(
        gif_plain.perceptual_clusters.is_empty(),
        "perceptual clusters must be empty when disabled"
    );
}

fn build_cross_snapshot_vault(work: &Path) -> (Vault, PathBuf, PathBuf, Vec<u8>, Vec<u8>) {
    let vault_dir = work.join("vault");
    let src_a = work.join("host-a");
    let src_b = work.join("host-b");
    let shared = doc_bytes(50, 250_000);
    let near_base = doc_bytes(51, 300_000);
    let mut near_variant = Vec::with_capacity(303_000);
    near_variant.extend_from_slice(&near_base[..150_000]);
    near_variant.extend_from_slice(&doc_bytes(52, 3_000));
    near_variant.extend_from_slice(&near_base[150_000..]);
    write(&src_a.join("shared.bin"), &shared);
    write(&src_b.join("shared.bin"), &shared);
    write(&src_a.join("near.bin"), &near_base);
    write(&src_b.join("near.bin"), &near_variant);
    write(&src_a.join("only-a.bin"), &doc_bytes(53, 80_000));
    write(&src_b.join("only-b.bin"), &doc_bytes(54, 90_000));

    let clock = Arc::new(AtomicU64::new(1_700_000_000_000));
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let captured = Arc::clone(&clock);
    vault.set_clock(move || captured.load(Ordering::SeqCst));
    let opts = snapshot_options();
    vault.snapshot(&src_a, "host-a", &opts).expect("snapshot a");
    clock.fetch_add(1_000, Ordering::SeqCst);
    vault.snapshot(&src_b, "host-b", &opts).expect("snapshot b");
    (vault, src_a, src_b, shared, near_base)
}

#[test]
#[allow(clippy::too_many_lines)]
fn cross_snapshot_and_live_vault_duplicates_with_trust_law() {
    let work = workdir("cross-snapshot");
    let (vault, src_a, src_b, shared, _near_base) = build_cross_snapshot_vault(&work);

    // Vault-only scan across snapshots from two sources.
    let report = scan_vault_duplicates(&vault, &[], &options(false)).expect("vault scan");
    assert_eq!(report.snapshots_scanned, vec![1, 2]);
    assert_eq!(report.files_scanned, 6, "3 files per snapshot");
    assert_eq!(report.roots.len(), 0);
    assert_eq!(
        report.exact_clusters.len(),
        1,
        "only shared.bin is exact across snapshots: {:?}",
        report.exact_clusters
    );
    let exact = &report.exact_clusters[0];
    assert_eq!(exact.kind, DuplicateKind::Exact);
    assert!(exact.auto_selectable);
    assert_eq!(exact.members.len(), 2);
    assert!(exact.members.iter().all(is_snapshot_member));
    assert_eq!(
        member_paths(exact),
        vec!["shared.bin", "shared.bin"],
        "sorted by path then source/seq"
    );
    let seqs: Vec<u64> = exact
        .members
        .iter()
        .filter_map(|member| match member.origin {
            MemberOrigin::Snapshot { seq, .. } => Some(seq),
            MemberOrigin::Live { .. } => None,
        })
        .collect();
    assert_eq!(seqs, vec![1, 2]);
    assert_eq!(
        exact.reclaimable_bytes,
        shared.len() as u64,
        "one duplicate copy is reclaimable"
    );
    assert!(exact.evidence[1].detail.contains("2 source(s)"));

    assert_eq!(
        report.near_clusters.len(),
        1,
        "near variants across snapshots"
    );
    let near = &report.near_clusters[0];
    assert_eq!(near.kind, DuplicateKind::Near);
    assert!(!near.auto_selectable);
    assert_eq!(near.members.len(), 2);
    assert!(near.members.iter().all(is_snapshot_member));
    assert_eq!(near.suggested_policy, DuplicatePolicy::LargestWins);
    assert_eq!(near.suggested_keep, vec!["near.bin".to_string()]);
    assert!(near.max_jaccard.unwrap_or(0.0) >= 0.25);

    // Snapshot members are never cleanup candidates (immutable history).
    let snapshot_selection = select_exact_cleanup(&report, DuplicatePolicy::NewestWins);
    assert!(snapshot_selection.candidates.is_empty(), "expected empty");
    assert_eq!(snapshot_selection.clusters_selected, 0);
    assert_eq!(snapshot_selection.review_only_clusters, 1);
    assert!(snapshot_selection.kept.is_empty(), "expected empty");

    // Deterministic snapshot scan.
    assert_eq!(
        report,
        scan_vault_duplicates(&vault, &[1, 2], &options(false)).expect("repeat scan")
    );
    assert!(matches!(
        scan_vault_duplicates(&vault, &[99], &options(false)),
        Err(VaultError::SnapshotNotFound(99))
    ));

    // Cross live + snapshot: add two live copies of the snapshot content.
    let live = work.join("live");
    write(&live.join("live_copy1.bin"), &shared);
    write(&live.join("live_copy2.bin"), &shared);
    let combined = scan_duplicates(
        Some(&vault),
        std::slice::from_ref(&live),
        &[],
        &options(false),
    )
    .expect("cross scan");
    assert_eq!(combined.roots.len(), 1);
    assert_eq!(combined.snapshots_scanned, vec![1, 2]);
    let cross = combined
        .exact_clusters
        .iter()
        .find(|cluster| cluster.members.len() == 4)
        .unwrap_or_else(|| panic!("cross cluster missing: {:?}", combined.exact_clusters));
    let live_members = cross
        .members
        .iter()
        .filter(|member| matches!(member.origin, MemberOrigin::Live { .. }))
        .count();
    let snapshot_members = cross
        .members
        .iter()
        .filter(|member| is_snapshot_member(member))
        .count();
    assert_eq!((live_members, snapshot_members), (2, 2));
    assert!(cross.auto_selectable);
    let selection = select_exact_cleanup(&combined, DuplicatePolicy::NewestWins);
    assert_eq!(selection.candidates.len(), 1, "one live loser selected");
    assert!(selection.candidates[0].path.contains("live_copy"));
    assert!(
        !selection
            .candidates
            .iter()
            .any(|candidate| candidate.path.ends_with("shared.bin")),
        "snapshot paths are never selected: {:?}",
        selection.candidates
    );
    assert_eq!(selection.review_only_clusters, combined.near_clusters.len());

    // Multi-host shared vault mode reads the same catalog and clusters.
    drop(vault);
    let shared_vault = Vault::open_multi_host(&work.join("vault")).expect("open multi-host");
    let multi = scan_vault_duplicates(&shared_vault, &[], &options(false)).expect("multi scan");
    assert_eq!(multi.exact_clusters.len(), 1);
    assert_eq!(multi.snapshots_scanned, vec![1, 2]);
    let _ = (src_a, src_b);
}

fn sine_notes(notes_hz: &[f64], note_seconds: f64, sample_rate: u32) -> Vec<f32> {
    let per_note = (note_seconds * f64::from(sample_rate)).round() as usize;
    let mut samples = Vec::with_capacity(per_note * notes_hz.len());
    for &frequency in notes_hz {
        for index in 0..per_note {
            let t = index as f64 / f64::from(sample_rate);
            samples.push((std::f64::consts::TAU * frequency * t).sin() as f32);
        }
    }
    samples
}

fn wav_pcm16(sample_rate: u32, samples: &[f32]) -> Vec<u8> {
    let data_len = samples.len() * 2;
    let mut out = Vec::with_capacity(44 + data_len);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&((36 + data_len) as u32).to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&(sample_rate * 2).to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&(data_len as u32).to_le_bytes());
    for &sample in samples {
        let value = (sample.clamp(-1.0, 1.0) * 32767.0).round() as i16;
        out.extend_from_slice(&value.to_le_bytes());
    }
    out
}

fn rotate_ppm(ppm: &[u8], width: usize, height: usize, rotation: u8) -> Vec<u8> {
    let body_start = ppm
        .windows(4)
        .position(|window| window == b"255\n")
        .map_or(0, |index| index + 4);
    let body = &ppm[body_start..];
    let (out_w, out_h) = if rotation % 2 == 0 {
        (width, height)
    } else {
        (height, width)
    };
    let mut out = format!("P6\n{out_w} {out_h}\n255\n").into_bytes();
    for oy in 0..out_h {
        for ox in 0..out_w {
            let (x, y) = match rotation {
                0 => (ox, oy),
                1 => (oy, height - 1 - ox),
                2 => (width - 1 - ox, height - 1 - oy),
                _ => (width - 1 - oy, ox),
            };
            let at = (y * width + x) * 3;
            out.extend_from_slice(&body[at..at + 3]);
        }
    }
    out
}

#[test]
#[allow(clippy::too_many_lines)]
fn perceptual_clusters_tiff_images() {
    let work = workdir("perceptual-tiff");
    let root = work.join("tiff");
    write(&root.join("photo1.tif"), &physical("gradient-64.tif"));
    write(&root.join("photo2.tiff"), &physical("gradient-32.tif"));
    write(&root.join("notes.txt"), b"not an image");
    write(&root.join("broken.tif"), b"II\x2A\x00");
    let root_canon = fs::canonicalize(&root).expect("canonical tiff root");
    let report =
        scan_live_duplicates(std::slice::from_ref(&root), &options(true)).expect("tiff scan");
    assert_eq!(report.perceptual_clusters.len(), 1, "{report:?}");
    let cluster = &report.perceptual_clusters[0];
    assert_eq!(cluster.kind, DuplicateKind::Perceptual);
    assert!(!cluster.auto_selectable, "perceptual is review-only");
    assert_eq!(
        rel_member_paths(cluster, &root_canon),
        vec!["photo1.tif".to_string(), "photo2.tiff".to_string()]
    );
    assert!(cluster.max_hamming.unwrap_or(99) <= 24);
    assert!(cluster
        .evidence
        .iter()
        .any(|item| item.kind == "perceptual" && item.detail.contains("Hamming")));
    assert!(
        report
            .errors
            .iter()
            .any(|issue| issue.path.ends_with("broken.tif") && issue.error.contains("TIFF")),
        "malformed TIFF must surface as a per-file error: {:?}",
        report.errors
    );

    // Disabling perceptual scanning drops the cluster and the decode error.
    let plain =
        scan_live_duplicates(std::slice::from_ref(&root), &options(false)).expect("plain scan");
    assert!(
        plain.perceptual_clusters.is_empty(),
        "perceptual clusters must be empty when disabled"
    );
    assert!(
        plain
            .errors
            .iter()
            .all(|issue| !issue.path.ends_with("broken.tif")),
        "disabled perceptual scanning must not decode TIFFs: {:?}",
        plain.errors
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn perceptual_clusters_heic_heif_and_avif_images() {
    let work = workdir("perceptual-heif");
    let root = work.join("heif");
    write(&root.join("photo1.heic"), &physical("gradient-64.heic"));
    write(&root.join("photo2.heif"), &physical("gradient-32.heic"));
    write(&root.join("photo3.avif"), &physical("gradient-64.avif"));
    write(&root.join("photo4.avif"), &physical("gradient-32.avif"));
    write(&root.join("notes.txt"), b"not an image");
    write(&root.join("broken.avif"), b"not an avif");
    let root_canon = fs::canonicalize(&root).expect("canonical heif root");
    let report =
        scan_live_duplicates(std::slice::from_ref(&root), &options(true)).expect("heif scan");
    assert_eq!(report.perceptual_clusters.len(), 1, "{report:?}");
    let cluster = &report.perceptual_clusters[0];
    assert_eq!(cluster.kind, DuplicateKind::Perceptual);
    assert!(!cluster.auto_selectable, "perceptual is review-only");
    assert_eq!(
        rel_member_paths(cluster, &root_canon),
        vec![
            "photo1.heic".to_string(),
            "photo2.heif".to_string(),
            "photo3.avif".to_string(),
            "photo4.avif".to_string()
        ]
    );
    assert!(cluster.max_hamming.unwrap_or(99) <= 24);
    assert!(
        report
            .errors
            .iter()
            .any(|issue| issue.path.ends_with("broken.avif") && issue.error.contains("AVIF")),
        "malformed AVIF must surface as a per-file error: {:?}",
        report.errors
    );

    let plain =
        scan_live_duplicates(std::slice::from_ref(&root), &options(false)).expect("plain scan");
    assert!(
        plain.perceptual_clusters.is_empty(),
        "perceptual clusters must be empty when disabled"
    );
    assert!(
        plain
            .errors
            .iter()
            .all(|issue| !issue.path.ends_with("broken.avif")),
        "disabled perceptual scanning must not decode AVIFs: {:?}",
        plain.errors
    );
}

#[test]
fn perceptual_clusters_av1_matroska_and_skips_video_only() {
    let work = workdir("perceptual-av1-matroska");
    let root = work.join("video-mkv");
    write(&root.join("clip1.webm"), &physical("gradient-64-av1.webm"));
    write(&root.join("clip2.mkv"), &physical("gradient-32-av1.webm"));
    // The video-only fixture's 1-byte VP9 frame is malformed; retag its
    // track to the unsupported V_VP8 codec to exercise the skip path.
    let mut unsupported = physical("video-only-vp9.webm");
    let positions: Vec<usize> = unsupported
        .windows(5)
        .enumerate()
        .filter(|(_, window)| *window == b"V_VP9")
        .map(|(index, _)| index)
        .collect();
    assert!(!positions.is_empty(), "fixture must contain V_VP9");
    for position in positions {
        unsupported[position..position + 5].copy_from_slice(b"V_VP8");
    }
    write(&root.join("video-only.webm"), &unsupported);
    let root_canon = fs::canonicalize(&root).expect("canonical Matroska video root");
    let report =
        scan_live_duplicates(std::slice::from_ref(&root), &options(true)).expect("webm scan");
    assert_eq!(report.perceptual_clusters.len(), 1, "{report:?}");
    let cluster = &report.perceptual_clusters[0];
    assert_eq!(cluster.kind, DuplicateKind::Perceptual);
    assert!(!cluster.auto_selectable, "perceptual is review-only");
    assert_eq!(
        rel_member_paths(cluster, &root_canon),
        vec!["clip1.webm".to_string(), "clip2.mkv".to_string()]
    );
    assert!(cluster.max_hamming.unwrap_or(99) <= 24);
    assert!(
        cluster
            .evidence
            .iter()
            .any(|item| item.kind == "perceptual" && item.detail.contains("video keyframe")),
        "video evidence missing: {:?}",
        cluster.evidence
    );
    assert!(
        report.errors.is_empty(),
        "video-only non-AV1 Matroska must be skipped without errors: {:?}",
        report.errors
    );
}

#[test]
fn perceptual_clusters_av1_video_and_keeps_kinds_separate() {
    let work = workdir("perceptual-av1-video");
    let root = work.join("video");
    write(&root.join("clip1.mp4"), &physical("gradient-64-av1.mp4"));
    write(&root.join("clip2.m4v"), &physical("gradient-32-av1.mp4"));
    write(&root.join("still.ppm"), &ppm(64, 64, false));
    // Same container with the `av01` sample entries retagged `jpeg`: an
    // unsupported track is skipped, not fingerprinted and not an error.
    {
        let mut non_av1 = physical("gradient-64-av1.mp4");
        let positions: Vec<usize> = non_av1
            .windows(4)
            .enumerate()
            .filter(|(_, window)| *window == b"av01")
            .map(|(index, _)| index)
            .collect();
        assert!(!positions.is_empty(), "fixture must contain av01 markers");
        for position in positions {
            non_av1[position..position + 4].copy_from_slice(b"jpeg");
        }
        write(&root.join("other.mp4"), &non_av1);
    }
    let root_canon = fs::canonicalize(&root).expect("canonical video root");
    let report =
        scan_live_duplicates(std::slice::from_ref(&root), &options(true)).expect("video scan");
    assert_eq!(report.perceptual_clusters.len(), 1, "{report:?}");
    let cluster = &report.perceptual_clusters[0];
    assert_eq!(cluster.kind, DuplicateKind::Perceptual);
    assert!(!cluster.auto_selectable, "perceptual is review-only");
    assert_eq!(
        rel_member_paths(cluster, &root_canon),
        vec!["clip1.mp4".to_string(), "clip2.m4v".to_string()]
    );
    assert!(cluster.max_hamming.unwrap_or(99) <= 24);
    assert!(
        cluster
            .evidence
            .iter()
            .any(|item| item.kind == "perceptual" && item.detail.contains("video keyframe")),
        "video evidence missing: {:?}",
        cluster.evidence
    );
    assert!(
        report.errors.is_empty(),
        "skipped non-AV1 video and valid AV1 clips must not error: {:?}",
        report.errors
    );
}

#[test]
fn perceptual_clusters_heic_and_avif_sequences() {
    let work = workdir("perceptual-sequences");
    let root = work.join("sequences");
    write(
        &root.join("burst1.heics"),
        &physical("gradient-64-sequence.heics"),
    );
    write(
        &root.join("burst2.heics"),
        &physical("gradient-32-sequence-only.heics"),
    );
    write(&root.join("anim1.avis"), &physical("gradient-64-avis.avis"));
    write(&root.join("anim2.avis"), &physical("gradient-32-avis.avis"));
    let root_canon = fs::canonicalize(&root).expect("canonical sequence root");
    let report =
        scan_live_duplicates(std::slice::from_ref(&root), &options(true)).expect("sequence scan");
    assert_eq!(report.perceptual_clusters.len(), 1, "{report:?}");
    let cluster = &report.perceptual_clusters[0];
    assert_eq!(cluster.kind, DuplicateKind::Perceptual);
    assert!(!cluster.auto_selectable, "perceptual is review-only");
    assert_eq!(
        rel_member_paths(cluster, &root_canon),
        vec![
            "anim1.avis".to_string(),
            "anim2.avis".to_string(),
            "burst1.heics".to_string(),
            "burst2.heics".to_string(),
        ]
    );
    assert!(cluster.max_hamming.unwrap_or(99) <= 24);
    assert!(
        report.errors.is_empty(),
        "valid sequences must not surface errors: {:?}",
        report.errors
    );
}

#[test]
fn perceptual_clusters_hevc_vp9_and_h264_video() {
    let work = workdir("perceptual-video-codecs");
    let root = work.join("video-codecs");
    write(&root.join("hevc1.mp4"), &physical("gradient-64-hevc.mp4"));
    write(&root.join("hevc2.mkv"), &physical("gradient-32-hevc.mkv"));
    write(&root.join("vp91.webm"), &physical("gradient-64-vp9.webm"));
    write(&root.join("vp92.webm"), &physical("gradient-32-vp9.webm"));
    write(&root.join("vp91.mp4"), &physical("gradient-64-vp9.mp4"));
    write(&root.join("vp92.mp4"), &physical("gradient-32-vp9.mp4"));
    write(&root.join("h2641.mp4"), &physical("gradient-64-h264.mp4"));
    write(&root.join("h2642.mkv"), &physical("gradient-32-h264.mkv"));
    let root_canon = fs::canonicalize(&root).expect("canonical video codec root");
    let report =
        scan_live_duplicates(std::slice::from_ref(&root), &options(true)).expect("codec scan");
    assert_eq!(report.perceptual_clusters.len(), 1, "{report:?}");
    let cluster = &report.perceptual_clusters[0];
    assert_eq!(cluster.kind, DuplicateKind::Perceptual);
    assert!(!cluster.auto_selectable, "perceptual is review-only");
    assert_eq!(
        rel_member_paths(cluster, &root_canon),
        vec![
            "h2641.mp4".to_string(),
            "h2642.mkv".to_string(),
            "hevc1.mp4".to_string(),
            "hevc2.mkv".to_string(),
            "vp91.mp4".to_string(),
            "vp91.webm".to_string(),
            "vp92.mp4".to_string(),
            "vp92.webm".to_string(),
        ]
    );
    assert!(cluster.max_hamming.unwrap_or(99) <= 24);
    assert!(
        cluster
            .evidence
            .iter()
            .any(|item| item.kind == "perceptual" && item.detail.contains("video keyframe")),
        "video evidence missing: {:?}",
        cluster.evidence
    );
    assert!(
        report.errors.is_empty(),
        "valid video codecs must not surface errors: {:?}",
        report.errors
    );
}

#[test]
fn perceptual_clusters_rotated_images_are_near() {
    let work = workdir("perceptual-rotation");
    let root = work.join("rotated");
    let base = ppm(64, 64, false);
    write(&root.join("photo.ppm"), &base);
    write(&root.join("rotated90.ppm"), &rotate_ppm(&base, 64, 64, 1));
    write(&root.join("rotated180.ppm"), &rotate_ppm(&base, 64, 64, 2));
    write(&root.join("rotated270.ppm"), &rotate_ppm(&base, 64, 64, 3));
    let root_canon = fs::canonicalize(&root).expect("canonical rotation root");
    let report =
        scan_live_duplicates(std::slice::from_ref(&root), &options(true)).expect("rotation scan");
    assert_eq!(report.perceptual_clusters.len(), 1, "{report:?}");
    let cluster = &report.perceptual_clusters[0];
    assert_eq!(
        rel_member_paths(cluster, &root_canon),
        vec![
            "photo.ppm".to_string(),
            "rotated180.ppm".to_string(),
            "rotated270.ppm".to_string(),
            "rotated90.ppm".to_string()
        ]
    );
    assert_eq!(cluster.max_hamming, Some(0));
}

#[test]
#[allow(clippy::too_many_lines)]
fn perceptual_clusters_audio_files_and_does_not_mix_with_images() {
    let work = workdir("perceptual-audio");
    let root = work.join("audio");
    let melody = [261.63, 293.66, 329.63, 349.23, 392.0, 440.0, 493.88, 523.25];
    let base_samples = sine_notes(&melody, 0.18, 16_000);
    write(&root.join("melody.wav"), &wav_pcm16(16_000, &base_samples));
    let transposed: Vec<f64> = melody.iter().map(|f| f * 2f64.powf(5.0 / 12.0)).collect();
    write(
        &root.join("transposed.wav"),
        &wav_pcm16(16_000, &sine_notes(&transposed, 0.18, 16_000)),
    );
    let quieter: Vec<f32> = base_samples.iter().map(|sample| sample * 0.35).collect();
    write(&root.join("quiet.wav"), &wav_pcm16(16_000, &quieter));
    write(&root.join("melody.flac"), &physical("audio/melody.flac"));
    let different: Vec<f64> = melody.iter().rev().copied().collect();
    write(
        &root.join("different.wav"),
        &wav_pcm16(16_000, &sine_notes(&different, 0.18, 16_000)),
    );
    // A visually different image in the same folder must not join the audio cluster.
    write(&root.join("photo.ppm"), &ppm(64, 64, false));
    write(&root.join("broken.wav"), b"RIFF\x10\x00\x00\x00WAVEfmt ");
    let root_canon = fs::canonicalize(&root).expect("canonical audio root");
    let report =
        scan_live_duplicates(std::slice::from_ref(&root), &options(true)).expect("audio scan");
    assert_eq!(report.perceptual_clusters.len(), 1, "{report:?}");
    let cluster = &report.perceptual_clusters[0];
    assert_eq!(cluster.kind, DuplicateKind::Perceptual);
    assert!(!cluster.auto_selectable, "perceptual is review-only");
    assert_eq!(
        rel_member_paths(cluster, &root_canon),
        vec![
            "melody.flac".to_string(),
            "melody.wav".to_string(),
            "quiet.wav".to_string(),
            "transposed.wav".to_string()
        ],
        "transposed/volume-scaled melody and its FLAC copy cluster; the reversed melody and image do not"
    );
    assert!(cluster.max_hamming.unwrap_or(99) <= 24);
    assert!(
        cluster.evidence.iter().any(|item| item.kind == "perceptual"
            && item.detail.contains("audio fingerprint")
            && item.detail.contains("Hamming")),
        "audio evidence missing: {:?}",
        cluster.evidence
    );
    assert!(
        report
            .errors
            .iter()
            .any(|issue| issue.path.ends_with("broken.wav") && issue.error.contains("WAV")),
        "malformed WAV must surface as a per-file error: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .all(|issue| !issue.path.ends_with("photo.ppm")),
        "image must decode cleanly: {:?}",
        report.errors
    );

    // Compressed audio fixtures all decode through the same scanner path.
    let compressed_root = work.join("compressed");
    for (name, fixture) in [
        ("melody.mp3", "audio/melody.mp3"),
        ("melody.m4a", "audio/melody.m4a"),
        ("melody.ogg", "audio/melody.ogg"),
        ("melody.aac", "audio/melody.aac"),
        ("melody-alac.m4a", "audio/melody-alac.m4a"),
        ("melody.opus", "audio/melody.opus"),
        ("melody-adpcm-ima.wav", "audio/melody-adpcm-ima.wav"),
        ("melody-adpcm-ms.wav", "audio/melody-adpcm-ms.wav"),
        ("melody-adpcm-caf.caf", "audio/melody-adpcm-caf.caf"),
        ("melody.mka", "audio/melody.mka"),
        ("melody.webm", "audio/melody.webm"),
    ] {
        write(&compressed_root.join(name), &physical(fixture));
    }
    let compressed = scan_live_duplicates(std::slice::from_ref(&compressed_root), &options(true))
        .expect("compressed scan");
    assert_eq!(compressed.perceptual_clusters.len(), 1, "{compressed:?}");
    assert_eq!(compressed.perceptual_clusters[0].members.len(), 11);
    assert!(compressed.errors.is_empty(), "{:?}", compressed.errors);
}

#[test]
fn filters_and_bounds_apply_to_vault_snapshots_too() {
    let work = workdir("vault-filters");
    let (vault, _src_a, _src_b, _shared, _near) = build_cross_snapshot_vault(&work);
    let mut txt_only = options(false);
    txt_only.extensions = vec!["txt".to_string()];
    let report = scan_vault_duplicates(&vault, &[], &txt_only).expect("filtered vault");
    assert_eq!(report.files_scanned, 0);
    assert!(report.exact_clusters.is_empty(), "expected empty");
    assert!(report.skipped_filtered >= 6);

    let mut capped_opts = options(false);
    capped_opts.max_files = Some(2);
    let capped = scan_vault_duplicates(&vault, &[], &capped_opts).expect("capped vault");
    assert!(capped.truncated);
    assert_eq!(capped.files_scanned, 2);

    let mut max_small = options(false);
    max_small.max_file_size = Some(100_000);
    let small = scan_vault_duplicates(&vault, &[], &max_small).expect("small vault");
    assert_eq!(small.files_scanned, 2, "only-a.bin and only-b.bin");
    assert!(small.skipped_oversized >= 4);

    let mut invalid = options(false);
    invalid.min_jaccard = 0.0;
    assert!(matches!(
        scan_vault_duplicates(&vault, &[], &invalid),
        Err(VaultError::InvalidInput(_))
    ));
    let mut bad_perceptual = options(true);
    bad_perceptual.perceptual_max_distance = 200;
    assert!(matches!(
        scan_vault_duplicates(&vault, &[], &bad_perceptual),
        Err(VaultError::InvalidInput(_))
    ));
}
