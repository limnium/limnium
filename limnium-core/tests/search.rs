//! Snapshot-wide search and time-travel queries (#113): filename, path,
//! metadata, and opt-in content search; filters; version history;
//! deterministic ordering; bounded content reads and secret redaction.

#![allow(clippy::too_many_lines)] // one fixture-driven scenario per test

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use limnium_core::search::{HistoryOptions, MatchField, SearchChange, SearchKind, SearchQuery};
use limnium_core::{NodeKind, SnapshotOptions, Vault, VaultError};

const BASE_MS: u64 = 1_767_225_600_000; // 2026-01-01T00:00:00Z
const DAY_MS: u64 = 86_400_000;

const THESIS_V1: &str = "thesis draft one needle\n";
const THESIS_V2: &str = "thesis draft two needle, longer\n";
const NOTES_V1: &str = "meeting notes alpha\n";
const NOTES_V2: &str = "meeting notes beta, expanded\n";
const PLAN: &str = "plan needle appears\n";
const DRAFT: &str = "cache needle\n";
const OLD: &str = "to be removed\n";
const SECRET: &str = "APP_PASSWORD=needle-in-secret\n";
const LARGE_HEADER: &str = "large content header bigfileword\n";

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-search-test-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn long_text() -> Vec<u8> {
    let mut text = "x".repeat(200);
    text.push_str("tailword");
    text.push_str(&"y".repeat(50));
    text.into_bytes()
}

fn large_text() -> Vec<u8> {
    let mut text = String::from(LARGE_HEADER);
    for i in 0..400 {
        let _ = writeln!(text, "filler line {i:04} abcdefghijklmnopqrstuvwxyz");
    }
    text.into_bytes()
}

fn photo_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8, b'P', 0u8, b'N'];
    bytes.extend_from_slice(b"needle binary payload");
    bytes.resize(1024, 0u8);
    bytes
}

struct Fixture {
    work: PathBuf,
    vault: Vault,
    src_canon: String,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.work);
    }
}

fn build_fixture(name: &str) -> Fixture {
    let work = workdir(name);
    let vault_dir = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(src.join("docs")).expect("docs dir");
    fs::create_dir_all(src.join("photos")).expect("photos dir");
    fs::create_dir_all(src.join("secrets")).expect("secrets dir");

    fs::write(src.join("docs/thesis.ch"), THESIS_V1).expect("thesis");
    fs::write(src.join("docs/notes.md"), NOTES_V1).expect("notes");
    fs::write(src.join("docs/old.txt"), OLD).expect("old");
    fs::write(src.join("docs/long.txt"), long_text()).expect("long");
    fs::write(src.join("docs/large.txt"), large_text()).expect("large");
    fs::write(src.join("photos/photo.bin"), photo_bytes()).expect("photo");
    fs::write(src.join("secrets/.env"), SECRET).expect("secret");

    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let clock = Arc::new(AtomicU64::new(BASE_MS));
    let clock_view = Arc::clone(&clock);
    vault.set_clock(move || clock_view.load(Ordering::SeqCst));

    // Snapshot 1: nightly.
    clock.store(BASE_MS, Ordering::SeqCst);
    vault
        .snapshot(&src, "nightly", &SnapshotOptions::default())
        .expect("snapshot 1");

    // Snapshot 2: manual — edit thesis, remove old, add plan + draft.
    fs::write(src.join("docs/thesis.ch"), THESIS_V2).expect("thesis v2");
    fs::remove_file(src.join("docs/old.txt")).expect("remove old");
    fs::write(src.join("docs/plan.txt"), PLAN).expect("plan");
    fs::write(src.join("docs/draft.tmp"), DRAFT).expect("draft");
    clock.store(BASE_MS + DAY_MS, Ordering::SeqCst);
    vault
        .snapshot(&src, "manual", &SnapshotOptions::default())
        .expect("snapshot 2");

    // Snapshot 3: nightly — thesis unchanged, notes edited.
    fs::write(src.join("docs/notes.md"), NOTES_V2).expect("notes v2");
    clock.store(BASE_MS + 2 * DAY_MS, Ordering::SeqCst);
    vault
        .snapshot(&src, "nightly", &SnapshotOptions::default())
        .expect("snapshot 3");

    let src_canon = fs::canonicalize(&src)
        .expect("canonical src")
        .to_string_lossy()
        .to_string();
    Fixture {
        work,
        vault,
        src_canon,
    }
}

fn query(text: &str) -> SearchQuery {
    SearchQuery {
        query: text.to_string(),
        ..SearchQuery::default()
    }
}

#[test]
fn filename_path_and_version_runs_are_ranked_and_deterministic() {
    let mut fixture = build_fixture("versions");
    let report = fixture.vault.search(&query("thesis")).expect("search");
    assert_eq!(report.total_hits, 2, "{report:#?}");
    assert_eq!(report.returned, 2);
    assert!(!report.truncated);
    assert_eq!(report.snapshots_total, 3);
    assert_eq!(report.snapshots_scanned, 3);

    let v1 = &report.hits[0];
    let v2 = &report.hits[1];
    for hit in &report.hits {
        assert_eq!(hit.path, "docs/thesis.ch");
        assert_eq!(hit.name, "thesis.ch");
        assert_eq!(hit.kind, NodeKind::File);
        assert_eq!(hit.source, fixture.src_canon);
        assert_eq!(hit.matched, vec![MatchField::Filename, MatchField::Path]);
        assert!(hit.snippet.is_none());
    }
    assert_eq!(v1.first_seq, 1);
    assert_eq!(v1.last_seq, 1);
    assert_eq!(v1.snapshots, vec![1]);
    assert_eq!(v1.snapshot_count, 1);
    assert_eq!(v1.size, THESIS_V1.len() as u64);
    assert_eq!(v1.change, SearchChange::Added);
    assert_eq!(v1.previous_size, None);
    assert_eq!(v1.delta_bytes, 0);
    assert_eq!(v1.first_seen_ms, BASE_MS);

    assert_eq!(v2.first_seq, 2);
    assert_eq!(v2.last_seq, 3);
    assert_eq!(v2.snapshots, vec![2, 3]);
    assert_eq!(v2.snapshot_count, 2);
    assert_eq!(v2.size, THESIS_V2.len() as u64);
    assert_eq!(v2.change, SearchChange::Changed);
    assert_eq!(v2.previous_size, Some(THESIS_V1.len() as u64));
    assert_eq!(
        v2.delta_bytes,
        THESIS_V2.len() as i64 - THESIS_V1.len() as i64
    );
    assert_eq!(v2.first_seen_ms, BASE_MS + DAY_MS);
    assert_eq!(v2.last_seen_ms, BASE_MS + 2 * DAY_MS);
    assert_eq!(v1.score, v2.score, "same field match quality");
    assert!(v1.score >= 80 + 40, "name+path score: {}", v1.score);

    // Ranking: exact filename outranks prefix/substring matches.
    let exact = fixture
        .vault
        .search(&query("thesis.ch"))
        .expect("exact search");
    let prefix = fixture.vault.search(&query("thes")).expect("prefix search");
    assert!(exact.hits[0].score > prefix.hits[0].score);

    // Same query twice: byte-identical results, deterministic ordering.
    let again = fixture
        .vault
        .search(&query("thesis"))
        .expect("search again");
    assert_eq!(report, again);

    // Limit applies after ranking and reports truncation.
    let limited = fixture
        .vault
        .search(&SearchQuery {
            query: "thesis".to_string(),
            limit: Some(1),
            ..SearchQuery::default()
        })
        .expect("limited");
    assert_eq!(limited.total_hits, 2);
    assert_eq!(limited.returned, 1);
    assert_eq!(limited.limit, 1);
    assert!(limited.truncated);
    assert_eq!(limited.hits, vec![v1.clone()]);

    // No matches is a successful empty report.
    let none = fixture.vault.search(&query("zzz-nothing")).expect("none");
    assert_eq!(none.total_hits, 0);
    assert!(none.hits.is_empty(), "expected empty");
}

#[test]
fn filters_narrow_results() {
    let mut fixture = build_fixture("filters");

    // Path prefix/glob.
    let notes = fixture
        .vault
        .search(&SearchQuery {
            query: "notes".to_string(),
            path: Some("docs".to_string()),
            ..SearchQuery::default()
        })
        .expect("path prefix");
    assert_eq!(notes.hits.len(), 2, "{notes:#?}");
    assert!(notes.hits.iter().all(|hit| hit.path == "docs/notes.md"));
    let glob = fixture
        .vault
        .search(&SearchQuery {
            query: "notes".to_string(),
            path: Some("docs/*.md".to_string()),
            ..SearchQuery::default()
        })
        .expect("path glob");
    assert_eq!(glob.hits.len(), 2);
    let other_glob = fixture
        .vault
        .search(&SearchQuery {
            query: "notes".to_string(),
            path: Some("photos/*".to_string()),
            ..SearchQuery::default()
        })
        .expect("other glob");
    assert!(other_glob.hits.is_empty(), "expected empty");

    // Extension filter is case-insensitive and normalizes a leading dot.
    let ch = fixture
        .vault
        .search(&SearchQuery {
            query: "thesis".to_string(),
            extension: Some(".CH".to_string()),
            ..SearchQuery::default()
        })
        .expect("extension");
    assert_eq!(ch.total_hits, 2);
    let md_only = fixture
        .vault
        .search(&SearchQuery {
            query: "thesis".to_string(),
            extension: Some("md".to_string()),
            ..SearchQuery::default()
        })
        .expect("extension mismatch");
    assert!(md_only.hits.is_empty(), "expected empty");

    // Kind filter.
    let dirs = fixture
        .vault
        .search(&SearchQuery {
            query: "docs".to_string(),
            kind: Some(SearchKind::Dir),
            ..SearchQuery::default()
        })
        .expect("dirs");
    assert!(!dirs.hits.is_empty(), "expected empty");
    assert!(dirs.hits.iter().all(|hit| hit.kind == NodeKind::Dir));
    let notes_dir = fixture
        .vault
        .search(&SearchQuery {
            query: "notes".to_string(),
            kind: Some(SearchKind::Dir),
            ..SearchQuery::default()
        })
        .expect("notes dir");
    assert!(notes_dir.hits.is_empty(), "expected empty");
    let note_files = fixture
        .vault
        .search(&SearchQuery {
            query: "notes".to_string(),
            kind: Some(SearchKind::File),
            ..SearchQuery::default()
        })
        .expect("notes files");
    assert_eq!(note_files.hits.len(), 2);

    // Size range (inclusive).
    let min_v2 = fixture
        .vault
        .search(&SearchQuery {
            query: "thesis".to_string(),
            min_size: Some(THESIS_V2.len() as u64),
            ..SearchQuery::default()
        })
        .expect("min size");
    assert_eq!(min_v2.total_hits, 1);
    assert_eq!(min_v2.hits[0].change, SearchChange::Changed);
    let max_v1 = fixture
        .vault
        .search(&SearchQuery {
            query: "thesis".to_string(),
            max_size: Some(THESIS_V1.len() as u64),
            ..SearchQuery::default()
        })
        .expect("max size");
    assert_eq!(max_v1.total_hits, 1);
    assert_eq!(max_v1.hits[0].change, SearchChange::Added);

    // Tag filter: plan exists only from snapshot 2 (tag manual).
    let manual = fixture
        .vault
        .search(&SearchQuery {
            query: "plan".to_string(),
            tag: Some("manual".to_string()),
            ..SearchQuery::default()
        })
        .expect("tag");
    assert_eq!(manual.total_hits, 1);
    assert_eq!(manual.snapshots_scanned, 1);
    assert_eq!(manual.hits[0].first_seq, 2);
    assert_eq!(manual.hits[0].snapshots, vec![2]);
    let nightly = fixture
        .vault
        .search(&SearchQuery {
            query: "notes".to_string(),
            tag: Some("nightly".to_string()),
            ..SearchQuery::default()
        })
        .expect("tag nightly");
    assert!(nightly
        .hits
        .iter()
        .all(|hit| hit.snapshots.iter().all(|seq| *seq != 2)));

    // Snapshot sequence range.
    let only3 = fixture
        .vault
        .search(&SearchQuery {
            query: "notes".to_string(),
            seq_from: Some(3),
            seq_to: Some(3),
            ..SearchQuery::default()
        })
        .expect("seq range");
    assert_eq!(only3.snapshots_scanned, 1);
    assert_eq!(only3.total_hits, 1);
    assert_eq!(only3.hits[0].first_seq, 3);
    assert_eq!(only3.hits[0].size, NOTES_V2.len() as u64);
    assert_eq!(only3.hits[0].change, SearchChange::Added);

    // Date range: only the snapshot at BASE_MS + DAY_MS.
    let dated = fixture
        .vault
        .search(&SearchQuery {
            query: "thesis".to_string(),
            since_ms: Some(BASE_MS + DAY_MS),
            until_ms: Some(BASE_MS + DAY_MS),
            ..SearchQuery::default()
        })
        .expect("date range");
    assert_eq!(dated.snapshots_scanned, 1);
    assert_eq!(dated.total_hits, 1);
    assert_eq!(dated.hits[0].first_seq, 2);
    assert_eq!(dated.hits[0].size, THESIS_V2.len() as u64);

    // Source filter: matching canonical/prefix source and a miss.
    let by_source = fixture
        .vault
        .search(&SearchQuery {
            query: "thesis".to_string(),
            source: Some(fixture.src_canon.clone()),
            ..SearchQuery::default()
        })
        .expect("source");
    assert_eq!(by_source.total_hits, 2);
    let by_suffix = fixture
        .vault
        .search(&SearchQuery {
            query: "thesis".to_string(),
            source: Some("src".to_string()),
            ..SearchQuery::default()
        })
        .expect("source suffix");
    assert_eq!(by_suffix.total_hits, 2);
    let other_source = fixture
        .vault
        .search(&SearchQuery {
            query: "thesis".to_string(),
            source: Some("/nonexistent/source".to_string()),
            ..SearchQuery::default()
        })
        .expect("other source");
    assert!(other_source.hits.is_empty(), "expected empty");
    assert_eq!(other_source.snapshots_scanned, 0);

    // Exclude patterns remove matching paths from results.
    let draft = fixture.vault.search(&query("draft")).expect("draft");
    assert_eq!(draft.total_hits, 1);
    assert_eq!(draft.hits[0].path, "docs/draft.tmp");
    let excluded = fixture
        .vault
        .search(&SearchQuery {
            query: "draft".to_string(),
            exclude: vec!["*.tmp".to_string()],
            ..SearchQuery::default()
        })
        .expect("exclude");
    assert!(excluded.hits.is_empty(), "expected empty");

    // Metadata search is opt-in: the tag "manual" matches only with it.
    assert!(
        fixture
            .vault
            .search(&query("manual"))
            .expect("no meta")
            .hits
            .is_empty(),
        "expected empty"
    );
    let meta = fixture
        .vault
        .search(&SearchQuery {
            query: "manual".to_string(),
            metadata: true,
            ..SearchQuery::default()
        })
        .expect("metadata");
    assert!(!meta.hits.is_empty(), "expected empty");
    assert!(meta
        .hits
        .iter()
        .all(|hit| hit.matched.contains(&MatchField::Metadata)));
    let plan = meta
        .hits
        .iter()
        .find(|hit| hit.path == "docs/plan.txt")
        .expect("plan metadata hit");
    assert_eq!(plan.first_seq, 2);
    assert_eq!(plan.snapshots, vec![2, 3]);
}

#[test]
fn content_search_is_opt_in_bounded_and_redacts_secrets() {
    let mut fixture = build_fixture("content");

    // Default search (no --content): payload text is not matched.
    let off = fixture.vault.search(&query("needle")).expect("off");
    assert!(off.hits.is_empty(), "expected empty");
    assert!(!off.content_enabled);
    assert_eq!(off.content_scanned_files, 0);
    assert_eq!(off.content_scanned_bytes, 0);

    let report = fixture
        .vault
        .search(&SearchQuery {
            query: "needle".to_string(),
            content: true,
            ..SearchQuery::default()
        })
        .expect("content");
    assert!(report.content_enabled);
    assert!(report.content_scanned_bytes > 0);
    assert!(!report.content_truncated);

    // Deterministic content-hit ordering: score ties -> path then first_seq.
    let keys: Vec<(&str, u64)> = report
        .hits
        .iter()
        .map(|hit| (hit.path.as_str(), hit.first_seq))
        .collect();
    assert_eq!(
        keys,
        vec![
            ("docs/draft.tmp", 2),
            ("docs/plan.txt", 2),
            ("docs/thesis.ch", 1),
            ("docs/thesis.ch", 2),
        ],
        "{report:#?}"
    );
    for hit in &report.hits {
        assert_eq!(hit.matched, vec![MatchField::Content]);
        let snippet = hit.snippet.as_deref().expect("snippet");
        assert!(
            snippet.to_lowercase().contains("needle"),
            "snippet: {snippet}"
        );
        assert!(!hit.content_truncated);
        assert_eq!(hit.score, 10);
    }
    // Secret path was redacted, binary photo was skipped, large sliced
    // file payload was read through the slab source.
    assert_eq!(report.content_redacted_files, 1, "{report:#?}");
    assert_eq!(report.content_skipped_binary, 1, "{report:#?}");
    assert!(report.hits.iter().all(|hit| hit.path != "secrets/.env"));
    let again = fixture
        .vault
        .search(&SearchQuery {
            query: "needle".to_string(),
            content: true,
            ..SearchQuery::default()
        })
        .expect("content again");
    assert_eq!(report, again);

    // Opting in to secrets finds the secret file too.
    let with_secrets = fixture
        .vault
        .search(&SearchQuery {
            query: "needle-in-secret".to_string(),
            content: true,
            include_secrets: true,
            ..SearchQuery::default()
        })
        .expect("include secrets");
    assert_eq!(with_secrets.content_redacted_files, 0);
    let secret_hit = with_secrets
        .hits
        .iter()
        .find(|hit| hit.path == "secrets/.env")
        .expect("secret hit when opted in");
    assert!(secret_hit
        .snippet
        .as_deref()
        .is_some_and(|s| s.contains("needle-in-secret")));
    let redacted = fixture
        .vault
        .search(&SearchQuery {
            query: "needle-in-secret".to_string(),
            content: true,
            ..SearchQuery::default()
        })
        .expect("redacted default");
    assert!(redacted.hits.is_empty(), "expected empty");
    assert_eq!(redacted.content_redacted_files, 1);

    // Content larger than the inline ceiling (slice-backed payload).
    let large = fixture
        .vault
        .search(&SearchQuery {
            query: "bigfileword".to_string(),
            content: true,
            ..SearchQuery::default()
        })
        .expect("large content");
    assert_eq!(large.total_hits, 1, "{large:#?}");
    assert_eq!(large.hits[0].path, "docs/large.txt");
    assert_eq!(large.hits[0].first_seq, 1);
    assert_eq!(large.hits[0].snapshots, vec![1, 2, 3]);

    // Per-file prefix bound: hidden beyond the inspected prefix until
    // the bound reaches it; then marked as a truncated-prefix hit.
    let hidden_short = fixture
        .vault
        .search(&SearchQuery {
            query: "tailword".to_string(),
            content: true,
            content_max_file_bytes: Some(100),
            ..SearchQuery::default()
        })
        .expect("short prefix");
    assert!(hidden_short.hits.is_empty(), "expected empty");
    let hidden_truncated = fixture
        .vault
        .search(&SearchQuery {
            query: "tailword".to_string(),
            content: true,
            content_max_file_bytes: Some(215),
            ..SearchQuery::default()
        })
        .expect("truncated prefix");
    assert_eq!(hidden_truncated.total_hits, 1, "{hidden_truncated:#?}");
    assert_eq!(hidden_truncated.hits[0].path, "docs/long.txt");
    assert!(hidden_truncated.hits[0].content_truncated);
    let hidden_full = fixture
        .vault
        .search(&SearchQuery {
            query: "tailword".to_string(),
            content: true,
            ..SearchQuery::default()
        })
        .expect("full prefix");
    assert_eq!(hidden_full.total_hits, 1);
    assert!(!hidden_full.hits[0].content_truncated);

    // Total budget bound: once spent, no further payload is read and
    // the report says so loudly.
    let budget = fixture
        .vault
        .search(&SearchQuery {
            query: "needle".to_string(),
            content: true,
            content_budget_bytes: Some(8),
            ..SearchQuery::default()
        })
        .expect("budget");
    assert!(budget.content_truncated);
    assert!(budget.hits.is_empty(), "expected empty");
    assert!(budget.content_scanned_bytes <= 8);
    assert!(budget.content_scanned_files >= 1);
}

#[test]
fn content_search_reports_clear_errors() {
    let mut fixture = build_fixture("errors");
    let empty = fixture
        .vault
        .search(&query("   "))
        .expect_err("empty query");
    assert!(matches!(empty, VaultError::InvalidSearch(_)), "{empty:?}");
    let inverted_seq = fixture
        .vault
        .search(&SearchQuery {
            query: "thesis".to_string(),
            seq_from: Some(3),
            seq_to: Some(1),
            ..SearchQuery::default()
        })
        .expect_err("seq range");
    assert!(matches!(inverted_seq, VaultError::InvalidSearch(_)));
    let inverted_size = fixture
        .vault
        .search(&SearchQuery {
            query: "thesis".to_string(),
            min_size: Some(10),
            max_size: Some(1),
            ..SearchQuery::default()
        })
        .expect_err("size range");
    assert!(matches!(inverted_size, VaultError::InvalidSearch(_)));
    let zero_limit = fixture
        .vault
        .search(&SearchQuery {
            query: "thesis".to_string(),
            limit: Some(0),
            ..SearchQuery::default()
        })
        .expect_err("zero limit");
    assert!(matches!(zero_limit, VaultError::InvalidSearch(_)));
    let empty_path = fixture
        .vault
        .search(&SearchQuery {
            query: "thesis".to_string(),
            path: Some("  ".to_string()),
            ..SearchQuery::default()
        })
        .expect_err("empty path filter");
    assert!(matches!(empty_path, VaultError::InvalidSearch(_)));
    let empty_extension = fixture
        .vault
        .search(&SearchQuery {
            query: "thesis".to_string(),
            extension: Some(".".to_string()),
            ..SearchQuery::default()
        })
        .expect_err("empty extension");
    assert!(matches!(empty_extension, VaultError::InvalidSearch(_)));
    let zero_budget = fixture
        .vault
        .search(&SearchQuery {
            query: "needle".to_string(),
            content: true,
            content_budget_bytes: Some(0),
            ..SearchQuery::default()
        })
        .expect_err("zero budget");
    assert!(matches!(zero_budget, VaultError::InvalidSearch(_)));
    // The vault handle remains usable after rejected queries.
    assert_eq!(
        fixture
            .vault
            .search(&query("thesis"))
            .expect("still works")
            .total_hits,
        2
    );
}

#[test]
fn path_history_groups_unchanged_snapshots_into_versions() {
    let fixture = build_fixture("history");

    let history = fixture
        .vault
        .path_history("docs/notes.md")
        .expect("history");
    assert_eq!(history.path, "docs/notes.md");
    assert_eq!(history.snapshots_scanned, 3);
    assert_eq!(history.versions.len(), 2, "{history:#?}");
    let v1 = &history.versions[0];
    let v2 = &history.versions[1];
    assert_eq!(v1.source, fixture.src_canon);
    assert_eq!(v1.first_seq, 1);
    assert_eq!(v1.last_seq, 2);
    assert_eq!(v1.snapshots, vec![1, 2]);
    assert_eq!(v1.snapshot_count, 2);
    assert_eq!(v1.size, NOTES_V1.len() as u64);
    assert_eq!(v1.change, SearchChange::Added);
    assert_eq!(v1.previous_size, None);
    assert_eq!(v1.delta_bytes, 0);
    assert_eq!(v2.first_seq, 3);
    assert_eq!(v2.last_seq, 3);
    assert_eq!(v2.snapshots, vec![3]);
    assert_eq!(v2.size, NOTES_V2.len() as u64);
    assert_eq!(v2.change, SearchChange::Changed);
    assert_eq!(v2.previous_size, Some(NOTES_V1.len() as u64));
    assert_eq!(
        v2.delta_bytes,
        NOTES_V2.len() as i64 - NOTES_V1.len() as i64
    );

    // Leading slash normalizes like ls/cat/restore paths.
    assert_eq!(
        fixture
            .vault
            .path_history("/docs/notes.md")
            .expect("normalized"),
        history
    );

    // Restrict history to the nightly-tagged snapshots (1 and 3).
    let nightly = fixture
        .vault
        .path_history_with(
            "docs/notes.md",
            &HistoryOptions {
                source: None,
                tag: Some("nightly".to_string()),
            },
        )
        .expect("history nightlies");
    assert_eq!(nightly.snapshots_scanned, 2);
    assert_eq!(nightly.versions.len(), 2);
    assert_eq!(nightly.versions[0].snapshots, vec![1]);
    assert_eq!(nightly.versions[1].snapshots, vec![3]);
    assert_eq!(nightly.versions[1].change, SearchChange::Changed);

    // Source filter mismatch: no snapshots scanned, no versions.
    let other_source = fixture
        .vault
        .path_history_with(
            "docs/notes.md",
            &HistoryOptions {
                source: Some("/nonexistent/source".to_string()),
                tag: None,
            },
        )
        .expect("history other source");
    assert_eq!(other_source.snapshots_scanned, 0);
    assert!(other_source.versions.is_empty(), "expected empty");

    // Missing path: empty history, not an error.
    let missing = fixture
        .vault
        .path_history("docs/missing.txt")
        .expect("missing");
    assert!(missing.versions.is_empty(), "expected empty");

    // Empty path and empty filters are rejected loudly.
    assert!(matches!(
        fixture.vault.path_history("  ").expect_err("empty path"),
        VaultError::InvalidSearch(_)
    ));
    assert!(matches!(
        fixture
            .vault
            .path_history_with(
                "docs/notes.md",
                &HistoryOptions {
                    source: Some(String::new()),
                    tag: None,
                }
            )
            .expect_err("empty source"),
        VaultError::InvalidSearch(_)
    ));
}

#[test]
fn path_history_starts_new_run_after_absence() {
    let work = workdir("history-gap");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(&src).expect("src");
    fs::write(src.join("a.txt"), b"v1").expect("write v1");

    let mut vault = Vault::open(&vault_dir).expect("open");
    let clock = Arc::new(AtomicU64::new(BASE_MS));
    let clock_view = Arc::clone(&clock);
    vault.set_clock(move || clock_view.load(Ordering::SeqCst));
    vault
        .snapshot(&src, "t1", &SnapshotOptions::default())
        .expect("snap 1");
    fs::write(src.join("a.txt"), b"v2-long").expect("write v2");
    clock.store(BASE_MS + DAY_MS, Ordering::SeqCst);
    vault
        .snapshot(&src, "t2", &SnapshotOptions::default())
        .expect("snap 2");
    fs::remove_file(src.join("a.txt")).expect("remove");
    clock.store(BASE_MS + 2 * DAY_MS, Ordering::SeqCst);
    vault
        .snapshot(&src, "t3", &SnapshotOptions::default())
        .expect("snap 3");
    fs::write(src.join("a.txt"), b"v2-long").expect("re-add");
    clock.store(BASE_MS + 3 * DAY_MS, Ordering::SeqCst);
    vault
        .snapshot(&src, "t4", &SnapshotOptions::default())
        .expect("snap 4");

    let history = vault.path_history("a.txt").expect("history");
    let changes: Vec<(Vec<u64>, SearchChange, Option<u64>)> = history
        .versions
        .iter()
        .map(|version| {
            (
                version.snapshots.clone(),
                version.change,
                version.previous_size,
            )
        })
        .collect();
    assert_eq!(
        changes,
        vec![
            (vec![1], SearchChange::Added, None),
            (vec![2], SearchChange::Changed, Some(2)),
            (vec![4], SearchChange::Added, None),
        ],
        "{history:#?}"
    );
    assert_eq!(history.versions[2].delta_bytes, 0);
    let _ = fs::remove_dir_all(&work);
}

#[test]
fn parse_time_ms_accepts_unix_ms_and_utc_dates() {
    use limnium_core::search::parse_time_ms;

    assert_eq!(parse_time_ms("0", false).expect("zero"), 0);
    assert_eq!(
        parse_time_ms("1767225600000", false).expect("unix ms"),
        BASE_MS
    );
    assert_eq!(parse_time_ms("2026-01-01", false).expect("date"), BASE_MS);
    assert_eq!(
        parse_time_ms("2026-01-01", true).expect("end of day"),
        BASE_MS + DAY_MS - 1
    );
    assert_eq!(
        parse_time_ms("2026-01-01T12:30:45Z", false).expect("datetime"),
        BASE_MS + (12 * 3_600 + 30 * 60 + 45) * 1_000
    );
    assert_eq!(
        parse_time_ms("2026-01-01T12:30", false).expect("hh:mm"),
        BASE_MS + (12 * 3_600 + 30 * 60) * 1_000
    );
    for bad in [
        "",
        "not-a-date",
        "2026-13-01",
        "2026-02-30",
        "2026-01-01T25:00:00Z",
        "2026-01-01T12:99",
        "1969-12-31",
    ] {
        assert!(
            matches!(
                parse_time_ms(bad, false).expect_err(bad),
                VaultError::InvalidSearch(_)
            ),
            "expected invalid: {bad}"
        );
    }
}
