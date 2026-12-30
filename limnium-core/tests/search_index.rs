//! Persistent incremental search index (#255): differential parity with
//! the streaming path, incremental snapshot/prune updates, stale/missing
//! fallback notices, privacy of indexed fields, and clear/reopen safety.

#![allow(clippy::too_many_lines)] // one fixture-driven scenario per test

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use limnium_core::search::{
    path_history_streaming, path_history_with_usage, search_vault_streaming,
    search_vault_with_usage, HistoryOptions, SearchKind, SearchQuery,
};
use limnium_core::search_index::{
    build_index, clear_index, index_dir, index_file_path, index_status, update_index_after_change,
    SearchIndexFile, SearchIndexQueryState, SearchIndexState, SEARCH_INDEX_VERSION,
};
use limnium_core::{SnapshotOptions, Vault};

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
        "limnium-search-index-test-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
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
    src: PathBuf,
    src_canon: String,
    clock: Arc<AtomicU64>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.work);
    }
}

impl Fixture {
    fn snapshot(&mut self, tag: &str, at_ms: u64) {
        self.clock.store(at_ms, Ordering::SeqCst);
        self.vault
            .snapshot(&self.src, tag, &SnapshotOptions::default())
            .expect("snapshot");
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
    fs::write(src.join("docs/large.txt"), large_text()).expect("large");
    fs::write(src.join("photos/photo.bin"), photo_bytes()).expect("photo");
    fs::write(src.join("secrets/.env"), SECRET).expect("secret");

    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let clock = Arc::new(AtomicU64::new(BASE_MS));
    let clock_view = Arc::clone(&clock);
    vault.set_clock(move || clock_view.load(Ordering::SeqCst));
    let src_canon = fs::canonicalize(&src)
        .expect("canonical src")
        .to_string_lossy()
        .to_string();
    let mut fixture = Fixture {
        work,
        vault,
        src,
        src_canon,
        clock,
    };

    fixture.snapshot("nightly", BASE_MS);

    fs::write(fixture.src.join("docs/thesis.ch"), THESIS_V2).expect("thesis v2");
    fs::remove_file(fixture.src.join("docs/old.txt")).expect("remove old");
    fs::write(fixture.src.join("docs/plan.txt"), PLAN).expect("plan");
    fs::write(fixture.src.join("docs/draft.tmp"), DRAFT).expect("draft");
    fixture.snapshot("manual", BASE_MS + DAY_MS);

    fs::write(fixture.src.join("docs/notes.md"), NOTES_V2).expect("notes v2");
    fixture.snapshot("nightly", BASE_MS + 2 * DAY_MS);
    fixture
}

fn query(text: &str) -> SearchQuery {
    SearchQuery {
        query: text.to_string(),
        ..SearchQuery::default()
    }
}

fn query_matrix(src_canon: &str) -> Vec<SearchQuery> {
    vec![
        query("thesis"),
        query("thesis.ch"),
        query("notes"),
        query("docs"),
        query("docs/*.md"),
        query("zzz-nothing"),
        SearchQuery {
            query: "thesis".to_string(),
            extension: Some(".CH".to_string()),
            kind: Some(SearchKind::File),
            ..SearchQuery::default()
        },
        SearchQuery {
            query: "notes".to_string(),
            kind: Some(SearchKind::Dir),
            ..SearchQuery::default()
        },
        SearchQuery {
            query: "thesis".to_string(),
            exclude: vec!["*.ch".to_string()],
            ..SearchQuery::default()
        },
        SearchQuery {
            query: "thesis".to_string(),
            limit: Some(1),
            ..SearchQuery::default()
        },
        SearchQuery {
            query: "manual".to_string(),
            metadata: true,
            ..SearchQuery::default()
        },
        SearchQuery {
            query: "thesis".to_string(),
            tag: Some("manual".to_string()),
            ..SearchQuery::default()
        },
        SearchQuery {
            query: "thesis".to_string(),
            source: Some(src_canon.to_string()),
            ..SearchQuery::default()
        },
        SearchQuery {
            query: "notes".to_string(),
            seq_from: Some(2),
            seq_to: Some(3),
            ..SearchQuery::default()
        },
        SearchQuery {
            query: "thesis".to_string(),
            min_size: Some(1),
            max_size: Some(1024),
            extension: Some("ch".to_string()),
            ..SearchQuery::default()
        },
        SearchQuery {
            query: "docs".to_string(),
            path: Some("docs/*".to_string()),
            ..SearchQuery::default()
        },
    ]
}

#[test]
fn indexed_search_and_history_parity_with_streaming() {
    let mut fixture = build_fixture("parity");
    let status = build_index(&fixture.vault).expect("build index");
    assert_eq!(status.state, SearchIndexState::Fresh, "{status:?}");
    assert_eq!(status.version, Some(SEARCH_INDEX_VERSION));
    assert_eq!(status.expected_version, SEARCH_INDEX_VERSION);
    assert_eq!(status.snapshots, 3);
    assert_eq!(status.indexed_snapshots, 3);
    assert_eq!(status.roots, 3);
    assert!(status.paths > 0, "{status:?}");
    assert!(status.bytes > 0, "{status:?}");
    assert!(status.notice.is_none(), "{status:?}");
    assert_eq!(index_status(&fixture.vault), status);

    // The index is deterministic: rebuilding yields identical bytes.
    let first_bytes = fs::read(index_file_path(&fixture.vault)).expect("read index");
    let rebuilt = build_index(&fixture.vault).expect("rebuild index");
    assert_eq!(rebuilt.state, SearchIndexState::Fresh);
    assert_eq!(
        first_bytes,
        fs::read(index_file_path(&fixture.vault)).expect("read rebuilt index")
    );

    // Differential parity: every query returns identical results indexed
    // and streamed, and the auto path reports the index fast path in use.
    for q in query_matrix(&fixture.src_canon) {
        let streamed = search_vault_streaming(&mut fixture.vault, &q).expect("streamed search");
        let (indexed, usage) =
            search_vault_with_usage(&mut fixture.vault, &q).expect("indexed search");
        assert_eq!(usage.state, SearchIndexQueryState::Used, "{q:?}");
        assert!(usage.used, "{q:?}");
        assert!(usage.notice.is_none(), "{q:?}");
        assert_eq!(indexed, streamed, "query mismatch for {q:?}");
        let auto = fixture.vault.search(&q).expect("auto search");
        assert_eq!(auto, streamed, "auto mismatch for {q:?}");
    }

    // Path history parity for present, changed, and absent paths.
    for path in [
        "docs/thesis.ch",
        "docs/notes.md",
        "docs/plan.txt",
        "docs/missing",
    ] {
        for options in [
            HistoryOptions::default(),
            HistoryOptions {
                source: Some(fixture.src_canon.clone()),
                tag: None,
            },
            HistoryOptions {
                source: None,
                tag: Some("nightly".to_string()),
            },
        ] {
            let streamed =
                path_history_streaming(&fixture.vault, path, &options).expect("streamed history");
            let (indexed, usage) =
                path_history_with_usage(&fixture.vault, path, &options).expect("indexed history");
            assert_eq!(
                usage.state,
                SearchIndexQueryState::Used,
                "{path} {options:?}"
            );
            assert!(usage.notice.is_none(), "{path} {options:?}");
            assert_eq!(indexed, streamed, "history mismatch for {path} {options:?}");
        }
    }
    let history = fixture
        .vault
        .path_history_with("docs/thesis.ch", &HistoryOptions::default())
        .expect("convenience history");
    assert_eq!(history.versions.len(), 2, "{history:?}");

    // Content search always streams and keeps its redaction and budget rules.
    let content_query = SearchQuery {
        query: "needle".to_string(),
        content: true,
        ..SearchQuery::default()
    };
    let streamed = search_vault_streaming(&mut fixture.vault, &content_query).expect("streamed");
    let (content, usage) =
        search_vault_with_usage(&mut fixture.vault, &content_query).expect("content search");
    assert_eq!(usage.state, SearchIndexQueryState::ContentStreaming);
    assert!(!usage.used);
    assert_eq!(content, streamed);
    assert!(content.content_enabled);
    assert!(content.total_hits > 0, "{content:?}");
    assert!(
        content.hits.iter().all(|hit| hit.path != "secrets/.env"),
        "secret file must stay redacted: {content:?}"
    );
    assert!(content.content_redacted_files >= 1, "{content:?}");

    // Privacy: the index stores paths/metadata only — never content bytes
    // or content-search terms.
    let index_text =
        String::from_utf8(fs::read(index_file_path(&fixture.vault)).expect("read index"))
            .expect("utf8 index");
    for leaked in ["needle", "APP_PASSWORD", "bigfileword", "needle-in-secret"] {
        assert!(
            !index_text.contains(leaked),
            "index leaked content term {leaked:?}"
        );
    }
    assert!(index_text.contains("docs/thesis.ch"), "paths are indexed");
}

#[test]
fn index_updates_incrementally_on_snapshot_and_prune() {
    let mut fixture = build_fixture("incremental");
    let built = build_index(&fixture.vault).expect("build index");
    assert_eq!(built.snapshots, 3);
    assert_eq!(built.roots, 3);

    // Snapshot creation updates the existing index in place (#255).
    fs::write(fixture.src.join("docs/new.md"), "brand new file\n").expect("new file");
    fixture.snapshot("manual", BASE_MS + 3 * DAY_MS);
    let after_snapshot = index_status(&fixture.vault);
    assert_eq!(
        after_snapshot.state,
        SearchIndexState::Fresh,
        "{after_snapshot:?}"
    );
    assert_eq!(after_snapshot.snapshots, 4);
    assert_eq!(after_snapshot.indexed_snapshots, 4);
    let expected_roots: BTreeSet<String> = fixture
        .vault
        .snapshots()
        .iter()
        .map(|entry| entry.root.clone())
        .collect();
    assert_eq!(after_snapshot.roots, expected_roots.len());

    // Query after the incremental update is served from the index and
    // still matches streaming.
    let new_query = query("new.md");
    let streamed = search_vault_streaming(&mut fixture.vault, &new_query).expect("streamed");
    let (indexed, usage) =
        search_vault_with_usage(&mut fixture.vault, &new_query).expect("indexed");
    assert_eq!(usage.state, SearchIndexQueryState::Used);
    assert_eq!(indexed, streamed);
    assert_eq!(indexed.total_hits, 1, "{indexed:?}");

    // An unchanged snapshot reuses its root path table.
    fixture.snapshot("nightly", BASE_MS + 4 * DAY_MS);
    let after_unchanged = index_status(&fixture.vault);
    assert_eq!(
        after_unchanged.state,
        SearchIndexState::Fresh,
        "{after_unchanged:?}"
    );
    assert_eq!(after_unchanged.snapshots, 5);
    assert_eq!(after_unchanged.indexed_snapshots, 5);
    let expected_roots: BTreeSet<String> = fixture
        .vault
        .snapshots()
        .iter()
        .map(|entry| entry.root.clone())
        .collect();
    assert_eq!(after_unchanged.roots, expected_roots.len());

    // Prune updates the index incrementally: removed snapshot refs and
    // unreferenced roots drop out without a manual rebuild.
    fixture.vault.prune_keep_latest(2).expect("prune");
    let after_prune = index_status(&fixture.vault);
    assert_eq!(
        after_prune.state,
        SearchIndexState::Fresh,
        "{after_prune:?}"
    );
    assert_eq!(after_prune.snapshots, 2);
    assert_eq!(after_prune.indexed_snapshots, 2);
    let expected_roots: BTreeSet<String> = fixture
        .vault
        .snapshots()
        .iter()
        .map(|entry| entry.root.clone())
        .collect();
    assert_eq!(after_prune.roots, expected_roots.len());

    let stored: SearchIndexFile =
        serde_json::from_slice(&fs::read(index_file_path(&fixture.vault)).expect("read index"))
            .expect("parse index");
    assert_eq!(stored.snapshots.len(), 2);
    let stored_roots: BTreeSet<String> = stored.roots.keys().cloned().collect();
    assert_eq!(stored_roots, expected_roots);
    for entry in fixture.vault.snapshots() {
        assert!(stored.roots.contains_key(&entry.root));
    }

    // Post-prune parity on the surviving snapshot set.
    for q in [query("thesis"), query("new.md"), query("notes")] {
        let streamed = search_vault_streaming(&mut fixture.vault, &q).expect("streamed");
        let (indexed, usage) = search_vault_with_usage(&mut fixture.vault, &q).expect("indexed");
        assert_eq!(usage.state, SearchIndexQueryState::Used, "{q:?}");
        assert_eq!(indexed, streamed, "post-prune mismatch for {q:?}");
    }
    let history_streamed =
        path_history_streaming(&fixture.vault, "docs/thesis.ch", &HistoryOptions::default())
            .expect("streamed history");
    let (history_indexed, usage) =
        path_history_with_usage(&fixture.vault, "docs/thesis.ch", &HistoryOptions::default())
            .expect("indexed history");
    assert_eq!(usage.state, SearchIndexQueryState::Used);
    assert_eq!(history_indexed, history_streamed);
}

#[test]
fn stale_unreadable_incompatible_and_missing_indices_fall_back() {
    let mut fixture = build_fixture("fallback");
    let q = query("thesis");

    // Missing index: streaming works and reports a notice.
    let streamed = search_vault_streaming(&mut fixture.vault, &q).expect("streamed");
    let (missing_report, usage) =
        search_vault_with_usage(&mut fixture.vault, &q).expect("missing fallback");
    assert_eq!(missing_report, streamed);
    assert_eq!(usage.state, SearchIndexQueryState::Missing);
    assert!(!usage.used);
    let notice = usage.notice.expect("missing notice");
    assert!(notice.contains("search index missing"), "{notice}");
    assert!(notice.contains("limnium index build"), "{notice}");
    assert_eq!(
        index_status(&fixture.vault).state,
        SearchIndexState::Missing
    );
    let (history_report, history_usage) =
        path_history_with_usage(&fixture.vault, "docs/thesis.ch", &HistoryOptions::default())
            .expect("missing history");
    assert_eq!(history_usage.state, SearchIndexQueryState::Missing);
    assert!(history_usage.notice.is_some());
    assert_eq!(
        history_report,
        path_history_streaming(&fixture.vault, "docs/thesis.ch", &HistoryOptions::default())
            .expect("streamed history")
    );

    // Unreadable index: invalid JSON falls back with a notice and is ignored.
    build_index(&fixture.vault).expect("build index");
    fs::write(index_file_path(&fixture.vault), b"{ not json").expect("corrupt index");
    assert_eq!(
        index_status(&fixture.vault).state,
        SearchIndexState::Unreadable
    );
    let (report, usage) =
        search_vault_with_usage(&mut fixture.vault, &q).expect("unreadable fallback");
    assert_eq!(report, streamed);
    assert_eq!(usage.state, SearchIndexQueryState::Unreadable);
    assert!(
        usage
            .notice
            .as_deref()
            .is_some_and(|n| n.contains("unreadable")),
        "{usage:?}"
    );
    // Incremental updates leave an unreadable index untouched.
    update_index_after_change(&fixture.vault).expect("noop update");
    assert_eq!(
        index_status(&fixture.vault).state,
        SearchIndexState::Unreadable
    );

    // Incompatible format version: ignored with a notice.
    fs::write(
        index_file_path(&fixture.vault),
        serde_json::json!({
            "kind": "limnium-search-index",
            "version": SEARCH_INDEX_VERSION + 41,
            "snapshots": [],
            "roots": {},
        })
        .to_string(),
    )
    .expect("incompatible index");
    let status = index_status(&fixture.vault);
    assert_eq!(status.state, SearchIndexState::Incompatible, "{status:?}");
    assert_eq!(status.version, Some(SEARCH_INDEX_VERSION + 41));
    let (report, usage) =
        search_vault_with_usage(&mut fixture.vault, &q).expect("incompatible fallback");
    assert_eq!(report, streamed);
    assert_eq!(usage.state, SearchIndexQueryState::Incompatible);
    assert!(
        usage
            .notice
            .as_deref()
            .is_some_and(|n| n.contains("incompatible")),
        "{usage:?}"
    );

    // Stale index: remove the newest snapshot reference from a fresh index.
    build_index(&fixture.vault).expect("rebuild index");
    let mut stored: SearchIndexFile =
        serde_json::from_slice(&fs::read(index_file_path(&fixture.vault)).expect("read index"))
            .expect("parse index");
    stored.snapshots.pop();
    fs::write(
        index_file_path(&fixture.vault),
        serde_json::to_vec(&stored).expect("serialize index"),
    )
    .expect("stale index");
    let status = index_status(&fixture.vault);
    assert_eq!(status.state, SearchIndexState::Stale, "{status:?}");
    assert!(
        status.notice.as_deref().is_some_and(|n| n.contains("#3")),
        "{status:?}"
    );
    let (report, usage) = search_vault_with_usage(&mut fixture.vault, &q).expect("stale fallback");
    assert_eq!(report, streamed);
    assert_eq!(usage.state, SearchIndexQueryState::Stale);
    assert!(
        usage
            .notice
            .as_deref()
            .is_some_and(|n| n.contains("stale") && n.contains("#3")),
        "{usage:?}"
    );
    let (history_report, history_usage) =
        path_history_with_usage(&fixture.vault, "docs/thesis.ch", &HistoryOptions::default())
            .expect("stale history");
    assert_eq!(history_usage.state, SearchIndexQueryState::Stale);
    assert_eq!(
        history_report,
        path_history_streaming(&fixture.vault, "docs/thesis.ch", &HistoryOptions::default())
            .expect("streamed history")
    );

    // Rebuilding restores the fresh fast path.
    let rebuilt = build_index(&fixture.vault).expect("rebuild");
    assert_eq!(rebuilt.state, SearchIndexState::Fresh);
    let (_, usage) = search_vault_with_usage(&mut fixture.vault, &q).expect("fresh again");
    assert_eq!(usage.state, SearchIndexQueryState::Used);
    assert!(usage.notice.is_none());
}

#[test]
fn clear_index_leaves_vault_functional() {
    let mut fixture = build_fixture("clear");
    let q = query("thesis");
    build_index(&fixture.vault).expect("build index");
    let idx_dir = index_dir(&fixture.vault);
    assert!(idx_dir.exists());

    let cleared = clear_index(&fixture.vault).expect("clear index");
    assert!(cleared.cleared, "{cleared:?}");
    assert_eq!(cleared.state, SearchIndexState::Missing);
    assert!(!idx_dir.exists());
    let again = clear_index(&fixture.vault).expect("clear missing index");
    assert!(!again.cleared);
    assert_eq!(again.state, SearchIndexState::Missing);

    // Search, history, snapshot, and prune all still work on the vault.
    let streamed = search_vault_streaming(&mut fixture.vault, &q).expect("streamed");
    let (auto, usage) = search_vault_with_usage(&mut fixture.vault, &q).expect("search");
    assert_eq!(auto, streamed);
    assert_eq!(usage.state, SearchIndexQueryState::Missing);
    assert_eq!(
        path_history_streaming(&fixture.vault, "docs/thesis.ch", &HistoryOptions::default())
            .expect("streamed history"),
        path_history_with_usage(&fixture.vault, "docs/thesis.ch", &HistoryOptions::default())
            .expect("history")
            .0
    );
    fs::write(fixture.src.join("docs/after-clear.md"), "after clear\n").expect("write");
    fixture.snapshot("manual", BASE_MS + 3 * DAY_MS);
    assert_eq!(fixture.vault.snapshots().len(), 4);
    // Snapshot creation does not silently re-create a cleared index.
    assert_eq!(
        index_status(&fixture.vault).state,
        SearchIndexState::Missing
    );
    fixture.vault.prune_keep_latest(2).expect("prune");
    assert_eq!(fixture.vault.snapshots().len(), 2);

    // Removing the index directory by hand is equally harmless.
    build_index(&fixture.vault).expect("build index");
    assert_eq!(index_status(&fixture.vault).state, SearchIndexState::Fresh);
    fs::remove_dir_all(&idx_dir).expect("manual index removal");
    assert_eq!(
        index_status(&fixture.vault).state,
        SearchIndexState::Missing
    );
    let (report, usage) = search_vault_with_usage(&mut fixture.vault, &q).expect("search");
    assert_eq!(
        report,
        search_vault_streaming(&mut fixture.vault, &q).expect("streamed")
    );
    assert_eq!(usage.state, SearchIndexQueryState::Missing);
}

#[test]
fn cleared_index_vault_reopens_and_rebuilds() {
    let work = workdir("reopen");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(&src).expect("src");
    fs::write(src.join("file.txt"), "hello\n").expect("file");
    {
        let mut vault = Vault::open(&vault_dir).expect("open vault");
        vault
            .snapshot(&src, "t", &SnapshotOptions::default())
            .expect("snapshot");
        build_index(&vault).expect("build index");
        clear_index(&vault).expect("clear index");
    }
    let mut reopened = Vault::open(&vault_dir).expect("reopen vault");
    assert_eq!(reopened.snapshots().len(), 1);
    build_index(&reopened).expect("rebuild after reopen");
    let (report, usage) = search_vault_with_usage(&mut reopened, &query("file")).expect("search");
    assert_eq!(usage.state, SearchIndexQueryState::Used);
    assert!(report.total_hits >= 1, "{report:?}");
    let _ = fs::remove_dir_all(&work);
}
