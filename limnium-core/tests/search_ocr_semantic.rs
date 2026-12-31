//! Opt-in OCR/PDF text extraction and on-device semantic search (#212):
//! indexing off by default, a scanned PNG and a text PDF found by
//! content after extraction, semantic search on a tiny offline fixture
//! model with filters, secret redaction, budgets, and rebuildability.

#![allow(clippy::too_many_lines)] // one fixture-driven scenario per test

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use limnium_core::ocr;
use limnium_core::search::{search_vault, MatchField, SearchQuery};
use limnium_core::search_index::index_status;
use limnium_core::semantic::{
    build_semantic_index, clear_semantic_index, semantic_status, SemanticBuildOptions,
    SemanticIndexState, SemanticModelSource,
};
use limnium_core::text_extract::{
    build_extracted_index, extracted_status, ExtractOptions, ExtractedIndexState, ExtractedKind,
};
use limnium_core::{SnapshotOptions, Vault, VaultError};

const BASE_MS: u64 = 1_767_225_600_000; // 2026-01-01T00:00:00Z
const DAY_MS: u64 = 86_400_000;

const OCR_SCAN_PNG: &[u8] = include_bytes!("fixtures/ocr_scan.png");
const PDF_TEXT: &str = "Kestrel report 20417 quarterly lighthouse budget";
const RECEIPT: &str = "Receipt for utilities paid in March and April\n";
const HOLIDAY: &str = "Holiday photo itinerary beach\n";
const TAX_RETURN: &str = "tax return scan\n";
const SECRET_PDF_TEXT: &str = "kestrel secret PDF payload";

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-ocr-semantic-test-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn tiny_model_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tiny-embed")
}

/// Minimal single-page PDF 1.4 with one Helvetica text-showing operator.
fn minimal_pdf(text: &str) -> Vec<u8> {
    use std::io::Write as _;
    let escaped = text
        .replace('\\', "\\\\")
        .replace('(', "\\(")
        .replace(')', "\\)");
    let content = format!("BT /F1 18 Tf 72 720 Td ({escaped}) Tj ET");
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(content.as_bytes()).expect("compress PDF");
    let compressed = encoder.finish().expect("finish PDF");
    let mut objects: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
          /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"
            .to_vec(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
    ];
    let mut stream_obj = format!(
        "<< /Length {} /Filter /FlateDecode >>\nstream\n",
        compressed.len()
    )
    .into_bytes();
    stream_obj.extend_from_slice(&compressed);
    stream_obj.extend_from_slice(b"\nendstream");
    objects.push(stream_obj);
    let mut out = b"%PDF-1.4\n".to_vec();
    let mut offsets = Vec::with_capacity(objects.len());
    for (index, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", index + 1).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_offset = out.len();
    out.extend_from_slice(
        format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
    );
    for offset in &offsets {
        out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

struct Fixture {
    work: PathBuf,
    vault: Vault,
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
    fs::create_dir_all(src.join("secrets")).expect("secrets dir");

    fs::write(src.join("docs/invoice.png"), OCR_SCAN_PNG).expect("invoice png");
    fs::write(src.join("docs/budget.pdf"), minimal_pdf(PDF_TEXT)).expect("budget pdf");
    fs::write(src.join("docs/receipt.txt"), RECEIPT).expect("receipt");
    fs::write(src.join("docs/holiday.md"), HOLIDAY).expect("holiday");
    fs::write(src.join("docs/tax-return.txt"), TAX_RETURN).expect("tax");
    fs::write(src.join("secrets/.env"), minimal_pdf(SECRET_PDF_TEXT)).expect("secret pdf");

    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let clock = Arc::new(AtomicU64::new(BASE_MS));
    let clock_view = Arc::clone(&clock);
    vault.set_clock(move || clock_view.load(Ordering::SeqCst));
    vault
        .snapshot(&src, "day1", &SnapshotOptions::default())
        .expect("snapshot 1");
    clock.store(BASE_MS + DAY_MS, Ordering::SeqCst);
    vault
        .snapshot(&src, "day2", &SnapshotOptions::default())
        .expect("snapshot 2");

    Fixture { work, vault }
}

fn content_query(text: &str) -> SearchQuery {
    SearchQuery {
        query: text.to_string(),
        content: true,
        ..SearchQuery::default()
    }
}

fn semantic_query(text: &str) -> SearchQuery {
    SearchQuery {
        query: text.to_string(),
        semantic: true,
        ..SearchQuery::default()
    }
}

#[test]
fn indexing_is_off_by_default_and_content_and_semantic_are_opt_in() {
    let mut fixture = build_fixture("default");
    let status = index_status(&fixture.vault);
    assert_eq!(status.state, limnium_core::SearchIndexState::Missing);
    assert_eq!(status.extracted_records, Some(0));
    assert_eq!(status.semantic_records, Some(0));
    assert_eq!(
        extracted_status(&fixture.vault).state,
        ExtractedIndexState::Missing
    );
    assert_eq!(
        semantic_status(&fixture.vault).state,
        SemanticIndexState::Missing
    );

    // Without extraction, scanned PNG and PDF payloads are binary and
    // invisible to content search.
    let report = search_vault(&mut fixture.vault, &content_query("kestrel")).expect("content");
    assert_eq!(report.total_hits, 0, "{report:?}");
    assert_eq!(report.content_extracted_files, 0);
    assert_eq!(report.extracted_records, 0);
    assert!(!report.semantic_enabled);

    // Without a semantic index, --semantic fails with a clear hint.
    let error = search_vault(
        &mut fixture.vault,
        &semantic_query("the invoice from last spring"),
    )
    .expect_err("semantic index missing");
    assert!(matches!(error, VaultError::InvalidSearch(_)), "{error}");
    assert!(
        error.to_string().contains("semantic index is missing"),
        "{error}"
    );
}

#[test]
fn extracted_index_finds_scanned_png_and_text_pdf_by_content() {
    let mut fixture = build_fixture("extract");
    assert_eq!(
        search_vault(&mut fixture.vault, &content_query("kestrel"))
            .expect("search before")
            .total_hits,
        0
    );

    let options = ExtractOptions::default();
    let report = build_extracted_index(&mut fixture.vault, &options).expect("extract");
    assert!(report.ocr_requested);
    assert!(report.pdf_requested);
    assert!(report.files_extracted >= 1, "{report:?}");
    assert!(report.bytes_read > 0);
    assert_eq!(report.files_redacted, 1, "secrets/.env must be redacted");
    assert_eq!(
        extracted_status(&fixture.vault).state,
        ExtractedIndexState::Present
    );

    let after = search_vault(&mut fixture.vault, &content_query("kestrel")).expect("search");
    let pdf_hit = after
        .hits
        .iter()
        .find(|hit| hit.path == "docs/budget.pdf")
        .expect("PDF found by extracted content");
    assert!(pdf_hit.matched.contains(&MatchField::Content));
    assert_eq!(pdf_hit.extracted, Some(ExtractedKind::Pdf));
    assert!(
        pdf_hit
            .snippet
            .as_deref()
            .unwrap_or_default()
            .contains("Kestrel"),
        "{pdf_hit:?}"
    );
    assert!(after.content_extracted_files >= 1, "{after:?}");
    assert!(after.extracted_records >= 1, "{after:?}");
    assert_eq!(after.extracted_records, report.records_total);

    if ocr::supported() {
        assert_eq!(report.files_ocr_unavailable, 0);
        let png_hit = after
            .hits
            .iter()
            .find(|hit| hit.path == "docs/invoice.png")
            .expect("scanned PNG found by OCR content");
        assert!(png_hit.matched.contains(&MatchField::Content));
        assert_eq!(png_hit.extracted, Some(ExtractedKind::Ocr));
        let snippet = png_hit
            .snippet
            .as_deref()
            .unwrap_or_default()
            .to_lowercase();
        assert!(snippet.contains("kestrel"), "{png_hit:?}");
        assert!(snippet.contains("invoice"), "{png_hit:?}");
        assert!(
            extracted_status(&fixture.vault).ocr_records >= 1,
            "OCR record stored"
        );
    } else {
        assert!(report.files_ocr_unavailable >= 1, "{report:?}");
        assert!(report.ocr_unavailable_reason.is_some());
        assert!(after.hits.iter().all(|hit| hit.path != "docs/invoice.png"));
        assert_eq!(extracted_status(&fixture.vault).ocr_records, 0);
    }
    assert_eq!(
        extracted_status(&fixture.vault).pdf_records,
        1,
        "only the non-secret PDF is extracted"
    );

    // Secrets are excluded unless explicitly included.
    let secret_search = search_vault(
        &mut fixture.vault,
        &SearchQuery {
            query: "secret PDF payload".to_string(),
            content: true,
            ..SearchQuery::default()
        },
    )
    .expect("secret search");
    assert_eq!(secret_search.total_hits, 0);
    let include = ExtractOptions {
        include_secrets: true,
        rebuild: true,
        ..ExtractOptions::default()
    };
    let include_report = build_extracted_index(&mut fixture.vault, &include).expect("extract all");
    assert_eq!(include_report.files_redacted, 0);
    assert!(include_report.records_total > report.records_total);
    let with_secret = search_vault(
        &mut fixture.vault,
        &SearchQuery {
            query: "secret PDF payload".to_string(),
            content: true,
            include_secrets: true,
            ..SearchQuery::default()
        },
    )
    .expect("include secret search");
    assert!(
        with_secret
            .hits
            .iter()
            .any(|hit| hit.path == "secrets/.env"),
        "{with_secret:?}"
    );
    // Even with a stored record, default content search still redacts it.
    let redacted_again = search_vault(
        &mut fixture.vault,
        &SearchQuery {
            query: "secret PDF payload".to_string(),
            content: true,
            ..SearchQuery::default()
        },
    )
    .expect("redacted search");
    assert_eq!(redacted_again.total_hits, 0);

    // Incremental run reuses content-hash records without reading payloads.
    let incremental =
        build_extracted_index(&mut fixture.vault, &ExtractOptions::default()).expect("incremental");
    assert_eq!(incremental.files_extracted, 0);
    assert_eq!(incremental.extraction_failed, 0);
    assert!(incremental.files_cached >= 1);
    assert!(incremental.bytes_read < report.bytes_read);
    assert_eq!(incremental.records_total, include_report.records_total);
}

#[test]
fn extracted_index_respects_budget_and_is_rebuildable() {
    let mut fixture = build_fixture("budget");
    // Per-source opt-in: a source pattern that matches no snapshot indexes nothing.
    let none = build_extracted_index(
        &mut fixture.vault,
        &ExtractOptions {
            sources: vec!["/definitely/not/this/source".to_string()],
            ..ExtractOptions::default()
        },
    )
    .expect("no matching source");
    assert_eq!(none.files_seen, 0);
    assert_eq!(none.files_extracted, 0);
    assert_eq!(none.records_total, 0);
    let tiny = build_extracted_index(
        &mut fixture.vault,
        &ExtractOptions {
            budget_bytes: 32,
            ..ExtractOptions::default()
        },
    )
    .expect("tiny budget");
    assert_eq!(tiny.files_extracted, 0);
    assert!(tiny.files_skipped_budget >= 1, "{tiny:?}");
    assert_eq!(tiny.records_total, 0);
    assert_eq!(
        search_vault(&mut fixture.vault, &content_query("kestrel"))
            .expect("search")
            .total_hits,
        0
    );

    // Rebuild replaces the store from the vault (dropping the previous state).
    let full = build_extracted_index(&mut fixture.vault, &ExtractOptions::default()).expect("full");
    let rebuilt = build_extracted_index(
        &mut fixture.vault,
        &ExtractOptions {
            rebuild: true,
            ..ExtractOptions::default()
        },
    )
    .expect("rebuild");
    assert!(rebuilt.rebuilt);
    assert_eq!(rebuilt.files_cached, 0);
    assert_eq!(rebuilt.files_extracted, full.files_extracted);
    assert_eq!(rebuilt.records_total, full.records_total);
}

#[test]
fn semantic_search_returns_paraphrased_file_and_blends_filters() {
    let mut fixture = build_fixture("semantic");
    build_extracted_index(&mut fixture.vault, &ExtractOptions::default()).expect("extract");
    let model = SemanticModelSource::Local {
        path: tiny_model_dir().to_string_lossy().to_string(),
    };
    let build = build_semantic_index(&mut fixture.vault, &SemanticBuildOptions::default(), &model)
        .expect("semantic build");
    assert_eq!(build.model.name, "limnium-tiny-embed");
    assert_eq!(build.model.dim, 4);
    assert!(
        build.files_embedded >= 3,
        "receipt, holiday and tax text embedded: {build:?}"
    );
    assert_eq!(build.records_total, build.files_embedded);
    assert!(build.bytes_read > 0);
    let status = semantic_status(&fixture.vault);
    assert_eq!(status.state, SemanticIndexState::Present);
    assert_eq!(status.records, build.records_total);
    assert!(status.model_installed, "{status:?}");

    // Paraphrased query: the receipt says "paid ... March and April"
    // with no "invoice"/"spring" words at all.
    let report = search_vault(
        &mut fixture.vault,
        &semantic_query("the invoice from last spring"),
    )
    .expect("semantic search");
    assert!(report.semantic_enabled);
    assert_eq!(report.semantic_model.as_deref(), Some("limnium-tiny-embed"));
    assert!(report.semantic_scanned_files >= 3, "{report:?}");
    assert_ne!(report.hits.len(), 0, "{report:?}");
    let top = &report.hits[0];
    assert_eq!(top.path, "docs/receipt.txt", "{report:?}");
    assert!(top.matched.contains(&MatchField::Semantic), "{top:?}");
    let score = top.semantic_score.expect("semantic score");
    assert!(score > 0.5, "similarity {score}");
    assert!(
        report
            .hits
            .iter()
            .all(|hit| hit.path != "docs/holiday.md" && hit.path != "docs/tax-return.txt"),
        "unrelated docs fall below the threshold: {report:?}"
    );
    if ocr::supported() {
        let ocr_hit = report
            .hits
            .iter()
            .find(|hit| hit.path == "docs/invoice.png")
            .expect("OCR-extracted invoice participates in semantic search");
        assert!(ocr_hit.matched.contains(&MatchField::Semantic));
    }

    // Existing snapshot filters blend with semantic hits: --since selects
    // snapshot 2 only, so the version run starts at seq 2.
    let since_report = search_vault(
        &mut fixture.vault,
        &SearchQuery {
            query: "the invoice from last spring".to_string(),
            semantic: true,
            since_ms: Some(BASE_MS + DAY_MS),
            ..SearchQuery::default()
        },
    )
    .expect("since semantic search");
    let since_top = &since_report.hits[0];
    assert_eq!(since_top.path, "docs/receipt.txt");
    assert_eq!(since_top.first_seq, 2);
    assert_eq!(since_top.last_seq, 2);
    assert_eq!(since_report.snapshots_scanned, 1);

    // Path/extension filters blend too.
    let filtered = search_vault(
        &mut fixture.vault,
        &SearchQuery {
            query: "the invoice from last spring".to_string(),
            semantic: true,
            path: Some("docs/receipt.txt".to_string()),
            extension: Some("txt".to_string()),
            ..SearchQuery::default()
        },
    )
    .expect("filtered semantic search");
    assert_eq!(filtered.hits.len(), 1, "{filtered:?}");
    assert!(filtered
        .hits
        .iter()
        .all(|hit| hit.path == "docs/receipt.txt"));

    // Threshold is honored and validated.
    let strict = search_vault(
        &mut fixture.vault,
        &SearchQuery {
            query: "the invoice from last spring".to_string(),
            semantic: true,
            semantic_threshold: Some(0.99),
            ..SearchQuery::default()
        },
    )
    .expect("strict semantic search");
    assert_eq!(strict.total_hits, 0, "{strict:?}");
    let invalid = search_vault(
        &mut fixture.vault,
        &SearchQuery {
            query: "anything".to_string(),
            semantic: true,
            semantic_threshold: Some(1.5),
            ..SearchQuery::default()
        },
    )
    .expect_err("threshold validation");
    assert!(matches!(invalid, VaultError::InvalidSearch(_)));

    // Incremental semantic build reuses vectors; rebuild recomputes them.
    let incremental =
        build_semantic_index(&mut fixture.vault, &SemanticBuildOptions::default(), &model)
            .expect("incremental semantic");
    assert_eq!(incremental.files_embedded, 0);
    assert_eq!(incremental.files_cached, build.records_total);
    assert!(incremental.bytes_read < build.bytes_read);
    let rebuilt = build_semantic_index(
        &mut fixture.vault,
        &SemanticBuildOptions {
            rebuild: true,
            ..SemanticBuildOptions::default()
        },
        &model,
    )
    .expect("rebuild semantic");
    assert!(rebuilt.rebuilt);
    assert_eq!(rebuilt.files_embedded, build.files_embedded);
    assert_eq!(rebuilt.records_total, build.records_total);

    // Clearing removes the vector index; semantic search fails clearly again.
    let clear = clear_semantic_index(&fixture.vault).expect("clear semantic");
    assert!(clear.cleared);
    assert_eq!(
        semantic_status(&fixture.vault).state,
        SemanticIndexState::Missing
    );
    let missing = search_vault(
        &mut fixture.vault,
        &semantic_query("the invoice from last spring"),
    )
    .expect_err("semantic index cleared");
    assert!(matches!(missing, VaultError::InvalidSearch(_)));
}

#[cfg(target_os = "macos")]
#[test]
fn macos_vision_ocr_recognizes_scanned_png() {
    assert!(
        ocr::supported(),
        "macOS Vision OCR shim unavailable: {:?}",
        ocr::unavailable_reason()
    );
    assert_eq!(
        ocr::engine().map(limnium_core::ocr::OcrEngine::name),
        Some("macos-vision")
    );
    let text = ocr::recognize(OCR_SCAN_PNG).expect("recognize fixture PNG");
    let lowered = text.to_lowercase();
    assert!(lowered.contains("kestrel"), "{text:?}");
    assert!(lowered.contains("invoice"), "{text:?}");
    assert!(lowered.contains("20417"), "{text:?}");
}

#[cfg(not(any(target_os = "macos", windows)))]
#[test]
fn linux_ocr_is_documented_unsupported_in_phase_one() {
    assert!(!ocr::supported());
    assert!(ocr::engine().is_none());
    let reason = ocr::unavailable_reason().expect("reason");
    assert!(reason.contains("unsupported"), "{reason}");
    let error = ocr::recognize(OCR_SCAN_PNG).expect_err("OCR unsupported");
    assert!(error.to_string().contains("OCR unavailable"), "{error}");
}
