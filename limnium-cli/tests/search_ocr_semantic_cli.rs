//! CLI acceptance tests for OCR/PDF extraction and opt-in semantic
//! search (#212): indexing is off by default, `limnium index extract`
//! makes a scanned PNG and a text PDF findable by content, and
//! `limnium find --semantic` returns the expected file for a
//! paraphrased query on a tiny offline fixture model while blending
//! with the existing filters.

#![allow(clippy::too_many_lines)] // one fixture-driven scenario per test

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

const OCR_SCAN_PNG: &[u8] = include_bytes!("../../limnium-core/tests/fixtures/ocr_scan.png");
const PDF_TEXT: &str = "Kestrel report 20417 quarterly lighthouse budget";

fn tiny_model_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../limnium-core/tests/fixtures/tiny-embed")
}

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let dir = base.join(format!("limnium-ocrs-{}-{name}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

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

fn run_bin(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn json_output(out: &Output) -> serde_json::Value {
    assert!(
        out.status.success(),
        "command failed ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
        panic!(
            "invalid JSON ({error}): stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

struct CliFixture {
    work: PathBuf,
    vault: PathBuf,
    src: PathBuf,
    src_canon: String,
}

impl Drop for CliFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.work);
    }
}

fn build_cli_fixture(name: &str) -> CliFixture {
    let work = workdir(name);
    let vault = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(src.join("docs")).expect("docs dir");
    fs::write(src.join("docs/invoice.png"), OCR_SCAN_PNG).expect("invoice png");
    fs::write(src.join("docs/budget.pdf"), minimal_pdf(PDF_TEXT)).expect("budget pdf");
    fs::write(
        src.join("docs/receipt.txt"),
        "Receipt for utilities paid in March and April\n",
    )
    .expect("receipt");
    fs::write(
        src.join("docs/holiday.md"),
        "Holiday photo itinerary beach\n",
    )
    .expect("holiday");
    fs::write(src.join("docs/tax-return.txt"), "tax return scan\n").expect("tax");
    assert!(
        run_bin(&["init"], &vault).status.success(),
        "init vault failed"
    );
    let backup = run_bin(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "day1",
            "--chunk-kb",
            "64",
        ],
        &vault,
    );
    assert!(
        backup.status.success(),
        "backup failed: {}",
        String::from_utf8_lossy(&backup.stderr)
    );
    let src_canon = fs::canonicalize(&src)
        .expect("canonical src")
        .to_string_lossy()
        .to_string();
    CliFixture {
        work,
        vault,
        src,
        src_canon,
    }
}

#[test]
fn cli_ocr_pdf_extraction_and_semantic_search() {
    let fixture = build_cli_fixture("full");
    let vault = fixture.vault.as_path();

    // Indexing is off by default: no extracted text, no semantic vectors,
    // and scanned/binary content is invisible to --content.
    let status = json_output(&run_bin(&["index", "status", "--json"], vault));
    assert_eq!(status["state"], "missing", "{status}");
    assert_eq!(status["extracted_records"], 0, "{status}");
    assert_eq!(status["semantic_records"], 0, "{status}");
    let before = json_output(&run_bin(&["find", "kestrel", "--content", "--json"], vault));
    assert_eq!(before["total_hits"], 0, "{before}");
    assert_eq!(before["extracted_records"], 0, "{before}");
    let semantic_missing = run_bin(
        &[
            "find",
            "the invoice from last spring",
            "--semantic",
            "--json",
        ],
        vault,
    );
    assert!(!semantic_missing.status.success());
    let missing_value: serde_json::Value =
        serde_json::from_slice(&semantic_missing.stdout).expect("error json");
    assert_eq!(missing_value["ok"], false, "{missing_value}");
    assert!(
        missing_value["error"]
            .as_str()
            .unwrap_or_default()
            .contains("semantic index is missing"),
        "{missing_value}"
    );

    // Per-source opt-in extraction: only sources matching --source are indexed.
    let report = json_output(&run_bin(
        &["index", "extract", "--source", &fixture.src_canon, "--json"],
        vault,
    ));
    assert!(
        report["files_extracted"].as_u64().unwrap_or(0) >= 1,
        "{report}"
    );
    assert_eq!(report["files_redacted"], 0, "{report}");
    let ocr_supported = report["ocr_supported"].as_bool().unwrap_or(false);
    assert_eq!(ocr_supported, limnium_core::ocr::supported(), "{report}");

    // The text PDF (and, where OCR is supported, the scanned PNG) is now
    // found by content.
    let found = json_output(&run_bin(&["find", "kestrel", "--content", "--json"], vault));
    let hits = found["hits"].as_array().cloned().unwrap_or_default();
    let pdf_hit = hits
        .iter()
        .find(|hit| hit["path"] == "docs/budget.pdf")
        .unwrap_or_else(|| panic!("PDF hit missing: {found}"));
    assert_eq!(pdf_hit["extracted"], "pdf", "{pdf_hit}");
    assert!(
        pdf_hit["matched"]
            .as_array()
            .is_some_and(|fields| fields.iter().any(|field| field == "content")),
        "{pdf_hit}"
    );
    assert!(
        pdf_hit["snippet"]
            .as_str()
            .unwrap_or_default()
            .contains("Kestrel"),
        "{pdf_hit}"
    );
    if ocr_supported {
        let png_hit = hits
            .iter()
            .find(|hit| hit["path"] == "docs/invoice.png")
            .unwrap_or_else(|| panic!("scanned PNG OCR hit missing: {found}"));
        assert_eq!(png_hit["extracted"], "ocr", "{png_hit}");
        assert!(
            png_hit["snippet"]
                .as_str()
                .unwrap_or_default()
                .to_lowercase()
                .contains("kestrel"),
            "{png_hit}"
        );
    }
    assert!(found["content_extracted_files"].as_u64().unwrap_or(0) >= 1);

    // Text index summary mentions on-device OCR and local-only behavior.
    let text_extract = run_bin(&["index", "extract", "--json"], vault);
    assert!(text_extract.status.success());
    let text_extract_human = run_bin(&["index", "extract"], vault);
    assert!(text_extract_human.status.success());
    let human = String::from_utf8_lossy(&text_extract_human.stdout);
    assert!(human.contains("extracted text:"), "{human}");
    assert!(human.contains("no telemetry"), "{human}");

    // Semantic build with the tiny offline fixture model.
    let model = tiny_model_dir();
    let build = json_output(&run_bin(
        &[
            "index",
            "semantic",
            "build",
            "--model",
            model.to_str().expect("utf8"),
            "--json",
        ],
        vault,
    ));
    assert_eq!(build["model"]["name"], "limnium-tiny-embed", "{build}");
    assert_eq!(build["model"]["dim"], 4, "{build}");
    assert!(
        build["files_embedded"].as_u64().unwrap_or(0) >= 3,
        "{build}"
    );

    let semantic_status = json_output(&run_bin(&["index", "semantic", "status", "--json"], vault));
    assert_eq!(semantic_status["state"], "present", "{semantic_status}");
    assert_eq!(
        semantic_status["model_installed"], true,
        "{semantic_status}"
    );
    assert_eq!(
        semantic_status["records"], build["records_total"],
        "{semantic_status}"
    );

    // Paraphrased query: the receipt (no "invoice"/"spring" words) ranks
    // first; unrelated documents are below the default threshold.
    let semantic = json_output(&run_bin(
        &[
            "find",
            "the invoice from last spring",
            "--semantic",
            "--json",
        ],
        vault,
    ));
    assert_eq!(semantic["semantic_enabled"], true, "{semantic}");
    assert_eq!(
        semantic["semantic_model"], "limnium-tiny-embed",
        "{semantic}"
    );
    let top = &semantic["hits"][0];
    assert_eq!(top["path"], "docs/receipt.txt", "{semantic}");
    assert!(
        top["matched"]
            .as_array()
            .is_some_and(|fields| fields.iter().any(|field| field == "semantic")),
        "{top}"
    );
    assert!(top["semantic_score"].as_f64().unwrap_or(0.0) > 0.5, "{top}");
    assert!(
        semantic["hits"].as_array().is_some_and(|hits| hits
            .iter()
            .all(|hit| hit["path"] != "docs/holiday.md" && hit["path"] != "docs/tax-return.txt")),
        "{semantic}"
    );

    // Filters blend with semantic hits: path/extension narrow the results.
    let filtered = json_output(&run_bin(
        &[
            "find",
            "the invoice from last spring",
            "--semantic",
            "--path",
            "docs/receipt.txt",
            "--extension",
            "txt",
            "--json",
        ],
        vault,
    ));
    assert!(
        filtered["hits"].as_array().is_some_and(
            |hits| !hits.is_empty() && hits.iter().all(|hit| hit["path"] == "docs/receipt.txt")
        ),
        "{filtered}"
    );
    let excluded = json_output(&run_bin(
        &[
            "find",
            "the invoice from last spring",
            "--semantic",
            "--until",
            "2000-01-01",
            "--json",
        ],
        vault,
    ));
    assert_eq!(excluded["snapshots_scanned"], 0, "{excluded}");
    assert_eq!(excluded["total_hits"], 0, "{excluded}");

    // Threshold validation and strict threshold.
    let strict = json_output(&run_bin(
        &[
            "find",
            "the invoice from last spring",
            "--semantic",
            "--semantic-threshold",
            "0.99",
            "--json",
        ],
        vault,
    ));
    assert_eq!(strict["total_hits"], 0, "{strict}");
    let bad_threshold = run_bin(
        &[
            "find",
            "anything",
            "--semantic",
            "--semantic-threshold",
            "2",
            "--json",
        ],
        vault,
    );
    assert!(!bad_threshold.status.success());

    // Semantic text summary.
    let semantic_human = run_bin(
        &[
            "find",
            "the invoice from last spring",
            "--semantic",
            "--limit",
            "1",
        ],
        vault,
    );
    assert!(semantic_human.status.success());
    let human = String::from_utf8_lossy(&semantic_human.stdout);
    assert!(
        human.contains("semantic: model limnium-tiny-embed"),
        "{human}"
    );
    assert!(human.contains("docs/receipt.txt"), "{human}");

    // Clear removes the semantic index; status reports missing again.
    let cleared = json_output(&run_bin(&["index", "semantic", "clear", "--json"], vault));
    assert_eq!(cleared["cleared"], true, "{cleared}");
    let after_clear = json_output(&run_bin(&["index", "semantic", "status", "--json"], vault));
    assert_eq!(after_clear["state"], "missing", "{after_clear}");
}

#[test]
fn daemon_serves_extract_and_semantic_requests_over_ipc() {
    let fixture = build_cli_fixture("daemon");
    let mut child = Command::new(env!("CARGO_BIN_EXE_limniumd"))
        .args([
            "--vault",
            fixture.vault.to_str().expect("utf8"),
            "--source",
            fixture.src.to_str().expect("utf8"),
            "--rpo",
            "3600",
        ])
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("spawn limniumd");
    let deadline = Instant::now() + Duration::from_secs(30);
    #[cfg(not(windows))]
    {
        let socket = limnium_cli::ipc::socket_path(&fixture.vault);
        while !socket.exists() {
            assert!(Instant::now() < deadline, "daemon never opened its socket");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    #[cfg(windows)]
    loop {
        if let Ok(reply) = limnium_cli::ipc::call(&fixture.vault, &limnium_cli::ipc::Request::Ping)
        {
            assert!(reply.ok, "ping must succeed: {reply:?}");
            break;
        }
        assert!(Instant::now() < deadline, "daemon never opened its pipe");
        std::thread::sleep(Duration::from_millis(200));
    }

    let report = json_output(&run_bin(
        &[
            "--daemon",
            "index",
            "extract",
            "--source",
            &fixture.src_canon,
            "--json",
        ],
        &fixture.vault,
    ));
    assert!(
        report["files_extracted"].as_u64().unwrap_or(0) >= 1,
        "{report}"
    );

    let build = json_output(&run_bin(
        &[
            "--daemon",
            "index",
            "semantic",
            "build",
            "--model",
            tiny_model_dir().to_str().expect("utf8"),
            "--json",
        ],
        &fixture.vault,
    ));
    assert_eq!(build["model"]["name"], "limnium-tiny-embed", "{build}");

    let status = json_output(&run_bin(
        &["--daemon", "index", "semantic", "status", "--json"],
        &fixture.vault,
    ));
    assert_eq!(status["state"], "present", "{status}");
    assert_eq!(status["model_installed"], true, "{status}");

    let semantic = json_output(&run_bin(
        &[
            "--daemon",
            "find",
            "the invoice from last spring",
            "--semantic",
            "--json",
        ],
        &fixture.vault,
    ));
    assert_eq!(
        semantic["hits"][0]["path"], "docs/receipt.txt",
        "{semantic}"
    );

    let cleared = json_output(&run_bin(
        &["--daemon", "index", "semantic", "clear", "--json"],
        &fixture.vault,
    ));
    assert_eq!(cleared["cleared"], true, "{cleared}");

    let _ = limnium_cli::ipc::call(&fixture.vault, &limnium_cli::ipc::Request::Shutdown);
    let _ = child.wait();
}
