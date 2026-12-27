//! `limnium compliance` (#210): the signed compliance report (JSON,
//! Markdown, and — behind the `pdf` feature — PDF), signature
//! verification, tamper detection, and drift against the live vault.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-compliance-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct BinGuard(PathBuf);

impl Drop for BinGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_bin_raw(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn run_bin(args: &[&str], vault: &Path) -> Output {
    let out = run_bin_raw(args, vault);
    assert!(
        out.status.success(),
        "`limnium {}` failed ({}): {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn json(out: &Output) -> serde_json::Value {
    serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim()).expect("json")
}

/// Every string shown by the PDF's content streams: `(literal) Tj` and
/// `<hex> Tj` forms, decoded to bytes.
#[cfg(feature = "pdf")]
fn pdf_text(bytes: &[u8]) -> String {
    let mut out = Vec::new();
    let mut index = 0;
    while let Some(offset) = bytes[index..].iter().position(|b| *b == b'(' || *b == b'<') {
        let start = index + offset;
        let close = if bytes[start] == b'(' { b')' } else { b'>' };
        let Some(end) = bytes[start + 1..].iter().position(|b| *b == close) else {
            break;
        };
        let end = start + 1 + end;
        let token = &bytes[start + 1..end];
        if bytes[start] == b'(' {
            out.extend_from_slice(token);
        } else {
            for pair in token.chunks(2) {
                if pair.len() == 2 {
                    if let (Some(hi), Some(lo)) = (hex(pair[0]), hex(pair[1])) {
                        out.push(hi * 16 + lo);
                    }
                }
            }
        }
        out.push(b'\n');
        index = end + 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

#[cfg(feature = "pdf")]
fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn check_status<'a>(report: &'a serde_json::Value, id: &str) -> &'a str {
    report["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["id"] == id)
        .unwrap_or_else(|| panic!("missing check {id}: {}", report["checks"]))["status"]
        .as_str()
        .unwrap_or("?")
}

fn signed_backup(vault: &Path, src: &Path, signer: &Path, content: &str) {
    std::fs::write(src.join("doc.txt"), content).expect("write source");
    run_bin(
        &[
            "backup",
            src.to_str().unwrap(),
            "--tag",
            "docs",
            "--signing-key",
            signer.to_str().unwrap(),
            "--json",
        ],
        vault,
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn compliance_report_signs_renders_verifies_and_detects_tampering() {
    let work = workdir("report");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    run_bin(&["init"], &vault);
    let signer = work.join("signer.pem");
    run_bin(
        &[
            "key",
            "generate-signing",
            "--out",
            signer.to_str().unwrap(),
            "--json",
        ],
        &vault,
    );
    signed_backup(&vault, &src, &signer, "one");
    signed_backup(&vault, &src, &signer, "two");
    // Verify coverage and a legal hold feed the report's evidence.
    run_bin(&["verify", "--json"], &vault);
    run_bin(&["hold", "add", "1", "--json"], &vault);

    let report_path = work.join("report.json");
    let markdown_path = work.join("report.md");
    let out = run_bin(
        &[
            "compliance",
            "report",
            "--period",
            "30d",
            "--out",
            report_path.to_str().unwrap(),
            "--markdown",
            markdown_path.to_str().unwrap(),
            "--sign",
            "--signing-key",
            signer.to_str().unwrap(),
            "--json",
        ],
        &vault,
    );
    let report = json(&out);
    assert_eq!(report["version"].as_u64(), Some(1));
    assert_eq!(report["period_days"].as_u64(), Some(30));
    assert!(
        report["signature"].as_str().is_some_and(|s| !s.is_empty()),
        "{report}"
    );
    assert_eq!(report["out"].as_str(), Some(report_path.to_str().unwrap()));
    assert_eq!(
        report["evidence"]["snapshots"]["in_period"].as_u64(),
        Some(2),
        "{report}"
    );
    assert_eq!(
        report["evidence"]["snapshots"]["signed_in_period"].as_u64(),
        Some(2)
    );
    assert_eq!(
        report["evidence"]["holds"]["holds"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    let on_disk: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report_path).expect("report"))
            .expect("report json");
    // The CLI adds the output paths to its JSON; the document itself is
    // exactly the signed report.
    let mut document = report.clone();
    for key in ["out", "markdown", "pdf"] {
        document.as_object_mut().expect("object").remove(key);
    }
    assert_eq!(on_disk, document);

    // Evidence-backed checks pass; the migrated (unpinned) policy and the
    // disabled object-lock mode are honest warnings.
    assert_eq!(check_status(&report, "integrity.verify_coverage"), "pass");
    assert_eq!(check_status(&report, "integrity.audit_chain"), "pass");
    assert_eq!(check_status(&report, "integrity.anchor"), "pass");
    assert_eq!(check_status(&report, "holds.resolvable"), "pass");
    assert_eq!(check_status(&report, "rpo.target"), "pass");
    assert_eq!(check_status(&report, "snapshots.signed"), "pass");
    assert_eq!(check_status(&report, "policy.defined"), "warn");
    assert_eq!(report["overall"].as_str(), Some("warn"), "{report}");

    let markdown = std::fs::read_to_string(&markdown_path).expect("markdown");
    assert!(
        markdown.contains("# Limnium compliance report"),
        "{markdown}"
    );
    assert!(markdown.contains("## Checks"), "{markdown}");
    assert!(markdown.contains("integrity.anchor"), "{markdown}");
    assert!(
        markdown.contains("## What this report does not claim"),
        "{markdown}"
    );

    // A fresh report verifies: signature valid, no drift.
    let verified = json(&run_bin(
        &[
            "compliance",
            "verify",
            report_path.to_str().unwrap(),
            "--json",
        ],
        &vault,
    ));
    assert_eq!(verified["ok"].as_bool(), Some(true), "{verified}");
    assert_eq!(verified["signature_valid"].as_bool(), Some(true));
    assert!(
        verified["signer"].as_str().is_some_and(|s| !s.is_empty()),
        "{verified}"
    );
    assert_eq!(verified["drift"].as_array().map(Vec::len), Some(0));

    // Tampering with any number invalidates the signature.
    let mut tampered = on_disk.clone();
    tampered["evidence"]["snapshots"]["total"] = serde_json::json!(99);
    std::fs::write(
        &report_path,
        serde_json::to_string_pretty(&tampered).unwrap(),
    )
    .expect("tamper");
    let tampered_out = json(&run_bin(
        &[
            "compliance",
            "verify",
            report_path.to_str().unwrap(),
            "--json",
        ],
        &vault,
    ));
    assert_eq!(tampered_out["ok"].as_bool(), Some(false));
    assert_eq!(tampered_out["signature_valid"].as_bool(), Some(false));
    assert!(
        !tampered_out["errors"].as_array().unwrap().is_empty(),
        "{tampered_out}"
    );

    // Restoring the signed report and adding a snapshot yields drift with a
    // still-valid signature.
    std::fs::write(
        &report_path,
        serde_json::to_string_pretty(&on_disk).unwrap(),
    )
    .expect("restore");
    signed_backup(&vault, &src, &signer, "three");
    let drifted = json(&run_bin(
        &[
            "compliance",
            "verify",
            report_path.to_str().unwrap(),
            "--json",
        ],
        &vault,
    ));
    assert_eq!(drifted["signature_valid"].as_bool(), Some(true));
    assert_eq!(drifted["ok"].as_bool(), Some(false));
    let drift: Vec<String> = drifted["drift"]
        .as_array()
        .expect("drift")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .map(str::to_string)
        .collect();
    assert!(
        drift.iter().any(|d| d.starts_with("catalog_digest:")),
        "{drift:?}"
    );
    assert!(
        drift
            .iter()
            .any(|d| d.starts_with("evidence.snapshots.total:")),
        "{drift:?}"
    );

    // An unsigned report verifies as not ok with an explicit error.
    let unsigned_path = work.join("unsigned.json");
    run_bin(
        &[
            "compliance",
            "report",
            "--out",
            unsigned_path.to_str().unwrap(),
        ],
        &vault,
    );
    let unsigned = json(&run_bin(
        &[
            "compliance",
            "verify",
            unsigned_path.to_str().unwrap(),
            "--json",
        ],
        &vault,
    ));
    assert_eq!(unsigned["ok"].as_bool(), Some(false));
    assert_eq!(unsigned["signature_valid"].as_bool(), Some(false));
    assert!(
        unsigned["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e.as_str().unwrap_or("").contains("unsigned")),
        "{unsigned}"
    );

    // Human output summarises the checks without --json.
    let text = String::from_utf8_lossy(
        &run_bin(
            &["compliance", "verify", report_path.to_str().unwrap()],
            &vault,
        )
        .stdout,
    )
    .to_string();
    assert!(text.contains("compliance verify: FAILED"), "{text}");
    assert!(text.contains("drift:"), "{text}");
}

#[cfg(feature = "pdf")]
#[test]
fn compliance_report_renders_a_pdf_with_the_same_numbers() {
    let work = workdir("pdf");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    run_bin(&["init"], &vault);
    std::fs::write(src.join("doc.txt"), "pdf").expect("write source");
    run_bin(
        &["backup", src.to_str().unwrap(), "--tag", "docs", "--json"],
        &vault,
    );
    let pdf_path = work.join("report.pdf");
    let report_path = work.join("report.json");
    let out = run_bin(
        &[
            "compliance",
            "report",
            "--period",
            "7d",
            "--out",
            report_path.to_str().unwrap(),
            "--pdf",
            pdf_path.to_str().unwrap(),
            "--json",
        ],
        &vault,
    );
    let report = json(&out);
    let bytes = std::fs::read(&pdf_path).expect("pdf");
    assert!(
        bytes.starts_with(b"%PDF-"),
        "{}",
        String::from_utf8_lossy(&bytes[..8])
    );
    assert!(
        bytes.windows(5).any(|w| w == b"%%EOF"),
        "missing EOF marker"
    );
    // Same numbers: the check ids and the in-period snapshot count are in
    // the uncompressed content stream (pdf-writer hex-encodes any string
    // with non-ASCII bytes, so collect both literal and hex strings).
    let text = pdf_text(&bytes);
    for id in [
        "policy.defined",
        "retention.configured",
        "integrity.anchor",
        "rpo.target",
    ] {
        assert!(text.contains(id), "pdf lacks {id}");
    }
    let in_period = report["evidence"]["snapshots"]["in_period"]
        .as_u64()
        .unwrap_or(0);
    assert!(
        text.contains(&format!("{in_period} in catalog")),
        "pdf lacks the snapshot count: {in_period}"
    );
}

#[cfg(not(feature = "pdf"))]
#[test]
fn compliance_report_pdf_requires_the_feature() {
    let work = workdir("nopdf");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    run_bin(&["init"], &vault);
    let out = run_bin_raw(
        &[
            "compliance",
            "report",
            "--pdf",
            work.join("report.pdf").to_str().unwrap(),
        ],
        &vault,
    );
    assert!(!out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("pdf"),
        "{out:?}"
    );
}

#[test]
fn compliance_report_rejects_bad_periods() {
    let work = workdir("period");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    run_bin(&["init"], &vault);
    for period in ["0", "abc", "2x"] {
        let out = run_bin_raw(&["compliance", "report", "--period", period], &vault);
        assert!(!out.status.success(), "--period {period} should fail");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("invalid --period"),
            "{out:?}"
        );
    }
    let out_path = work.join("r.json");
    let weeks = json(&run_bin(
        &[
            "compliance",
            "report",
            "--period",
            "2w",
            "--out",
            out_path.to_str().unwrap(),
            "--json",
        ],
        &vault,
    ));
    assert_eq!(weeks["period_days"].as_u64(), Some(14), "{weeks}");
}
