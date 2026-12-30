//! Pure restore-drill helpers (#112): compliance report rendering
//! (JSON / HTML / text), alert filtering, and the app-local store for
//! the last drill report — no GPUI types, so everything here is unit-
//! testable without a window.
//!
//! The report itself is the core [`DrillReport`] returned by
//! `Request::Drill` (the same value `limnium drill --json` prints); the
//! GUI only formats it. Nothing here invents a signature or timestamp:
//! the report carries the daemon's measured times.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use limnium_core::{AlertRecord, DrillFileReport, DrillReport};

use crate::geometry::fmt_bytes;

/// How the drill compliance report is exported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Json,
    Html,
    Text,
}

impl ReportFormat {
    /// All formats in display order.
    pub const ALL: [ReportFormat; 3] = [ReportFormat::Json, ReportFormat::Html, ReportFormat::Text];

    /// Short UI label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            ReportFormat::Json => "JSON",
            ReportFormat::Html => "HTML",
            ReportFormat::Text => "Text",
        }
    }

    /// File extension without the dot.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            ReportFormat::Json => "json",
            ReportFormat::Html => "html",
            ReportFormat::Text => "txt",
        }
    }

    /// Suggested save-panel filename.
    #[must_use]
    pub fn suggested_filename(self) -> String {
        format!("limnium-drill-report.{}", self.extension())
    }

    /// Render `report` as this format.
    #[must_use]
    pub fn render(self, report: &DrillReport) -> String {
        match self {
            ReportFormat::Json => render_json(report),
            ReportFormat::Html => render_html(report),
            ReportFormat::Text => render_text(report),
        }
    }
}

/// Compact human duration (`420 ms`, `4.2 s`, `1 m 5 s`, `2 h 3 m`).
#[must_use]
pub fn fmt_duration_ms(ms: u64) -> String {
    if ms < 1_000 {
        return format!("{ms} ms");
    }
    let secs = ms / 1_000;
    if secs < 60 {
        return format!("{:.1} s", ms as f64 / 1_000.0);
    }
    let mins = secs / 60;
    if mins < 60 {
        return format!("{} m {} s", mins, secs % 60);
    }
    let hours = mins / 60;
    format!("{} h {} m", hours, mins % 60)
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

/// RTO line: measured restore+verify time, optional target, ok/breach.
#[must_use]
pub fn rto_summary(report: &DrillReport) -> String {
    let base = fmt_duration_ms(report.rto_ms);
    match report.rto_target_ms {
        Some(target) => format!(
            "{} · target {} · {}",
            base,
            fmt_duration_ms(target),
            if report.rto_ok { "ok" } else { "breach" }
        ),
        None => format!("{base} · no target"),
    }
}

/// RPO line: tested snapshot age, optional target, compliant/breach.
#[must_use]
pub fn rpo_summary(report: &DrillReport) -> String {
    let base = fmt_duration_ms(report.rpo_age_ms);
    match report.rpo_target_ms {
        Some(target) => format!(
            "{} · target {} · {}",
            base,
            fmt_duration_ms(target),
            if report.rpo_compliant {
                "compliant"
            } else {
                "breach"
            }
        ),
        None => format!("{base} · no target"),
    }
}

/// Headline summary without the PASS/FAIL prefix:
/// `snapshot #12 · 8/8 files verified · 12 KB`.
#[must_use]
pub fn drill_headline(report: &DrillReport) -> String {
    format!(
        "snapshot #{} · {}/{} files verified · {}",
        report.snapshot,
        report.files_passed,
        report.files_selected,
        fmt_bytes(report.bytes_verified)
    )
}

/// Per-file metadata line (`4 KB · restored yes · content yes · ...`).
#[must_use]
pub fn drill_file_meta(file: &DrillFileReport) -> String {
    format!(
        "{} · restored {} · content {} · metadata {} · drops {}/{}",
        fmt_bytes(file.size),
        yes_no(file.restored),
        yes_no(file.content_verified),
        yes_no(file.metadata_verified),
        file.drops_verified,
        file.drops
    )
}

/// One-line per-file result (`[PASS] path — meta · errors: ...`).
#[must_use]
pub fn drill_file_line(file: &DrillFileReport) -> String {
    let status = if file.passed { "PASS" } else { "FAIL" };
    let mut line = format!("[{status}] {} — {}", file.path, drill_file_meta(file));
    if !file.errors.is_empty() {
        let _ = write!(line, " · errors: {}", file.errors.join("; "));
    }
    line
}

/// Escape HTML text content (paths, errors, roots are all untrusted
/// strings for the export document).
#[must_use]
pub fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// JSON export: the exact core [`DrillReport`] shape (CLI `--json` parity).
#[must_use]
pub fn render_json(report: &DrillReport) -> String {
    let mut text = serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string());
    text.push('\n');
    text
}

/// Human-readable compliance text export.
#[must_use]
pub fn render_text(report: &DrillReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Limnium restore drill — compliance evidence");
    let _ = writeln!(out, "===========================================");
    let _ = writeln!(
        out,
        "Result:        {}",
        if report.passed { "PASS" } else { "FAIL" }
    );
    let _ = writeln!(
        out,
        "Snapshot:      #{} ({}) created {}",
        report.snapshot,
        report.snapshot_root,
        limnium_cli::fmtutil::fmt_time(report.snapshot_created_ms)
    );
    let _ = writeln!(
        out,
        "Started:       {}",
        limnium_cli::fmtutil::fmt_time(report.started_ms)
    );
    let _ = writeln!(
        out,
        "Finished:      {}",
        limnium_cli::fmtutil::fmt_time(report.finished_ms)
    );
    let _ = writeln!(out, "RTO:           {}", rto_summary(report));
    let _ = writeln!(out, "RPO age:       {}", rpo_summary(report));
    let _ = writeln!(
        out,
        "Sample:        seed {} · requested {} · selected {} of {} regular file(s)",
        report.seed, report.requested_sample, report.files_selected, report.files_total
    );
    let _ = writeln!(
        out,
        "Files:         {} passed · {} failed",
        report.files_passed, report.files_failed
    );
    let _ = writeln!(
        out,
        "Bytes:         {} restored · {} verified",
        fmt_bytes(report.bytes_restored),
        fmt_bytes(report.bytes_verified)
    );
    let _ = writeln!(
        out,
        "Drops:         {} / {} BLAKE3-verified",
        report.drops_verified, report.drops_total
    );
    let _ = writeln!(
        out,
        "Scratch:       {}",
        if report.scratch_cleaned {
            "cleaned"
        } else {
            "retained"
        }
    );
    if let Some(path) = &report.scratch_path {
        let _ = writeln!(out, "Scratch path:  {path}");
    }
    if let Some(error) = &report.error {
        let _ = writeln!(out, "Error:         {error}");
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "Per-file results ({}):", report.files.len());
    for file in &report.files {
        let _ = writeln!(out, "  {}", drill_file_line(file));
        for error in &file.errors {
            let _ = writeln!(out, "      error: {error}");
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Read-only drill: the vault was never mutated; the scratch restore is removed after verification."
    );
    out
}

/// Self-contained HTML compliance report (no external assets or scripts).
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn render_html(report: &DrillReport) -> String {
    const STYLE: &str = "body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;\
color:#0f172a;background:#f8fafc;margin:2rem;line-height:1.45}\
h1{font-size:1.4rem;margin:0 0 .25rem}h2{font-size:1rem;margin:1.5rem 0 .5rem}\
table{border-collapse:collapse;width:100%;background:#fff}\
th,td{border:1px solid #cbd5e1;padding:.4rem .6rem;text-align:left;vertical-align:top;font-size:.9rem}\
th{background:#e2e8f0}tr.fail td{background:#fef2f2}\
.badge{display:inline-block;padding:.2rem .6rem;border-radius:999px;font-weight:600;color:#fff}\
.pass{background:#16a34a}.fail{background:#dc2626}.muted{color:#475569}";
    let (status, class) = if report.passed {
        ("PASS", "pass")
    } else {
        ("FAIL", "fail")
    };
    let mut html = String::new();
    let _ = write!(
        html,
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
<title>Limnium restore drill report — snapshot #{}</title>\n<style>{STYLE}</style>\n\
</head>\n<body>\n<h1>Limnium restore drill — compliance evidence</h1>\n\
<p class=\"muted\">Snapshot #{} · {}</p>\n\
<p><span class=\"badge {class}\">{status}</span></p>\n",
        report.snapshot,
        report.snapshot,
        escape_html(&report.snapshot_root),
    );
    html.push_str("<h2>Summary</h2>\n<table>\n<tbody>\n");
    let rows: Vec<(&str, String)> = vec![
        ("Snapshot", format!("#{}", report.snapshot)),
        (
            "Snapshot created",
            limnium_cli::fmtutil::fmt_time(report.snapshot_created_ms),
        ),
        (
            "Drill started",
            limnium_cli::fmtutil::fmt_time(report.started_ms),
        ),
        (
            "Drill finished",
            limnium_cli::fmtutil::fmt_time(report.finished_ms),
        ),
        ("RTO", rto_summary(report)),
        ("RPO age", rpo_summary(report)),
        (
            "Sample",
            format!(
                "seed {} · requested {} · selected {} of {} regular file(s)",
                report.seed, report.requested_sample, report.files_selected, report.files_total
            ),
        ),
        (
            "Files",
            format!(
                "{} passed · {} failed",
                report.files_passed, report.files_failed
            ),
        ),
        (
            "Bytes",
            format!(
                "{} restored · {} verified",
                fmt_bytes(report.bytes_restored),
                fmt_bytes(report.bytes_verified)
            ),
        ),
        (
            "Drops",
            format!(
                "{} / {} BLAKE3-verified",
                report.drops_verified, report.drops_total
            ),
        ),
        (
            "Scratch",
            if report.scratch_cleaned {
                "cleaned".to_string()
            } else {
                "retained".to_string()
            },
        ),
    ];
    for (label, value) in rows {
        let _ = writeln!(
            html,
            "<tr><th>{}</th><td>{}</td></tr>",
            escape_html(label),
            escape_html(&value)
        );
    }
    if let Some(path) = &report.scratch_path {
        let _ = writeln!(
            html,
            "<tr><th>Scratch path</th><td>{}</td></tr>",
            escape_html(path)
        );
    }
    if let Some(error) = &report.error {
        let _ = writeln!(
            html,
            "<tr><th>Error</th><td>{}</td></tr>",
            escape_html(error)
        );
    }
    html.push_str("</tbody>\n</table>\n");
    let _ = write!(
        html,
        "<h2>Per-file results ({})</h2>\n<table>\n<thead><tr>\
<th>Status</th><th>Path</th><th>Size</th><th>Restored</th><th>Content</th>\
<th>Metadata</th><th>Drops</th><th>BLAKE3</th><th>Expected BLAKE3</th><th>Errors</th>\
</tr></thead>\n<tbody>\n",
        report.files.len()
    );
    for file in &report.files {
        let (file_status, file_class) = if file.passed {
            ("PASS", "pass")
        } else {
            ("FAIL", "fail")
        };
        let _ = writeln!(
            html,
            "<tr class=\"{file_class}\"><td><span class=\"badge {file_class}\">{file_status}</span></td>\
<td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}/{}</td>\
<td>{}</td><td>{}</td><td>{}</td></tr>",
            escape_html(&file.path),
            fmt_bytes(file.size),
            yes_no(file.restored),
            yes_no(file.content_verified),
            yes_no(file.metadata_verified),
            file.drops_verified,
            file.drops,
            escape_html(file.blake3.as_deref().unwrap_or("—")),
            escape_html(file.expected_blake3.as_deref().unwrap_or("—")),
            escape_html(&file.errors.join("; ")),
        );
    }
    html.push_str(
        "</tbody>\n</table>\n<p class=\"muted\">Read-only drill: the vault was never mutated; \
the scratch restore is removed after verification. Generated by Limnium from the core \
restore-drill report.</p>\n</body>\n</html>\n",
    );
    html
}

/// True when an alert-center record describes a restore drill (scheduled
/// drills raise an `audit_anomaly` with `details.phase = "drill"`).
#[must_use]
pub fn is_drill_alert(alert: &AlertRecord) -> bool {
    if alert
        .details
        .get("phase")
        .and_then(serde_json::Value::as_str)
        == Some("drill")
    {
        return true;
    }
    let needle = "drill";
    alert.title.to_lowercase().contains(needle) || alert.message.to_lowercase().contains(needle)
}

/// Drill-related alert-center records, newest first.
#[must_use]
pub fn drill_alerts(alerts: &[AlertRecord]) -> Vec<AlertRecord> {
    alerts
        .iter()
        .rev()
        .filter(|alert| is_drill_alert(alert))
        .cloned()
        .collect()
}

/// App-local store for the last manual drill report:
/// `$LIMNIUM_APP_PREFS` sibling `app-drill.json`, else
/// `~/.limnium/app-drill.json`.
#[must_use]
pub fn drill_store_path() -> PathBuf {
    crate::prefs::prefs_path().with_file_name("app-drill.json")
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct StoredDrill {
    vault: String,
    report: DrillReport,
}

fn vault_key(vault_dir: &Path) -> String {
    std::fs::canonicalize(vault_dir)
        .unwrap_or_else(|_| vault_dir.to_path_buf())
        .to_string_lossy()
        .to_string()
}

/// Load the last drill report saved for `vault_dir` (missing, corrupt,
/// or another vault's report => `None`).
#[must_use]
pub fn load_last_drill(vault_dir: &Path) -> Option<DrillReport> {
    load_last_drill_at(&drill_store_path(), vault_dir)
}

/// [`load_last_drill`] against an explicit store path (testable).
#[must_use]
pub fn load_last_drill_at(path: &Path, vault_dir: &Path) -> Option<DrillReport> {
    let text = std::fs::read_to_string(path).ok()?;
    let stored: StoredDrill = serde_json::from_str(&text).ok()?;
    (stored.vault == vault_key(vault_dir)).then_some(stored.report)
}

/// Persist the last drill report for `vault_dir` (best-effort app-local
/// evidence; errors are surfaced to the caller as a toast).
///
/// # Errors
///
/// Human-readable messages when the store cannot be created or written.
pub fn save_last_drill(vault_dir: &Path, report: &DrillReport) -> Result<(), String> {
    save_last_drill_at(&drill_store_path(), vault_dir, report)
}

/// [`save_last_drill`] against an explicit store path (testable).
///
/// # Errors
///
/// Human-readable messages when the store cannot be created or written.
pub fn save_last_drill_at(
    path: &Path,
    vault_dir: &Path,
    report: &DrillReport,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("create {}: {error}", parent.display()))?;
        }
    }
    let stored = StoredDrill {
        vault: vault_key(vault_dir),
        report: report.clone(),
    };
    let text = serde_json::to_string_pretty(&stored)
        .map_err(|error| format!("serialize drill report: {error}"))?;
    std::fs::write(path, text).map_err(|error| format!("write {}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use limnium_core::{AlertKind, DrillFileReport};
    use serde_json::json;

    fn file(path: &str, passed: bool) -> DrillFileReport {
        DrillFileReport {
            path: path.to_string(),
            size: 4096,
            passed,
            restored: true,
            content_verified: passed,
            metadata_verified: passed,
            blake3: Some("abc123".to_string()),
            expected_blake3: Some("abc123".to_string()),
            drops: 2,
            drops_verified: if passed { 2 } else { 1 },
            errors: if passed {
                Vec::new()
            } else {
                vec!["drop mismatch <frame> & \"bytes\"".to_string()]
            },
        }
    }

    fn sample_report(passed: bool) -> DrillReport {
        DrillReport {
            snapshot: 12,
            snapshot_root: "/Users/lake/Documents".to_string(),
            snapshot_created_ms: 1_765_500_000_000,
            started_ms: 1_765_500_100_000,
            finished_ms: 1_765_500_100_420,
            duration_ms: 420,
            rto_ms: 420,
            rpo_age_ms: 100_000,
            rpo_target_ms: Some(300_000),
            rpo_compliant: true,
            rto_target_ms: Some(5_000),
            rto_ok: true,
            seed: 42,
            requested_sample: 8,
            files_total: 12,
            files_selected: 2,
            files_passed: if passed { 2 } else { 1 },
            files_failed: usize::from(!passed),
            bytes_restored: 8192,
            bytes_verified: 8192,
            drops_total: 4,
            drops_verified: if passed { 4 } else { 3 },
            erofs_verification: limnium_core::vm_export::ErofsVerificationReport::default(),
            erofs_verified: false,
            passed,
            files: vec![
                file("docs/thesis.ch", true),
                file("docs/<bad & \"name\">.txt", passed),
            ],
            scratch_cleaned: true,
            scratch_path: None,
            error: None,
        }
    }

    #[test]
    fn duration_formatting_is_human_readable() {
        assert_eq!(fmt_duration_ms(0), "0 ms");
        assert_eq!(fmt_duration_ms(420), "420 ms");
        assert_eq!(fmt_duration_ms(4_200), "4.2 s");
        assert_eq!(fmt_duration_ms(65_000), "1 m 5 s");
        assert_eq!(fmt_duration_ms(3_700_000), "1 h 1 m");
    }

    #[test]
    fn rpo_rto_and_headline_report_pass_fail() {
        let report = sample_report(true);
        assert_eq!(rto_summary(&report), "420 ms · target 5.0 s · ok");
        assert_eq!(
            rpo_summary(&report),
            "1 m 40 s · target 5 m 0 s · compliant"
        );
        assert_eq!(
            drill_headline(&report),
            "snapshot #12 · 2/2 files verified · 8 KB"
        );
        assert_eq!(
            drill_file_meta(&report.files[0]),
            "4 KB · restored yes · content yes · metadata yes · drops 2/2"
        );
        assert_eq!(
            drill_file_line(&report.files[0]),
            "[PASS] docs/thesis.ch — 4 KB · restored yes · content yes · metadata yes · drops 2/2"
        );
        let mut no_target = report.clone();
        no_target.rto_target_ms = None;
        no_target.rpo_target_ms = None;
        assert_eq!(rto_summary(&no_target), "420 ms · no target");
        assert_eq!(rpo_summary(&no_target), "1 m 40 s · no target");
        let mut failed = sample_report(false);
        failed.rto_ok = false;
        failed.rpo_compliant = false;
        assert!(rto_summary(&failed).ends_with("breach"));
        assert!(rpo_summary(&failed).ends_with("breach"));
        let line = drill_file_line(&failed.files[1]);
        assert!(
            line.starts_with("[FAIL] docs/<bad & \"name\">.txt"),
            "{line}"
        );
        assert!(line.contains("errors: drop mismatch"), "{line}");
    }

    #[test]
    fn text_report_contains_all_evidence_sections() {
        let report = sample_report(false);
        let text = render_text(&report);
        assert!(text.contains("Limnium restore drill — compliance evidence"));
        assert!(text.contains("Result:        FAIL"));
        assert!(text.contains("Snapshot:      #12 (/Users/lake/Documents) created 2025-"));
        assert!(text.contains("RTO:           420 ms · target 5.0 s · ok"));
        assert!(text.contains("RPO age:       1 m 40 s · target 5 m 0 s · compliant"));
        assert!(text.contains("Files:         1 passed · 1 failed"));
        assert!(text.contains("Drops:         3 / 4 BLAKE3-verified"));
        assert!(text.contains("Scratch:       cleaned"));
        assert!(text.contains("[PASS] docs/thesis.ch"));
        assert!(text.contains("[FAIL] docs/<bad & \"name\">.txt"));
        assert!(text.contains("error: drop mismatch"));
        assert!(text.contains("never mutated"));
    }

    #[test]
    fn html_report_is_self_contained_and_escapes_untrusted_text() {
        let report = sample_report(false);
        let html = render_html(&report);
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("<meta charset=\"utf-8\">"));
        assert!(html.contains("class=\"badge fail\">FAIL</span>"));
        assert!(
            html.contains("&lt;bad &amp; &quot;name&quot;&gt;.txt"),
            "path must be escaped"
        );
        assert!(html.contains("drop mismatch &lt;frame&gt; &amp; &quot;bytes&quot;"));
        assert!(
            !html.contains("<bad"),
            "raw markup from a path must never leak"
        );
        assert!(html.contains("BLAKE3"));
        assert!(html.contains("Expected BLAKE3"));
        assert!(html.contains("<tr class=\"fail\">"));
        assert!(html.contains("never mutated"));
        // Every format is non-empty.
        assert!(!render_text(&report).is_empty(), "expected empty");
        assert!(!render_json(&report).is_empty(), "expected empty");
    }

    #[test]
    fn escape_html_covers_all_special_characters() {
        assert_eq!(
            escape_html("<a href=\"x\">&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;"
        );
        assert_eq!(escape_html("plain"), "plain");
    }

    #[test]
    fn json_report_roundtrips_to_the_core_drill_report() {
        let report = sample_report(true);
        let text = render_json(&report);
        let parsed: DrillReport = serde_json::from_str(&text).expect("valid drill report json");
        assert_eq!(parsed, report);
        assert!(text.ends_with('\n'));
        // The exact core field names appear (CLI `--json` parity).
        assert!(text.contains("\"snapshot\": 12"));
        assert!(text.contains("\"rpo_compliant\": true"));
        assert!(text.contains("\"scratch_cleaned\": true"));
    }

    #[test]
    fn report_formats_have_labels_extensions_and_filenames() {
        assert_eq!(
            ReportFormat::ALL.map(ReportFormat::label),
            ["JSON", "HTML", "Text"]
        );
        assert_eq!(
            ReportFormat::ALL.map(ReportFormat::extension),
            ["json", "html", "txt"]
        );
        assert_eq!(
            ReportFormat::Html.suggested_filename(),
            "limnium-drill-report.html"
        );
        let report = sample_report(true);
        assert_eq!(ReportFormat::Json.render(&report), render_json(&report));
        assert_eq!(ReportFormat::Html.render(&report), render_html(&report));
        assert_eq!(ReportFormat::Text.render(&report), render_text(&report));
    }

    #[test]
    fn drill_alerts_filter_by_phase_or_text_newest_first() {
        let alert = |ts_ms: u64, kind: AlertKind, message: &str, details: serde_json::Value| {
            serde_json::from_value::<AlertRecord>(json!({
                "ts_ms": ts_ms,
                "kind": kind,
                "title": kind.title(),
                "message": message,
                "details": details,
            }))
            .expect("alert record")
        };
        let alerts = vec![
            alert(
                1,
                AlertKind::SnapshotSuccess,
                "Snapshot succeeded",
                json!({}),
            ),
            alert(
                2,
                AlertKind::AuditAnomaly,
                "Scheduled restore drill failed: 1 of 4 sampled file(s) failed",
                json!({"phase": "drill", "snapshot": 9}),
            ),
            alert(
                3,
                AlertKind::AuditAnomaly,
                "Scheduled audit failed: corrupt",
                json!({"phase": "scrub"}),
            ),
            alert(4, AlertKind::AtRisk, "manual drill reminder", json!({})),
        ];
        let drill = drill_alerts(&alerts);
        assert_eq!(drill.len(), 2, "only drill-related records");
        assert_eq!(drill[0].ts_ms, 4, "newest first");
        assert_eq!(drill[1].ts_ms, 2);
        assert!(is_drill_alert(&drill[1]));
        assert!(!is_drill_alert(&alerts[2]));
        assert!(!is_drill_alert(&alerts[0]));
    }

    #[test]
    fn last_drill_store_roundtrips_per_vault() {
        let root =
            std::env::temp_dir().join(format!("limnium-drill-store-test-{}", std::process::id()));
        let vault_a = root.join("vault-a");
        let vault_b = root.join("vault-b");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&vault_a).expect("vault a");
        std::fs::create_dir_all(&vault_b).expect("vault b");
        let store = root.join("nested").join("app-drill.json");
        let report = sample_report(false);
        assert_eq!(load_last_drill_at(&store, &vault_a), None, "missing store");
        save_last_drill_at(&store, &vault_a, &report).expect("save");
        assert_eq!(load_last_drill_at(&store, &vault_a), Some(report.clone()));
        assert_eq!(
            load_last_drill_at(&store, &vault_b),
            None,
            "another vault's report is never shown"
        );
        std::fs::write(&store, "not json").expect("corrupt");
        assert_eq!(load_last_drill_at(&store, &vault_a), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn store_path_is_a_sibling_of_the_app_prefs_file() {
        let prefs = crate::prefs::prefs_path();
        let store = drill_store_path();
        assert_eq!(store.parent(), prefs.parent());
        assert_eq!(
            store.file_name().and_then(std::ffi::OsStr::to_str),
            Some("app-drill.json")
        );
    }
}
