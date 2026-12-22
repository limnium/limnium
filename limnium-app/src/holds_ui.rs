//! Pure legal-hold management UI helpers for the Policy screen (#115).
//!
//! The daemon owns legal holds (`daemon.json` `retention.hold`) through
//! the `holds` / `holds-set` IPC requests; this module parses the replies
//! into the Policy screen's view model, formats the latest anomaly
//! summary, and parses the sequence-number input. No GPUI types here, so
//! everything is unit-testable without a window.

use limnium_core::anomaly::HoldReport;

/// Latest anomaly scan summary from the daemon `status` reply
/// (`status.anomaly`), as recorded by the post-snapshot anomaly scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnomalySummary {
    pub generated_ms: u64,
    pub anomalous: bool,
    pub max_severity: String,
    pub incidents: u64,
    pub clean_snapshots: Vec<u64>,
    pub quarantined_snapshots: Vec<u64>,
    pub recommended_seq: Option<u64>,
    pub hold_candidates: Vec<u64>,
}

/// Legal-hold view-model: current holds plus the latest anomaly summary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HoldsView {
    pub holds: Vec<u64>,
    pub anomaly: Option<AnomalySummary>,
}

/// Parse the comma/whitespace-separated sequence input strictly into a
/// sorted, deduplicated list.
///
/// # Errors
///
/// Returns a user-facing message when the input is empty or contains a
/// token that is not a snapshot sequence number.
pub fn parse_seq_list(text: &str) -> Result<Vec<u64>, String> {
    let mut seqs = Vec::new();
    for token in text.split(|c: char| c == ',' || c.is_whitespace()) {
        if token.is_empty() {
            continue;
        }
        if !token.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!("`{token}` is not a snapshot sequence number"));
        }
        let seq: u64 = token
            .parse()
            .map_err(|_| format!("`{token}` is too large to be a snapshot sequence number"))?;
        seqs.push(seq);
    }
    if seqs.is_empty() {
        return Err("enter at least one snapshot sequence number".to_string());
    }
    seqs.sort_unstable();
    seqs.dedup();
    Ok(seqs)
}

fn parse_seq_array(value: &serde_json::Value) -> Vec<u64> {
    let mut seqs: Vec<u64> = value
        .as_array()
        .map(|items| items.iter().filter_map(serde_json::Value::as_u64).collect())
        .unwrap_or_default();
    seqs.sort_unstable();
    seqs.dedup();
    seqs
}

/// Parse the `holds` reply (`{"holds": [...]}`) into sorted unique
/// sequence numbers.
#[must_use]
pub fn parse_holds_reply(value: &serde_json::Value) -> Vec<u64> {
    parse_seq_array(&value["holds"])
}

/// Parse the daemon status `anomaly` summary; `None` when the daemon has
/// not recorded an anomaly scan yet (or the value is not an object).
#[must_use]
pub fn parse_anomaly_summary(value: &serde_json::Value) -> Option<AnomalySummary> {
    value.as_object()?;
    Some(AnomalySummary {
        generated_ms: value["generated_ms"].as_u64().unwrap_or(0),
        anomalous: value["anomalous"].as_bool().unwrap_or(false),
        max_severity: value["max_severity"]
            .as_str()
            .unwrap_or("unknown")
            .to_string(),
        incidents: value["incidents"].as_u64().unwrap_or(0),
        clean_snapshots: parse_seq_array(&value["clean_snapshots"]),
        quarantined_snapshots: parse_seq_array(&value["quarantined_snapshots"]),
        recommended_seq: value["recommended_seq"].as_u64(),
        hold_candidates: parse_seq_array(&value["hold_candidates"]),
    })
}

/// Build the Policy screen's holds view-model from the `holds` reply
/// and the daemon `status` reply (`status.anomaly`).
#[must_use]
pub fn holds_view_from_replies(
    holds_reply: &serde_json::Value,
    status_reply: &serde_json::Value,
) -> HoldsView {
    HoldsView {
        holds: parse_holds_reply(holds_reply),
        anomaly: status_reply.get("anomaly").and_then(parse_anomaly_summary),
    }
}

/// Format one sequence list as `#1, #4` (`none` when empty).
#[must_use]
pub fn seq_label(seqs: &[u64]) -> String {
    if seqs.is_empty() {
        "none".to_string()
    } else {
        seqs.iter()
            .map(|seq| format!("#{seq}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Lines describing the latest anomaly scan for the Legal holds card.
/// `None` means no scan has been recorded yet.
#[must_use]
pub fn anomaly_summary_lines(summary: Option<&AnomalySummary>) -> Vec<String> {
    let Some(summary) = summary else {
        return vec!["No anomaly scan recorded yet.".to_string()];
    };
    let mut lines = Vec::new();
    if summary.anomalous {
        lines.push(format!(
            "Anomaly detected — severity {} · {} incident(s)",
            summary.max_severity, summary.incidents
        ));
    } else {
        lines.push(format!(
            "No anomaly detected — severity {} · {} incident(s)",
            summary.max_severity, summary.incidents
        ));
    }
    if let Some(seq) = summary.recommended_seq {
        lines.push(format!("Recommended recovery point: snapshot #{seq}"));
    }
    if !summary.quarantined_snapshots.is_empty() {
        lines.push(format!(
            "Quarantined snapshots (do not restore): {}",
            seq_label(&summary.quarantined_snapshots)
        ));
    }
    if !summary.hold_candidates.is_empty() {
        lines.push(format!(
            "Pre-incident hold candidates: {}",
            seq_label(&summary.hold_candidates)
        ));
    }
    if summary.generated_ms > 0 {
        lines.push(format!(
            "Last scan: {}",
            limnium_cli::fmtutil::fmt_time(summary.generated_ms)
        ));
    }
    lines
}

/// Human summary of a `holds-set` report (`HoldReport`) for the toast.
#[must_use]
pub fn hold_report_message(report: &HoldReport) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !report.added.is_empty() {
        parts.push(format!("pinned {}", seq_label(&report.added)));
    }
    if !report.already_held.is_empty() {
        parts.push(format!("already held {}", seq_label(&report.already_held)));
    }
    if !report.removed.is_empty() {
        parts.push(format!("released {}", seq_label(&report.removed)));
    }
    if !report.not_held.is_empty() {
        parts.push(format!("not held {}", seq_label(&report.not_held)));
    }
    if parts.is_empty() {
        parts.push("no changes".to_string());
    }
    let prefix = if report.dry_run { "Dry run: " } else { "" };
    let suffix = if report.dry_run {
        " (nothing written)"
    } else {
        ""
    };
    format!(
        "{prefix}{} · {} legal hold(s) pinned{suffix}",
        parts.join(" · "),
        report.holds.len()
    )
}

/// Decode a `holds-set` reply value (a serialized [`HoldReport`]) into
/// the outcome message shown by the Policy screen.
///
/// # Errors
///
/// Returns a message when the reply is not a valid hold report.
pub fn hold_set_outcome(value: &serde_json::Value) -> Result<String, String> {
    serde_json::from_value::<HoldReport>(value.clone())
        .map(|report| hold_report_message(&report))
        .map_err(|error| format!("malformed hold report: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_seq_list_is_strict_sorted_and_deduped() {
        assert_eq!(
            parse_seq_list("12, 3 7,3\n9").expect("valid list"),
            vec![3, 7, 9, 12]
        );
        assert_eq!(parse_seq_list(" 5 ").expect("single"), vec![5]);
        assert_eq!(
            parse_seq_list("0, 0").expect("zero is a valid u64 token"),
            vec![0]
        );
        assert!(parse_seq_list("")
            .expect_err("empty")
            .contains("at least one"));
        assert!(parse_seq_list(" , \n ")
            .expect_err("blank")
            .contains("at least one"));
        assert!(parse_seq_list("1, two")
            .expect_err("bad token")
            .contains("`two`"));
        assert!(parse_seq_list("-1").expect_err("negative").contains("`-1`"));
        assert!(parse_seq_list("+1").expect_err("sign").contains("`+1`"));
        assert!(parse_seq_list("1.5")
            .expect_err("decimal")
            .contains("`1.5`"));
        let too_big = parse_seq_list("99999999999999999999999999").expect_err("overflow");
        assert!(too_big.contains("too large"), "{too_big}");
    }

    #[test]
    fn holds_and_status_replies_parse_into_the_view() {
        let holds_reply = serde_json::json!({
            "holds": [7, 2, 7],
            "config_file": "/vault/daemon.json"
        });
        let status_reply = serde_json::json!({
            "holds": [2, 7],
            "anomaly": {
                "generated_ms": 1_765_500_000_000_u64,
                "anomalous": true,
                "max_severity": "high",
                "incidents": 1,
                "clean_snapshots": [1, 3],
                "quarantined_snapshots": [2],
                "recommended_seq": 1,
                "hold_candidates": [1],
                "holds": [1, 7]
            }
        });
        let view = holds_view_from_replies(&holds_reply, &status_reply);
        assert_eq!(view.holds, vec![2, 7], "sorted and deduped");
        let anomaly = view.anomaly.expect("anomaly summary parsed");
        assert!(anomaly.anomalous);
        assert_eq!(anomaly.max_severity, "high");
        assert_eq!(anomaly.incidents, 1);
        assert_eq!(anomaly.recommended_seq, Some(1));
        assert_eq!(anomaly.quarantined_snapshots, vec![2]);
        assert_eq!(anomaly.clean_snapshots, vec![1, 3]);
        assert_eq!(anomaly.hold_candidates, vec![1]);
        assert_eq!(anomaly.generated_ms, 1_765_500_000_000);

        // No anomaly field / null anomaly / missing holds all degrade honestly.
        let view = holds_view_from_replies(&serde_json::json!({}), &serde_json::json!({}));
        assert_eq!(view.holds.len(), 0);
        assert!(view.anomaly.is_none());
        let status_null = serde_json::json!({ "anomaly": null });
        assert!(holds_view_from_replies(&holds_reply, &status_null)
            .anomaly
            .is_none());
    }

    #[test]
    fn anomaly_summary_lines_are_truthful_for_clean_alert_and_missing() {
        assert_eq!(
            anomaly_summary_lines(None),
            vec!["No anomaly scan recorded yet.".to_string()]
        );

        let clean = AnomalySummary {
            generated_ms: 0,
            anomalous: false,
            max_severity: "none".to_string(),
            incidents: 0,
            clean_snapshots: vec![1, 2],
            quarantined_snapshots: Vec::new(),
            recommended_seq: Some(2),
            hold_candidates: Vec::new(),
        };
        let lines = anomaly_summary_lines(Some(&clean));
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].contains("No anomaly detected"), "{lines:?}");
        assert!(lines[1].contains("snapshot #2"), "{lines:?}");

        let alert = AnomalySummary {
            generated_ms: 0,
            anomalous: true,
            max_severity: "critical".to_string(),
            incidents: 2,
            clean_snapshots: vec![1],
            quarantined_snapshots: vec![2, 3],
            recommended_seq: Some(1),
            hold_candidates: vec![1],
        };
        let lines = anomaly_summary_lines(Some(&alert));
        assert!(lines[0].contains("Anomaly detected"), "{lines:?}");
        assert!(lines[0].contains("critical"), "{lines:?}");
        assert!(lines[0].contains("2 incident(s)"), "{lines:?}");
        assert!(lines
            .iter()
            .any(|line| line.contains("Quarantined") && line.contains("#2, #3")));
        assert!(lines
            .iter()
            .any(|line| line.contains("hold candidates") && line.contains("#1")));
        assert!(
            !lines.iter().any(|line| line.contains("Last scan")),
            "zero timestamp omits the scan line: {lines:?}"
        );
    }

    #[test]
    fn hold_report_message_covers_pin_release_and_dry_run() {
        let pin = HoldReport {
            dry_run: false,
            requested: vec![5],
            added: vec![5],
            already_held: Vec::new(),
            removed: Vec::new(),
            not_held: Vec::new(),
            holds: vec![1, 5],
            config_file: "/vault/daemon.json".to_string(),
            written: true,
        };
        assert_eq!(
            hold_report_message(&pin),
            "pinned #5 · 2 legal hold(s) pinned"
        );

        let already = HoldReport {
            dry_run: true,
            requested: vec![5],
            added: Vec::new(),
            already_held: vec![5],
            removed: Vec::new(),
            not_held: Vec::new(),
            holds: vec![1, 5],
            config_file: "/vault/daemon.json".to_string(),
            written: false,
        };
        assert_eq!(
            hold_report_message(&already),
            "Dry run: already held #5 · 2 legal hold(s) pinned (nothing written)"
        );

        let release = HoldReport {
            dry_run: false,
            requested: vec![1, 9],
            added: Vec::new(),
            already_held: Vec::new(),
            removed: vec![1],
            not_held: vec![9],
            holds: vec![5],
            config_file: "/vault/daemon.json".to_string(),
            written: true,
        };
        assert_eq!(
            hold_report_message(&release),
            "released #1 · not held #9 · 1 legal hold(s) pinned"
        );

        let json = serde_json::to_value(&release).expect("json");
        assert_eq!(
            hold_set_outcome(&json).expect("report"),
            hold_report_message(&release)
        );
        let error = hold_set_outcome(&serde_json::json!({"unexpected": true}))
            .expect_err("malformed report");
        assert!(error.contains("malformed hold report"), "{error}");
    }
}
