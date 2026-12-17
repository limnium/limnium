//! Pure presentation helpers for the Settings → Help & diagnostics
//! panel (#107): summary lines and the redacted copy-to-clipboard text
//! derived from a [`DiagnosticsBundle`]. No GPUI types, unit-testable.

use std::fmt::Write as _;

use limnium_core::DiagnosticsBundle;

use crate::geometry::fmt_bytes;

/// Redacted, human-readable summary lines for the diagnostics panel.
#[must_use]
pub fn summary_lines(bundle: &DiagnosticsBundle) -> Vec<String> {
    let versions = &bundle.versions;
    let daemon = &bundle.daemon;
    let facts = &bundle.vault.facts;
    let mut lines = Vec::new();
    lines.push(format!(
        "Versions: app {} · daemon {} · engine {} · {} {}",
        versions.app,
        versions.daemon.as_deref().unwrap_or("n/a"),
        versions.engine,
        versions.os,
        versions.arch
    ));
    lines.push(format!(
        "Daemon: {} · service {} · installed {}",
        if daemon.reachable {
            "reachable"
        } else {
            "not reachable"
        },
        daemon.service_state.as_deref().unwrap_or("unknown"),
        match daemon.service_installed {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        }
    ));
    lines.push(format!(
        "Vault: {} snapshot(s) · {} slab(s) · {} stored",
        facts.snapshots,
        facts.slabs,
        fmt_bytes(facts.slab_bytes)
    ));
    let health = bundle.vault.health.as_ref().map_or_else(
        || "Health: no verify record".to_string(),
        |health| {
            format!(
                "Health: {} verified · {} failed{}",
                health.verified,
                health.failed,
                if health.sampled { " (sampled)" } else { "" }
            )
        },
    );
    lines.push(health);
    lines.push(format!(
        "Schedule: {} source(s) · RPO {} s · journal {} pending entr{}",
        bundle.schedule.sources,
        bundle
            .schedule
            .rpo_secs
            .map_or_else(|| "?".to_string(), |secs| secs.to_string()),
        bundle.journal.pending_entries,
        if bundle.journal.pending_entries == 1 {
            "y"
        } else {
            "ies"
        }
    ));
    lines.push(format!(
        "Config: encryption {} · {} webhook(s) configured · vault.toml {}",
        bundle.config.encryption_profile,
        bundle.config.webhooks_configured,
        if bundle.config.vault_toml_present {
            "present"
        } else {
            "absent"
        }
    ));
    if !bundle.warnings.is_empty() {
        lines.push(format!("Warnings: {}", bundle.warnings.len()));
    }
    lines
}

/// The text the Copy button puts on the clipboard: summary lines plus
/// the already-redacted recent logs and errors from the bundle.
#[must_use]
pub fn logs_copy_text(bundle: &DiagnosticsBundle) -> String {
    let mut out = String::new();
    out.push_str("Limnium diagnostics excerpt (redacted)\n");
    for line in summary_lines(bundle) {
        out.push_str(&line);
        out.push('\n');
    }
    let _ = writeln!(out, "\nRecent logs ({}):", bundle.recent_logs.len());
    if bundle.recent_logs.is_empty() {
        out.push_str("(none)\n");
    } else {
        for line in &bundle.recent_logs {
            out.push_str(line);
            out.push('\n');
        }
    }
    let _ = writeln!(out, "\nRecent errors ({}):", bundle.recent_errors.len());
    if bundle.recent_errors.is_empty() {
        out.push_str("(none)\n");
    } else {
        for line in &bundle.recent_errors {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !bundle.warnings.is_empty() {
        let _ = writeln!(out, "\nWarnings ({}):", bundle.warnings.len());
        for line in &bundle.warnings {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use limnium_core::{build_diagnostics, DiagnosticsContext, VaultFacts};

    fn temp_dir(name: &str) -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-app-diagui-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn summary_and_copy_text_use_redacted_bundle_content() {
        let dir = temp_dir("bundle");
        let secret = "superSecretWebhookToken123";
        std::fs::write(
            dir.join("limniumd.log"),
            format!(
                "{{\"event\":\"snapshot\",\"seq\":3}}\n\
                 {{\"event\":\"error\",\"message\":\"failed to read /Users/alice/private/file.txt token={secret}\"}}\n\
                 Authorization: Bearer bearerSecret456\n"
            ),
        )
        .expect("log");
        std::fs::write(
            dir.join("daemon.json"),
            r#"{"sources":[{"path":"/Users/alice/docs","tag":"docs"}],"rpo_secs":900,"notifications":{"webhooks":[{"url":"http://127.0.0.1:9/hook?token=webhookSecret789","events":[]}]}}"#,
        )
        .expect("daemon config");
        let facts = VaultFacts {
            snapshots: 3,
            slabs: 4,
            slab_bytes: 2_048,
            ..VaultFacts::default()
        };
        let bundle =
            build_diagnostics(&dir, &facts, &DiagnosticsContext::default()).expect("bundle");
        let summary = summary_lines(&bundle).join("\n");
        assert!(summary.contains("Versions: app"), "{summary}");
        assert!(
            summary.contains("Vault: 3 snapshot(s) · 4 slab(s)"),
            "{summary}"
        );
        assert!(summary.contains("RPO 900 s"), "{summary}");
        assert!(summary.contains("1 webhook(s) configured"), "{summary}");
        let copy = logs_copy_text(&bundle);
        for leaked in [
            secret,
            "bearerSecret456",
            "webhookSecret789",
            "/Users/alice/private/file.txt",
            "/Users/alice/docs",
        ] {
            assert!(!copy.contains(leaked), "{leaked} leaked into copy text");
            assert!(!summary.contains(leaked), "{leaked} leaked into summary");
        }
        assert!(copy.contains("Recent logs ("), "{copy}");
        assert!(copy.contains("Recent errors ("), "{copy}");
        assert!(copy.contains("snapshot"), "{copy}");
        assert!(
            copy.contains("[REDACTED]") || copy.contains("<redacted-path>"),
            "{copy}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_bundle_still_renders_structured_sections() {
        let bundle = build_diagnostics(
            &temp_dir("empty"),
            &VaultFacts::default(),
            &DiagnosticsContext::default(),
        )
        .expect("bundle");
        let copy = logs_copy_text(&bundle);
        assert!(copy.contains("(none)"), "{copy}");
        assert!(copy.contains("Recent logs (0):"), "{copy}");
        assert!(summary_lines(&bundle).len() >= 5);
    }
}
