//! Prometheus exposition for the daemon (#202).
//!
//! `limniumd --metrics-listen 127.0.0.1:9100` serves a loopback-only
//! `/metrics` endpoint in the Prometheus text format (0.0.4). Off by
//! default; nothing leaves the machine unless an operator opts in. An
//! optional bearer token (`--metrics-token` / `$LIMNIUM_METRICS_TOKEN`)
//! is checked in constant time. The body is rendered from a plain
//! [`MetricsSnapshot`] so the formatting and the HTTP handling are unit
//! tested without a daemon; the daemon fills the snapshot from its shared
//! state (plus the verify-coverage ledger on disk) per scrape.
//!
//! Paths, hostnames, source names, and webhook labels never appear in the
//! output — only counts, bytes, seconds, and small fixed-label enums — so
//! a scrape cannot leak vault locations or secrets.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::SocketAddr;

/// Metric name prefix (every series is `limnium_*`).
pub const PREFIX: &str = "limnium";

/// Everything one scrape reports. All fields are plain data; the daemon
/// builds it from its shared state and the on-disk coverage ledger.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MetricsSnapshot {
    pub app_version: String,
    pub now_ms: u64,
    /// Last successful snapshot (unix ms); `None` when none yet.
    pub last_success_ms: Option<u64>,
    pub rpo_target_secs: u64,
    pub snapshots: Option<usize>,
    pub slabs: Option<usize>,
    pub slab_bytes: Option<u64>,
    pub pending_reclaim_bytes: Option<u64>,
    pub tombstones: Option<usize>,
    pub hot_bytes: Option<u64>,
    pub warm_bytes: Option<u64>,
    pub cold_bytes: Option<u64>,
    pub latest_seq: Option<u64>,
    pub latest_logical_bytes: Option<u64>,
    pub latest_duration_ms: Option<u64>,
    /// |verified ∩ live universe| / |live universe| from the ledger.
    pub verify_coverage: Option<f64>,
    pub verify_universe: Option<u64>,
    pub maintenance_last_run_ms: Option<u64>,
    pub maintenance_cycle: u64,
    /// `battery`, `thermal`, or `user` while the schedule is held.
    pub paused_reason: Option<String>,
    pub snapshot_in_progress: bool,
    /// Alert-center records by kind wire name (bounded history).
    pub alerts_by_kind: BTreeMap<String, usize>,
    /// Configured database backup sources (#302).
    pub db_sources: Option<usize>,
    /// Recorded database backups across sources (#302).
    pub db_backups: Option<usize>,
    /// Archived database log segments across sources (#302).
    pub db_segments: Option<usize>,
    /// Latest successful database backup time (unix ms, #302).
    pub db_last_backup_ms: Option<u64>,
}

/// One HTTP response from [`handle_request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetricsResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: String,
}

impl MetricsResponse {
    /// Serialize as an HTTP/1.1 response with `Connection: close`.
    #[must_use]
    pub fn to_wire(&self) -> Vec<u8> {
        let reason = match self.status {
            200 => "OK",
            401 => "Unauthorized",
            404 => "Not Found",
            405 => "Method Not Allowed",
            _ => "Internal Server Error",
        };
        let mut out = format!(
            "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.status,
            self.content_type,
            self.body.len()
        );
        out.push_str(&self.body);
        out.into_bytes()
    }
}

/// Length-checked constant-time byte comparison for the bearer token: no
/// early return on the first mismatching byte (same shape as `serve.rs`).
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in a.iter().zip(b) {
        diff |= left ^ right;
    }
    diff == 0
}

/// Parse and validate a `--metrics-listen` value: it must be a literal
/// socket address on the loopback interface, so a typo can never expose
/// vault telemetry on a network interface.
///
/// # Errors
///
/// Returns a user-facing reason for an unparsable or non-loopback address.
pub fn parse_listen(addr: &str) -> Result<SocketAddr, String> {
    let trimmed = addr.trim();
    let parsed: SocketAddr = trimmed.parse().map_err(|_| {
        format!("metrics listen address must be ip:port (e.g. 127.0.0.1:9100), got `{trimmed}`")
    })?;
    if !parsed.ip().is_loopback() {
        return Err(format!(
            "metrics listen address must be loopback (127.0.0.1 or [::1]), got `{trimmed}`; put a reverse proxy in front if you need remote scraping"
        ));
    }
    Ok(parsed)
}

/// Answer one request head (`GET /metrics HTTP/1.1` + headers). `token`
/// is the expected bearer token when one is configured.
#[must_use]
pub fn handle_request(head: &str, token: Option<&str>, body: &str) -> MetricsResponse {
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();
    let path = path.split('?').next().unwrap_or(path);
    if let Some(expected) = token {
        let presented = lines
            .filter_map(|line| line.strip_prefix("Authorization:"))
            .find_map(|value| value.trim().strip_prefix("Bearer "))
            .map(str::trim)
            .map(str::as_bytes)
            .unwrap_or_default();
        if !constant_time_eq(presented, expected.as_bytes()) {
            return MetricsResponse {
                status: 401,
                content_type: "text/plain; charset=utf-8",
                body: "unauthorized\n".to_string(),
            };
        }
    }
    match (method, path) {
        ("GET" | "HEAD", "/metrics") => MetricsResponse {
            status: 200,
            content_type: "text/plain; version=0.0.4; charset=utf-8",
            body: if method == "HEAD" {
                String::new()
            } else {
                body.to_string()
            },
        },
        ("GET" | "HEAD", _) => MetricsResponse {
            status: 404,
            content_type: "text/plain; charset=utf-8",
            body: "not found\n".to_string(),
        },
        (_, "/metrics") => MetricsResponse {
            status: 405,
            content_type: "text/plain; charset=utf-8",
            body: "method not allowed\n".to_string(),
        },
        _ => MetricsResponse {
            status: 404,
            content_type: "text/plain; charset=utf-8",
            body: "not found\n".to_string(),
        },
    }
}

/// Emit `# HELP`, `# TYPE`, and one unlabeled series.
fn push_metric(
    out: &mut String,
    name: &str,
    kind: &str,
    help: &str,
    value: impl std::fmt::Display,
) {
    let _ = writeln!(out, "# HELP {PREFIX}_{name} {help}");
    let _ = writeln!(out, "# TYPE {PREFIX}_{name} {kind}");
    let _ = writeln!(out, "{PREFIX}_{name} {value}");
}

/// Emit `# HELP`, `# TYPE`, and every labeled series in `series`.
fn push_labeled(out: &mut String, name: &str, kind: &str, help: &str, series: &[(String, String)]) {
    let _ = writeln!(out, "# HELP {PREFIX}_{name} {help}");
    let _ = writeln!(out, "# TYPE {PREFIX}_{name} {kind}");
    for (labels, value) in series {
        let _ = writeln!(out, "{PREFIX}_{name}{{{labels}}} {value}");
    }
}

/// Render the Prometheus text exposition (0.0.4) for `snapshot`.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn render(snapshot: &MetricsSnapshot) -> String {
    let mut out = String::with_capacity(4096);
    push_labeled(
        &mut out,
        "build_info",
        "gauge",
        "Build information (value is always 1).",
        &[(
            format!("version=\"{}\"", escape_label(&snapshot.app_version)),
            "1".to_string(),
        )],
    );
    push_metric(
        &mut out,
        "up",
        "gauge",
        "1 while the daemon is serving metrics.",
        1,
    );
    push_metric(
        &mut out,
        "scrape_timestamp_seconds",
        "gauge",
        "Unix time of this scrape.",
        seconds(snapshot.now_ms),
    );
    if let Some(last) = snapshot.last_success_ms {
        push_metric(
            &mut out,
            "last_success_timestamp_seconds",
            "gauge",
            "Unix time of the last successful snapshot.",
            seconds(last),
        );
        push_metric(
            &mut out,
            "rpo_lag_seconds",
            "gauge",
            "Seconds since the last successful snapshot.",
            snapshot.now_ms.saturating_sub(last) / 1_000,
        );
    }
    push_metric(
        &mut out,
        "rpo_target_seconds",
        "gauge",
        "Configured RPO in seconds (0 = unscheduled).",
        snapshot.rpo_target_secs,
    );
    for (name, help, value) in [
        (
            "snapshots",
            "Snapshots in the vault.",
            snapshot.snapshots.map(|v| v.to_string()),
        ),
        (
            "slabs",
            "Slab files in the vault.",
            snapshot.slabs.map(|v| v.to_string()),
        ),
        (
            "slab_bytes",
            "Bytes held by slab files on disk.",
            snapshot.slab_bytes.map(|v| v.to_string()),
        ),
        (
            "pending_reclaim_bytes",
            "Tombstoned bytes awaiting their billable horizon.",
            snapshot.pending_reclaim_bytes.map(|v| v.to_string()),
        ),
        (
            "tombstones",
            "Tombstoned slabs awaiting GC.",
            snapshot.tombstones.map(|v| v.to_string()),
        ),
        (
            "hot_bytes",
            "Bytes in the hot storage class.",
            snapshot.hot_bytes.map(|v| v.to_string()),
        ),
        (
            "warm_bytes",
            "Bytes in the warm storage class.",
            snapshot.warm_bytes.map(|v| v.to_string()),
        ),
        (
            "cold_bytes",
            "Bytes in the cold storage class.",
            snapshot.cold_bytes.map(|v| v.to_string()),
        ),
        (
            "latest_snapshot_seq",
            "Sequence number of the latest snapshot.",
            snapshot.latest_seq.map(|v| v.to_string()),
        ),
        (
            "latest_snapshot_logical_bytes",
            "Logical bytes in the latest snapshot.",
            snapshot.latest_logical_bytes.map(|v| v.to_string()),
        ),
        (
            "latest_snapshot_duration_ms",
            "Wall time of the latest snapshot in milliseconds.",
            snapshot.latest_duration_ms.map(|v| v.to_string()),
        ),
        (
            "verify_universe",
            "Live drops in the last verify-coverage universe.",
            snapshot.verify_universe.map(|v| v.to_string()),
        ),
        (
            "maintenance_last_run_timestamp_seconds",
            "Unix time of the last policy maintenance pass.",
            snapshot.maintenance_last_run_ms.map(seconds),
        ),
    ] {
        if let Some(value) = value {
            push_metric(&mut out, name, "gauge", help, value);
        }
    }
    push_metric(
        &mut out,
        "maintenance_cycle",
        "counter",
        "Policy maintenance passes completed.",
        snapshot.maintenance_cycle,
    );
    push_metric(
        &mut out,
        "verify_coverage_ratio",
        "gauge",
        "Verified share of the live drop universe (0..1).",
        snapshot
            .verify_coverage
            .map_or_else(|| "NaN".to_string(), |v| format!("{v:.6}")),
    );
    push_metric(
        &mut out,
        "snapshot_in_progress",
        "gauge",
        "1 while a snapshot is running.",
        usize::from(snapshot.snapshot_in_progress),
    );
    push_metric(
        &mut out,
        "schedule_paused",
        "gauge",
        "1 while the schedule is held (see schedule_paused_reason).",
        usize::from(snapshot.paused_reason.is_some()),
    );
    let present = snapshot.paused_reason.as_deref().unwrap_or("none");
    push_labeled(
        &mut out,
        "schedule_paused_reason",
        "gauge",
        "Why the schedule is held (1 for the active reason, `none` otherwise).",
        &["none", "battery", "thermal", "user"]
            .iter()
            .map(|reason| {
                (
                    format!("reason=\"{reason}\""),
                    usize::from(*reason == present).to_string(),
                )
            })
            .collect::<Vec<_>>(),
    );
    push_labeled(
        &mut out,
        "alerts",
        "gauge",
        "Alert-center records by kind (bounded history, newest 50).",
        &snapshot
            .alerts_by_kind
            .iter()
            .map(|(kind, count)| {
                (
                    format!("kind=\"{}\"", escape_label(kind)),
                    count.to_string(),
                )
            })
            .collect::<Vec<_>>(),
    );
    if let Some(sources) = snapshot.db_sources {
        push_metric(
            &mut out,
            "db_sources",
            "gauge",
            "Configured database backup sources.",
            sources,
        );
        push_metric(
            &mut out,
            "db_backups",
            "gauge",
            "Recorded database backups across sources.",
            snapshot.db_backups.unwrap_or(0),
        );
        push_metric(
            &mut out,
            "db_segments",
            "gauge",
            "Archived database log segments across sources.",
            snapshot.db_segments.unwrap_or(0),
        );
    }
    if let Some(last) = snapshot.db_last_backup_ms {
        push_metric(
            &mut out,
            "db_last_backup_timestamp_seconds",
            "gauge",
            "Unix time of the last successful database backup.",
            seconds(last),
        );
    }
    out
}

fn seconds(ms: u64) -> String {
    format!("{}.{}", ms / 1_000, ms % 1_000)
}

fn escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> MetricsSnapshot {
        MetricsSnapshot {
            app_version: "0.1.0".to_string(),
            now_ms: 1_700_000_005_000,
            last_success_ms: Some(1_700_000_000_000),
            rpo_target_secs: 3600,
            snapshots: Some(3),
            slabs: Some(2),
            slab_bytes: Some(4096),
            latest_seq: Some(3),
            verify_coverage: Some(1.0),
            verify_universe: Some(12),
            maintenance_last_run_ms: None,
            maintenance_cycle: 7,
            paused_reason: Some("battery".to_string()),
            snapshot_in_progress: false,
            alerts_by_kind: BTreeMap::from([("snapshot_failure".to_string(), 2usize)]),
            ..Default::default()
        }
    }

    #[test]
    fn render_emits_valid_text_exposition() {
        let text = render(&sample());
        assert!(text.contains("limnium_build_info{version=\"0.1.0\"} 1\n"));
        assert!(text.contains("limnium_up 1\n"));
        assert!(text.contains("limnium_last_success_timestamp_seconds 1700000000.0\n"));
        assert!(text.contains("limnium_rpo_lag_seconds 5\n"));
        assert!(text.contains("limnium_rpo_target_seconds 3600\n"));
        assert!(text.contains("limnium_snapshots 3\n"));
        assert!(text.contains("limnium_verify_coverage_ratio 1.000000\n"));
        assert!(text.contains("limnium_schedule_paused 1\n"));
        assert!(text.contains("limnium_schedule_paused_reason{reason=\"battery\"} 1\n"));
        assert!(text.contains("limnium_schedule_paused_reason{reason=\"none\"} 0\n"));
        assert!(text.contains("limnium_alerts{kind=\"snapshot_failure\"} 2\n"));
        // Optional metrics stay absent when unknown.
        assert!(!text.contains("limnium_maintenance_last_run_timestamp_seconds"));
        // Every non-comment line is `name[labels] value`.
        for line in text.lines() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let (series, value) = line.rsplit_once(' ').expect("series value");
            assert!(
                series.starts_with("limnium_") && !series.contains(' '),
                "malformed series: {line}"
            );
            assert!(
                value.parse::<f64>().is_ok() || value == "NaN",
                "non-numeric value: {line}"
            );
        }
    }

    #[test]
    fn render_without_status_omits_vault_series() {
        let text = render(&MetricsSnapshot::default());
        assert!(text.contains("limnium_up 1\n"));
        assert!(!text.contains("limnium_snapshots "));
        assert!(text.contains("limnium_verify_coverage_ratio NaN\n"));
    }

    #[test]
    fn listen_address_must_be_loopback() {
        assert!(parse_listen("127.0.0.1:9100").is_ok());
        assert!(parse_listen("[::1]:9100").is_ok());
        assert_eq!(parse_listen("127.0.0.1:9100").expect("ok").port(), 9100);
        let public = parse_listen("0.0.0.0:9100").expect_err("must reject");
        assert!(public.contains("loopback"));
        assert!(parse_listen("localhost:9100").is_err());
        assert!(parse_listen("nine").is_err());
    }

    #[test]
    fn request_handling_checks_method_path_and_token() {
        let ok = handle_request(
            "GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n",
            None,
            "limnium_up 1\n",
        );
        assert_eq!(ok.status, 200);
        assert_eq!(ok.body, "limnium_up 1\n");
        let head = handle_request("HEAD /metrics HTTP/1.1\r\n\r\n", None, "limnium_up 1\n");
        assert_eq!(head.status, 200);
        assert_eq!(head.body.len(), 0);
        assert_eq!(
            handle_request("GET /other HTTP/1.1\r\n\r\n", None, "").status,
            404
        );
        assert_eq!(
            handle_request("POST /metrics HTTP/1.1\r\n\r\n", None, "").status,
            405
        );
        assert_eq!(
            handle_request("GET /metrics?x=1 HTTP/1.1\r\n\r\n", None, "v").body,
            "v"
        );

        let token = Some("s3cret");
        assert_eq!(
            handle_request("GET /metrics HTTP/1.1\r\n\r\n", token, "").status,
            401
        );
        assert_eq!(
            handle_request(
                "GET /metrics HTTP/1.1\r\nAuthorization: Bearer wrong\r\n\r\n",
                token,
                ""
            )
            .status,
            401
        );
        assert_eq!(
            handle_request(
                "GET /metrics HTTP/1.1\r\nAuthorization: Bearer s3cret\r\n\r\n",
                token,
                "limnium_up 1\n"
            )
            .status,
            200
        );
        let wire = ok.to_wire();
        let text = String::from_utf8(wire).expect("utf8");
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"));
        assert!(text.ends_with("limnium_up 1\n"));
    }

    #[test]
    fn labels_are_escaped() {
        assert_eq!(escape_label("a\"b\\c"), "a\\\"b\\\\c");
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }
}
