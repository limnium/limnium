//! Opt-in OpenTelemetry OTLP/HTTP JSON export (#202).
//!
//! Compiled behind the `otel` feature (pure Rust, no new dependencies:
//! the OTLP/HTTP JSON encoding is produced with `serde_json` and posted
//! with the existing [`limnium_core::http::HttpClient`], which verifies
//! TLS against the OS trust store). `limniumd` pushes the same
//! [`MetricsSnapshot`] it renders for Prometheus to `{endpoint}/v1/metrics`
//! every `interval_secs`, plus `{endpoint}/v1/traces` with one `snapshot`
//! span for the newest completed snapshot when `traces` is enabled.
//!
//! Nothing leaves the machine unless `daemon.json` configures `otlp`.
//! Endpoint and header values may be `env:NAME` references so tokens do
//! not live in config; resolved header values are never logged. Only
//! counts, bytes, seconds, and fixed-label enums are exported — never
//! paths, hostnames, source names, or secrets.

use std::time::Duration;

use serde_json::{json, Value};

use limnium_core::http::HttpClient;

use crate::config::OtlpConfig;
use crate::metrics::MetricsSnapshot;

/// Resolved OTLP endpoint: base URL (without `/v1/metrics` suffix) and
/// the resolved header list (kept out of `Debug`/errors).
#[derive(Clone)]
pub struct ResolvedOtlp {
    pub base: String,
    pub headers: Vec<(String, String)>,
}

impl std::fmt::Debug for ResolvedOtlp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedOtlp")
            .field("base", &self.base)
            .field("headers", &self.headers.len())
            .finish()
    }
}

/// A completed snapshot's trace metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtelSnapshot {
    pub seq: u64,
    pub created_ms: u64,
    pub duration_ms: u64,
    pub logical_bytes: u64,
    pub root: String,
}

/// Resolve an `env:NAME` reference (trimmed) or return the literal.
fn resolve_ref(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if let Some(name) = trimmed.strip_prefix("env:") {
        let name = name.trim();
        if name.is_empty() {
            return Err("env: reference has an empty variable name".to_string());
        }
        std::env::var(name).map_err(|_| format!("environment variable {name} is not set"))
    } else {
        Ok(trimmed.to_string())
    }
}

fn normalize_endpoint(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let http = trimmed.starts_with("http://");
    let https = trimmed.starts_with("https://");
    if !http && !https {
        return Err(format!(
            "OTLP endpoint must be an http:// or https:// URL, got `{}`",
            redact_url(trimmed)
        ));
    }
    let mut base = trimmed.to_string();
    for suffix in ["/v1/metrics", "/v1/traces"] {
        if let Some(stripped) = base.strip_suffix(suffix) {
            base = stripped.trim_end_matches('/').to_string();
            break;
        }
    }
    Ok(base)
}

/// Strip userinfo/query before echoing a URL in errors.
fn redact_url(url: &str) -> String {
    let without_query = url.split(['?', '#']).next().unwrap_or(url);
    match (without_query.find("://"), without_query.rfind('@')) {
        (Some(scheme_end), Some(at)) if at > scheme_end => {
            format!(
                "{}://{}",
                &without_query[..scheme_end],
                &without_query[at + 1..]
            )
        }
        _ => without_query.to_string(),
    }
}

/// Validate and resolve an [`OtlpConfig`]: endpoint (`env:` allowed),
/// interval >= 1s, header names/values free of control characters, and
/// `env:` header references present in the environment.
///
/// # Errors
///
/// Returns a user-facing reason string.
pub fn resolve(config: &OtlpConfig) -> Result<ResolvedOtlp, String> {
    if config.interval_secs == 0 {
        return Err("otlp.interval_secs must be at least 1".to_string());
    }
    let endpoint_raw = resolve_ref(&config.endpoint)?;
    let base = normalize_endpoint(&endpoint_raw)?;
    let mut headers = Vec::with_capacity(config.headers.len() + 1);
    headers.push(("Content-Type".to_string(), "application/json".to_string()));
    for (name, raw_value) in &config.headers {
        let name = name.trim();
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(format!("invalid OTLP header name `{name}`"));
        }
        let value = resolve_ref(raw_value)?;
        if value.contains(['\r', '\n']) {
            return Err(format!("OTLP header `{name}` contains a control character"));
        }
        if name.eq_ignore_ascii_case("content-type") {
            continue;
        }
        headers.push((name.to_string(), value));
    }
    Ok(ResolvedOtlp { base, headers })
}

fn now_nanos(ms: u64) -> String {
    ms.saturating_mul(1_000_000).to_string()
}

fn resource_attributes() -> Value {
    json!([
        { "key": "service.name", "value": { "stringValue": "limniumd" } },
        { "key": "service.version", "value": { "stringValue": env!("CARGO_PKG_VERSION") } }
    ])
}

fn attribute(key: &str, value: &Value) -> Value {
    json!({ "key": key, "value": value })
}

fn int_value(value: u64) -> Value {
    // OTLP JSON encodes 64-bit integers as strings.
    json!({ "intValue": value.to_string() })
}

fn gauge(name: &str, unit: &str, time_unix_nano: &str, value: u64, attrs: Vec<Value>) -> Value {
    let mut point = json!({
        "timeUnixNano": time_unix_nano,
        "asInt": value.to_string()
    });
    if !attrs.is_empty() {
        point["attributes"] = Value::Array(attrs);
    }
    json!({ "name": name, "unit": unit, "gauge": { "dataPoints": [point] } })
}

fn double_gauge(
    name: &str,
    unit: &str,
    time_unix_nano: &str,
    value: f64,
    attrs: Vec<Value>,
) -> Value {
    let mut point = json!({
        "timeUnixNano": time_unix_nano,
        "asDouble": value
    });
    if !attrs.is_empty() {
        point["attributes"] = Value::Array(attrs);
    }
    json!({ "name": name, "unit": unit, "gauge": { "dataPoints": [point] } })
}

/// Build the OTLP/HTTP JSON metrics payload for one snapshot.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn metrics_payload(snapshot: &MetricsSnapshot) -> Value {
    let now = if snapshot.now_ms == 0 {
        limnium_core::now_ms()
    } else {
        snapshot.now_ms
    };
    let time = now_nanos(now);
    let mut metrics = Vec::new();
    metrics.push(gauge("limnium.up", "1", &time, 1, Vec::new()));
    if let Some(last) = snapshot.last_success_ms {
        metrics.push(gauge(
            "limnium.last_success_timestamp_seconds",
            "s",
            &time,
            last / 1_000,
            Vec::new(),
        ));
        let lag = now.saturating_sub(last) / 1_000;
        metrics.push(gauge(
            "limnium.rpo_lag_seconds",
            "s",
            &time,
            lag,
            Vec::new(),
        ));
    }
    metrics.push(gauge(
        "limnium.rpo_target_seconds",
        "s",
        &time,
        snapshot.rpo_target_secs,
        Vec::new(),
    ));
    if let Some(count) = snapshot.snapshots {
        metrics.push(gauge(
            "limnium.snapshots",
            "1",
            &time,
            count as u64,
            Vec::new(),
        ));
    }
    if let Some(bytes) = snapshot.slab_bytes {
        metrics.push(gauge("limnium.slab_bytes", "By", &time, bytes, Vec::new()));
    }
    for (phase, value) in [
        ("hot", snapshot.hot_bytes),
        ("warm", snapshot.warm_bytes),
        ("cold", snapshot.cold_bytes),
    ] {
        if let Some(bytes) = value {
            metrics.push(gauge(
                "limnium.bytes",
                "By",
                &time,
                bytes,
                vec![attribute("phase", &json!({ "stringValue": phase }))],
            ));
        }
    }
    if let Some(coverage) = snapshot.verify_coverage {
        metrics.push(double_gauge(
            "limnium.verify_coverage_ratio",
            "1",
            &time,
            coverage,
            Vec::new(),
        ));
    }
    if let Some(pending) = snapshot.pending_reclaim_bytes {
        metrics.push(gauge(
            "limnium.pending_reclaim_bytes",
            "By",
            &time,
            pending,
            Vec::new(),
        ));
    }
    let in_progress = u64::from(snapshot.snapshot_in_progress);
    metrics.push(gauge(
        "limnium.snapshot_in_progress",
        "1",
        &time,
        in_progress,
        Vec::new(),
    ));
    for (kind, count) in &snapshot.alerts_by_kind {
        metrics.push(gauge(
            "limnium.alerts",
            "1",
            &time,
            *count as u64,
            vec![attribute("kind", &json!({ "stringValue": kind }))],
        ));
    }
    json!({
        "resourceMetrics": [{
            "resource": { "attributes": resource_attributes() },
            "scopeMetrics": [{
                "scope": { "name": "limnium", "version": env!("CARGO_PKG_VERSION") },
                "metrics": metrics
            }]
        }]
    })
}

/// Build the OTLP/HTTP JSON traces payload for one completed snapshot.
#[must_use]
pub fn trace_payload(snapshot: &OtelSnapshot) -> Value {
    let end_ms = snapshot.created_ms;
    let start_ms = end_ms.saturating_sub(snapshot.duration_ms);
    let seed = limnium_core::vaultkeys::blake3_hex(
        format!(
            "{}:{}:{}",
            snapshot.seq, snapshot.root, snapshot.logical_bytes
        )
        .as_bytes(),
    );
    let trace_id: String = seed.chars().take(32).collect();
    let span_id: String = seed.chars().skip(32).take(16).collect();
    json!({
        "resourceSpans": [{
            "resource": { "attributes": resource_attributes() },
            "scopeSpans": [{
                "scope": { "name": "limnium", "version": env!("CARGO_PKG_VERSION") },
                "spans": [{
                    "traceId": trace_id,
                    "spanId": span_id,
                    "name": "snapshot",
                    "kind": 1,
                    "startTimeUnixNano": now_nanos(start_ms),
                    "endTimeUnixNano": now_nanos(end_ms),
                    "attributes": [
                        attribute("limnium.snapshot.seq", &int_value(snapshot.seq)),
                        attribute("limnium.snapshot.logical_bytes", &int_value(snapshot.logical_bytes)),
                        attribute("limnium.snapshot.duration_ms", &int_value(snapshot.duration_ms))
                    ],
                    "status": { "code": 1 }
                }]
            }]
        }]
    })
}

fn post(
    client: &HttpClient,
    path: &str,
    headers: &[(String, String)],
    body: &Value,
) -> Result<u16, String> {
    let bytes = serde_json::to_vec(body).map_err(|error| format!("encode {path}: {error}"))?;
    let response = client
        .send("POST", path, headers, Some(&bytes))
        .map_err(|error| format!("POST {path}: {error}"))?;
    if !(200..300).contains(&response.status) {
        let snippet: String = String::from_utf8_lossy(&response.body)
            .chars()
            .take(200)
            .collect();
        return Err(format!(
            "POST {path} returned HTTP {}: {snippet}",
            response.status
        ));
    }
    Ok(response.status)
}

/// Result of one export tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportSummary {
    pub metrics_status: u16,
    pub traces_status: Option<u16>,
}

/// Push one tick: metrics every time, traces when a new snapshot is
/// passed. `last_traced_seq` is advanced only after a successful trace
/// export so a failed tick retries the same snapshot.
///
/// # Errors
///
/// Returns a user-facing error when resolution, encoding, the network
/// request, or the collector response fails.
pub fn export_tick(
    resolved: &ResolvedOtlp,
    metrics: &MetricsSnapshot,
    trace: Option<&OtelSnapshot>,
    last_traced_seq: &mut u64,
) -> Result<ExportSummary, String> {
    let client = HttpClient::new(&resolved.base, None)
        .map_err(|error| format!("OTLP client for {}: {error}", redact_url(&resolved.base)))?;
    let metrics_status = post(
        &client,
        "/v1/metrics",
        &resolved.headers,
        &metrics_payload(metrics),
    )?;
    let mut traces_status = None;
    if let Some(snapshot) = trace {
        if snapshot.seq > *last_traced_seq {
            let status = post(
                &client,
                "/v1/traces",
                &resolved.headers,
                &trace_payload(snapshot),
            )?;
            *last_traced_seq = snapshot.seq;
            traces_status = Some(status);
        }
    }
    Ok(ExportSummary {
        metrics_status,
        traces_status,
    })
}

/// Spawn the background exporter thread: pushes every `interval_secs`
/// until `stop` is set. Errors are reported through `on_error` (the
/// daemon logs a redacted telemetry line); the thread never panics the
/// daemon.
#[allow(clippy::needless_pass_by_value)]
pub fn spawn_exporter(
    config: OtlpConfig,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    snapshot_fn: impl Fn() -> (MetricsSnapshot, Option<OtelSnapshot>) + Send + 'static,
    on_error: impl Fn(String) + Send + 'static,
) {
    let resolved = match resolve(&config) {
        Ok(resolved) => resolved,
        Err(error) => {
            on_error(format!("otlp config: {error}"));
            return;
        }
    };
    let interval = Duration::from_secs(config.interval_secs.max(1));
    let _ = std::thread::Builder::new()
        .name("limnium-otlp".to_string())
        .spawn(move || {
            let mut last_traced_seq = 0u64;
            let wanted_traces = config.traces;
            loop {
                // Sleep in short slices so stop is honored promptly.
                let mut slept = Duration::ZERO;
                while slept < interval {
                    if stop.load(std::sync::atomic::Ordering::Relaxed) {
                        return;
                    }
                    let slice = Duration::from_millis(250).min(interval.saturating_sub(slept));
                    std::thread::sleep(slice);
                    slept += slice;
                }
                if stop.load(std::sync::atomic::Ordering::Relaxed) {
                    return;
                }
                let (metrics, trace) = snapshot_fn();
                let trace = if wanted_traces { trace } else { None };
                if let Err(error) =
                    export_tick(&resolved, &metrics, trace.as_ref(), &mut last_traced_seq)
                {
                    on_error(error);
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    fn sample_snapshot() -> MetricsSnapshot {
        MetricsSnapshot {
            app_version: "0.1.0".to_string(),
            now_ms: 1_700_000_000_000,
            last_success_ms: Some(1_699_999_940_000),
            snapshots: Some(4),
            slabs: Some(3),
            slab_bytes: Some(2_048),
            pending_reclaim_bytes: Some(0),
            tombstones: Some(0),
            hot_bytes: Some(1_024),
            warm_bytes: Some(512),
            cold_bytes: Some(512),
            latest_seq: Some(4),
            latest_logical_bytes: Some(4_096),
            latest_duration_ms: Some(250),
            verify_coverage: Some(0.75),
            verify_universe: Some(8),
            maintenance_last_run_ms: None,
            maintenance_cycle: 2,
            paused_reason: None,
            snapshot_in_progress: false,
            alerts_by_kind: BTreeMap::from([("snapshot_failure".to_string(), 1)]),
            rpo_target_secs: 3_600,
            db_sources: None,
            db_backups: None,
            db_segments: None,
            db_last_backup_ms: None,
        }
    }

    #[test]
    fn resolve_handles_env_refs_suffixes_and_bad_input() {
        std::env::set_var("LIMNIUM_OTLP_TEST_ENDPOINT", "http://127.0.0.1:4318");
        std::env::set_var("LIMNIUM_OTLP_TEST_TOKEN", "Bearer secret-token");
        let config = OtlpConfig {
            endpoint: "env:LIMNIUM_OTLP_TEST_ENDPOINT".to_string(),
            headers: BTreeMap::from([(
                "Authorization".to_string(),
                "env:LIMNIUM_OTLP_TEST_TOKEN".to_string(),
            )]),
            interval_secs: 60,
            traces: true,
        };
        let resolved = resolve(&config).expect("resolve");
        assert_eq!(resolved.base, "http://127.0.0.1:4318");
        assert!(resolved
            .headers
            .iter()
            .any(|(name, value)| name == "Authorization" && value == "Bearer secret-token"));
        assert!(resolved
            .headers
            .iter()
            .any(|(name, value)| name == "Content-Type" && value == "application/json"));
        let debug = format!("{resolved:?}");
        assert!(!debug.contains("secret-token"), "{debug}");

        let suffix = OtlpConfig {
            endpoint: "https://collector.example/otlp/v1/metrics/".to_string(),
            headers: BTreeMap::new(),
            interval_secs: 15,
            traces: false,
        };
        assert_eq!(
            resolve(&suffix).expect("resolve").base,
            "https://collector.example/otlp"
        );

        let bad_scheme = OtlpConfig {
            endpoint: "ftp://collector".to_string(),
            headers: BTreeMap::new(),
            interval_secs: 15,
            traces: false,
        };
        assert!(resolve(&bad_scheme).is_err());
        let missing_env = OtlpConfig {
            endpoint: "env:LIMNIUM_OTLP_TEST_UNSET_VAR".to_string(),
            headers: BTreeMap::new(),
            interval_secs: 15,
            traces: false,
        };
        assert!(resolve(&missing_env).is_err());
        let newline_header = OtlpConfig {
            endpoint: "http://127.0.0.1:4318".to_string(),
            headers: BTreeMap::from([(
                "Authorization".to_string(),
                "Bearer abc\r\nX-Evil: 1".to_string(),
            )]),
            interval_secs: 15,
            traces: false,
        };
        assert!(resolve(&newline_header).is_err());
    }

    #[test]
    fn otlp_json_payloads_carry_metrics_and_a_trace_span() {
        let metrics = metrics_payload(&sample_snapshot());
        let resource = &metrics["resourceMetrics"][0]["resource"]["attributes"];
        assert!(resource
            .as_array()
            .expect("attributes")
            .iter()
            .any(
                |attr| attr["key"] == "service.name" && attr["value"]["stringValue"] == "limniumd"
            ));
        let list = metrics["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
            .as_array()
            .expect("metrics");
        let find = |name: &str| {
            list.iter()
                .find(|metric| metric["name"] == name)
                .unwrap_or_else(|| panic!("missing metric {name}"))
        };
        assert_eq!(
            find("limnium.snapshots")["gauge"]["dataPoints"][0]["asInt"],
            "4"
        );
        assert_eq!(
            find("limnium.rpo_lag_seconds")["gauge"]["dataPoints"][0]["asInt"],
            "60"
        );
        assert_eq!(
            find("limnium.verify_coverage_ratio")["gauge"]["dataPoints"][0]["asDouble"],
            0.75
        );
        let phases: Vec<&str> = list
            .iter()
            .filter(|metric| metric["name"] == "limnium.bytes")
            .map(|metric| {
                metric["gauge"]["dataPoints"][0]["attributes"][0]["value"]["stringValue"]
                    .as_str()
                    .expect("phase")
            })
            .collect();
        assert_eq!(phases, ["hot", "warm", "cold"]);
        let alert = find("limnium.alerts");
        assert_eq!(
            alert["gauge"]["dataPoints"][0]["attributes"][0]["value"]["stringValue"],
            "snapshot_failure"
        );
        assert_eq!(alert["gauge"]["dataPoints"][0]["asInt"], "1");

        let trace = trace_payload(&OtelSnapshot {
            seq: 4,
            created_ms: 1_700_000_000_000,
            duration_ms: 250,
            logical_bytes: 4_096,
            root: "abc123".to_string(),
        });
        let span = &trace["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        assert_eq!(span["name"], "snapshot");
        assert_eq!(span["traceId"].as_str().expect("trace id").len(), 32);
        assert_eq!(span["spanId"].as_str().expect("span id").len(), 16);
        assert_eq!(span["endTimeUnixNano"], "1700000000000000000");
        assert_eq!(span["startTimeUnixNano"], "1699999999750000000");
        let attrs = span["attributes"].as_array().expect("attrs");
        assert!(attrs
            .iter()
            .any(|attr| attr["key"] == "limnium.snapshot.seq"));
    }

    /// Minimal local OTLP collector capturing posted paths, headers, bodies.
    type Captured = Arc<Mutex<Vec<(String, Vec<(String, String)>, Vec<u8>)>>>;

    fn mock_collector() -> (String, Captured) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock collector");
        let addr = listener.local_addr().expect("addr");
        let captured: Captured = Arc::new(Mutex::new(Vec::new()));
        let store = Arc::clone(&captured);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                let _ = handle_mock(stream, &store);
            }
        });
        (format!("http://{addr}"), captured)
    }

    fn handle_mock(mut stream: std::net::TcpStream, store: &Captured) -> std::io::Result<()> {
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
        let mut headers = Vec::new();
        let mut length = 0usize;
        loop {
            line.clear();
            if reader.read_line(&mut line)? == 0 {
                break;
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((name, value)) = trimmed.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse().unwrap_or(0);
                }
                headers.push((name.trim().to_string(), value.trim().to_string()));
            }
        }
        let mut body = vec![0u8; length];
        reader.read_exact(&mut body)?;
        store.lock().expect("lock").push((path, headers, body));
        stream.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )?;
        stream.flush()
    }

    #[test]
    fn export_tick_posts_metrics_and_traces_to_a_mock_collector() {
        let (base, captured) = mock_collector();
        let config = OtlpConfig {
            endpoint: format!("{base}/v1/metrics"),
            headers: BTreeMap::from([("X-Scope".to_string(), "test".to_string())]),
            interval_secs: 60,
            traces: true,
        };
        let resolved = resolve(&config).expect("resolve");
        assert_eq!(resolved.base, base);
        let snapshot = OtelSnapshot {
            seq: 4,
            created_ms: 1_700_000_000_000,
            duration_ms: 250,
            logical_bytes: 4_096,
            root: "abc123".to_string(),
        };
        let mut last_traced = 0u64;
        let summary = export_tick(
            &resolved,
            &sample_snapshot(),
            Some(&snapshot),
            &mut last_traced,
        )
        .expect("tick");
        assert_eq!(summary.metrics_status, 200);
        assert_eq!(summary.traces_status, Some(200));
        assert_eq!(last_traced, 4);

        // Same snapshot again: metrics only (no duplicate trace span).
        let summary = export_tick(
            &resolved,
            &sample_snapshot(),
            Some(&snapshot),
            &mut last_traced,
        )
        .expect("tick 2");
        assert_eq!(summary.traces_status, None);

        let requests = captured.lock().expect("lock").clone();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0].0, "/v1/metrics");
        assert_eq!(requests[1].0, "/v1/traces");
        assert_eq!(requests[2].0, "/v1/metrics");
        let header = |index: usize, name: &str| {
            requests[index]
                .1
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.clone())
        };
        assert_eq!(header(0, "x-scope").as_deref(), Some("test"));
        assert_eq!(
            header(0, "content-type").as_deref(),
            Some("application/json")
        );
        let metrics_body: Value = serde_json::from_slice(&requests[0].2).expect("metrics json");
        assert!(metrics_body["resourceMetrics"][0]["scopeMetrics"][0]["metrics"].is_array());
        let trace_body: Value = serde_json::from_slice(&requests[1].2).expect("trace json");
        assert_eq!(
            trace_body["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["name"],
            "snapshot"
        );
    }

    #[test]
    fn spawn_exporter_pushes_until_stopped() {
        let (base, captured) = mock_collector();
        let config = OtlpConfig {
            endpoint: base,
            headers: BTreeMap::new(),
            interval_secs: 1,
            traces: false,
        };
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let errors = Arc::new(Mutex::new(Vec::<String>::new()));
        let errors_clone = Arc::clone(&errors);
        spawn_exporter(
            config,
            Arc::clone(&stop),
            || (sample_snapshot(), None),
            move |message| errors_clone.lock().expect("lock").push(message),
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while captured.lock().expect("lock").is_empty() {
            assert!(
                Instant::now() < deadline,
                "exporter never pushed to the mock collector"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(errors.lock().expect("lock").is_empty());
        assert_eq!(captured.lock().expect("lock")[0].0, "/v1/metrics");
    }
}
