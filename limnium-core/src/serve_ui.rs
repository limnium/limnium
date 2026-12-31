//! Read-only browser restore portal for `limnium serve --ui` (#214).
//!
//! Serves an embedded, dependency-free single-page app (no CDN, no
//! external requests) plus a small read-only JSON API next to the
//! existing repo/WebDAV bridge:
//!
//! * `GET /ui`, `/ui/app.js`, `/ui/app.css` — the static single-page app
//!   (public: it contains no vault data);
//! * `GET /ui/api/i18n?locale=xx` — UI strings from the repository's
//!   existing locale catalogs (public);
//! * `GET /ui/api/snapshots` — snapshot picker list;
//! * `GET /ui/api/tree?seq=N&path=DIR` — one folder level;
//! * `GET /ui/api/search?q=TEXT` — `limnium find` semantics;
//! * `GET /ui/api/versions?path=P` — content-aware version history;
//! * `GET /ui/api/text?seq=N&path=P` — bounded text preview (binaries
//!   are refused);
//! * `GET /ui/api/file?seq=N&path=P` — single-file download;
//! * `GET /ui/api/download?seq=N&path=P&format=zip|tar` — on-the-fly
//!   ZIP (stored) or USTAR TAR archive of a file or folder subtree.
//!
//! Every `/ui/api/*` route except `i18n` runs behind the same bearer /
//! Basic host authentication as the rest of `limnium serve`, honors the
//! existing download rate limiter, is strictly read-only (any non-GET
//! request is refused with `405`), and every download (`file` and
//! `download`) is appended to `<vault>/serve-audit.jsonl`. Snapshots are
//! read through a shared-lock read-only [`Vault`] handle, so the server
//! never mutates vault data; its own bookkeeping (`serve-stats.json`,
//! `serve-audit.jsonl`) is the only file it writes.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::Path;

use serde_json::{json, Value};

use crate::serve::TokenScope;
use crate::vault::{NodeKind, Vault};
use crate::VaultError;

/// Append-only audit log name under the served vault directory.
pub const AUDIT_FILE: &str = "serve-audit.jsonl";
/// Maximum `path` bytes returned by the text preview.
pub const MAX_TEXT_PREVIEW_BYTES: usize = 64 * 1024;
/// Maximum bytes of archives served in one download request.
pub const MAX_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
/// Maximum files in one archive.
pub const MAX_ARCHIVE_FILES: usize = 4096;

const APP_HTML: &str = include_str!("serve_ui/app.html");
const APP_CSS: &str = include_str!("serve_ui/app.css");
const APP_JS: &str = include_str!("serve_ui/app.js");

/// Existing locale catalogs embedded for the browser portal (#214).
const LOCALE_CATALOGS: &[(&str, &str)] = &[
    ("en", include_str!("../../locales/en.json")),
    ("de", include_str!("../../locales/de.json")),
    ("es", include_str!("../../locales/es.json")),
    ("fr", include_str!("../../locales/fr.json")),
    ("it", include_str!("../../locales/it.json")),
    ("ja", include_str!("../../locales/ja.json")),
    ("ko", include_str!("../../locales/ko.json")),
    ("pt", include_str!("../../locales/pt.json")),
    ("ru", include_str!("../../locales/ru.json")),
    ("zh-Hans", include_str!("../../locales/zh-Hans.json")),
    ("zh-Hant", include_str!("../../locales/zh-Hant.json")),
];

/// Catalog keys the browser portal reads.
const UI_KEYS: &[&str] = &[
    "app.tagline",
    "action.refresh_logs",
    "message.search_panel_title",
    "nav.explorer",
    "nav.restore",
    "nav.timeline",
    "overview.snapshots",
    "web.access_token",
    "web.download",
    "web.no_preview",
    "web.open_vault",
    "web.read_only",
    "web.search_hint",
    "web.title",
    "web.versions",
];

/// A response produced by the browser portal layer; converted to the
/// server's internal `Response` by `serve.rs`.
pub struct UiResponse {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: String,
    pub extra_headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl UiResponse {
    fn new(status: u16, reason: &'static str, content_type: &str, body: Vec<u8>) -> Self {
        Self {
            status,
            reason,
            content_type: content_type.to_string(),
            extra_headers: Vec::new(),
            body,
        }
    }

    fn json(status: u16, reason: &'static str, value: &Value) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self::new(status, reason, "application/json", body)
    }

    fn error(status: u16, reason: &'static str, message: impl Into<String>) -> Self {
        Self::json(
            status,
            reason,
            &json!({ "ok": false, "error": message.into() }),
        )
    }

    fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.to_string(), value.into()));
        self
    }
}

fn query_get<'a>(query: &'a [(String, String)], key: &str) -> Option<&'a str> {
    query
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

/// Static assets and the public locale catalog endpoint. The caller
/// (`serve.rs`) allows only `GET` and only when `ServeConfig::ui` is on.
#[must_use]
pub fn public_asset(path: &str, query: &[(String, String)]) -> UiResponse {
    match path {
        "/ui" | "/ui/" => UiResponse::new(200, "OK", "text/html; charset=utf-8", APP_HTML.as_bytes().to_vec())
            .header("Cache-Control", "no-store")
            .header("X-Content-Type-Options", "nosniff")
            .header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"),
        "/ui/app.js" => UiResponse::new(200, "OK", "text/javascript; charset=utf-8", APP_JS.as_bytes().to_vec())
            .header("Cache-Control", "no-store")
            .header("X-Content-Type-Options", "nosniff"),
        "/ui/app.css" => UiResponse::new(200, "OK", "text/css; charset=utf-8", APP_CSS.as_bytes().to_vec())
            .header("Cache-Control", "no-store")
            .header("X-Content-Type-Options", "nosniff"),
        "/ui/api/i18n" => i18n_response(query_get(query, "locale")),
        _ => UiResponse::error(404, "Not Found", "no such endpoint"),
    }
}

fn i18n_response(locale: Option<&str>) -> UiResponse {
    let requested = locale.unwrap_or("en").trim();
    let matched = LOCALE_CATALOGS.iter().find(|(code, _)| {
        code.eq_ignore_ascii_case(requested)
            || code
                .to_ascii_lowercase()
                .starts_with(&requested.to_ascii_lowercase())
    });
    let (code, raw) = matched.unwrap_or(&LOCALE_CATALOGS[0]);
    let parsed: Value = serde_json::from_str(raw).unwrap_or(Value::Null);
    let mut strings = serde_json::Map::new();
    if let Some(map) = parsed.get("strings").and_then(Value::as_object) {
        for (key, value) in map {
            if UI_KEYS.contains(&key.as_str()) || key.starts_with("web.") {
                strings.insert(key.clone(), value.clone());
            }
        }
    }
    UiResponse::json(
        200,
        "OK",
        &json!({ "locale": code, "strings": Value::Object(strings) }),
    )
}

/// Authenticated read-only API routes (`/ui/api/*` other than i18n).
///
/// When `scope` is `Some`, every route enforces the token's snapshot
/// set and path prefix (#250): out-of-scope snapshots/paths return 403
/// and listing/search/history results are filtered to the scope.
#[must_use]
pub fn handle_api(
    path: &str,
    query: &[(String, String)],
    host: &str,
    vault_dir: &Path,
    scope: Option<&TokenScope>,
    metadata_key: Option<&crate::sealmeta::MetadataKey>,
) -> UiResponse {
    let result = match path {
        "/ui/api/snapshots" => api_snapshots(vault_dir, scope, metadata_key),
        "/ui/api/tree" => api_tree(vault_dir, query, scope, metadata_key),
        "/ui/api/search" => api_search(vault_dir, query, scope, metadata_key),
        "/ui/api/versions" => api_versions(vault_dir, query, scope, metadata_key),
        "/ui/api/text" => api_text(vault_dir, query, scope, metadata_key),
        "/ui/api/file" => api_file(vault_dir, query, host, scope, metadata_key),
        "/ui/api/download" => api_download(vault_dir, query, host, scope, metadata_key),
        _ => Err(UiResponse::error(404, "Not Found", "no such endpoint")),
    };
    result.unwrap_or_else(|response| response)
}

fn scope_forbidden(message: &str) -> UiResponse {
    UiResponse::error(403, "Forbidden", message)
}

fn check_scope_snapshot(scope: Option<&TokenScope>, seq: u64) -> Result<(), UiResponse> {
    if let Some(scope) = scope {
        if !scope.allows_snapshot(seq) {
            return Err(scope_forbidden("snapshot is outside this token's scope"));
        }
    }
    Ok(())
}

fn check_scope_path(scope: Option<&TokenScope>, path: &str) -> Result<(), UiResponse> {
    if let Some(scope) = scope {
        if !scope.allows_path(path) {
            return Err(scope_forbidden("path is outside this token's scope"));
        }
    }
    Ok(())
}

/// Whether `path` is at, below, or an ancestor directory of `prefix` at
/// a path-component boundary (used to allow navigating to a scoped
/// subtree while filtering siblings out of listings).
fn within_or_ancestor(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    let path = path.trim_matches('/');
    if path.is_empty() {
        return true;
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
        || prefix
            .strip_prefix(path)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn snapshot_times(vault: &Vault, scope: Option<&TokenScope>) -> BTreeMap<u64, u64> {
    vault
        .snapshots()
        .iter()
        .filter(|entry| scope.is_none_or(|scope| scope.allows_snapshot(entry.seq)))
        .map(|entry| (entry.seq, entry.created_ms))
        .collect()
}

fn narrow_versions(
    snapshots: &mut Vec<u64>,
    snapshot_count: &mut u64,
    first_seq: &mut u64,
    first_seen_ms: &mut u64,
    last_seq: &mut u64,
    last_seen_ms: &mut u64,
    times: &BTreeMap<u64, u64>,
) -> bool {
    snapshots.retain(|seq| times.contains_key(seq));
    *snapshot_count = snapshots.len() as u64;
    let Some(&first) = snapshots.first() else {
        return false;
    };
    let last = *snapshots.last().unwrap_or(&first);
    *first_seq = first;
    *last_seq = last;
    *first_seen_ms = times.get(&first).copied().unwrap_or(*first_seen_ms);
    *last_seen_ms = times.get(&last).copied().unwrap_or(*last_seen_ms);
    true
}

fn vault_error(error: VaultError) -> UiResponse {
    match error {
        VaultError::SnapshotNotFound(seq) => {
            UiResponse::error(404, "Not Found", format!("snapshot {seq} not found"))
        }
        other => UiResponse::error(400, "Bad Request", other.to_string()),
    }
}

fn open_vault(
    vault_dir: &Path,
    metadata_key: Option<&crate::sealmeta::MetadataKey>,
) -> Result<Vault, UiResponse> {
    if !vault_dir.join("catalog.json").exists() && !vault_dir.join("vault.idx").exists() {
        return Err(UiResponse::error(
            404,
            "Not Found",
            "the served directory has no vault yet",
        ));
    }
    let mut vault = Vault::open_shared(vault_dir).map_err(|error| {
        UiResponse::error(
            503,
            "Service Unavailable",
            format!("vault is busy or unavailable: {error}"),
        )
    })?;
    if let Some(key) = metadata_key {
        vault.unlock_with_metadata_key(*key).map_err(vault_error)?;
    }
    Ok(vault)
}

fn require_u64(query: &[(String, String)], key: &str) -> Result<u64, UiResponse> {
    query_get(query, key)
        .and_then(|value| value.trim().parse::<u64>().ok())
        .ok_or_else(|| UiResponse::error(400, "Bad Request", format!("missing or invalid `{key}`")))
}

fn normalize_subpath(raw: Option<&str>) -> Result<String, UiResponse> {
    let text = raw.unwrap_or("").trim().replace('\\', "/");
    let trimmed = text.trim_matches('/');
    if trimmed.split('/').any(|part| part == "..") {
        return Err(UiResponse::error(
            400,
            "Bad Request",
            "path must not contain `..`",
        ));
    }
    Ok(trimmed.to_string())
}

fn api_snapshots(
    vault_dir: &Path,
    scope: Option<&TokenScope>,
    metadata_key: Option<&crate::sealmeta::MetadataKey>,
) -> Result<UiResponse, UiResponse> {
    let vault = open_vault(vault_dir, metadata_key)?;
    let snapshots: Vec<_> = vault
        .snapshots()
        .iter()
        .filter(|entry| scope.is_none_or(|scope| scope.allows_snapshot(entry.seq)))
        .collect();
    let value = serde_json::to_value(&snapshots)
        .map_err(|error| UiResponse::error(500, "Internal Server Error", error.to_string()))?;
    Ok(UiResponse::json(
        200,
        "OK",
        &json!({ "count": snapshots.len(), "snapshots": value }),
    ))
}

fn api_tree(
    vault_dir: &Path,
    query: &[(String, String)],
    scope: Option<&TokenScope>,
    metadata_key: Option<&crate::sealmeta::MetadataKey>,
) -> Result<UiResponse, UiResponse> {
    let seq = require_u64(query, "seq")?;
    check_scope_snapshot(scope, seq)?;
    let path = normalize_subpath(query_get(query, "path"))?;
    let Some(scope) = scope else {
        return api_tree_inner(vault_dir, seq, &path, None, metadata_key);
    };
    let prefix = scope.normalized_prefix();
    if !within_or_ancestor(&path, &prefix) {
        return Err(scope_forbidden("path is outside this token's scope"));
    }
    api_tree_inner(vault_dir, seq, &path, Some(&prefix), metadata_key)
}

fn api_tree_inner(
    vault_dir: &Path,
    seq: u64,
    path: &str,
    prefix: Option<&str>,
    metadata_key: Option<&crate::sealmeta::MetadataKey>,
) -> Result<UiResponse, UiResponse> {
    let vault = open_vault(vault_dir, metadata_key)?;
    let mut report = vault
        .ls(seq, if path.is_empty() { None } else { Some(path) })
        .map_err(vault_error)?;
    if let Some(prefix) = prefix {
        if !prefix.is_empty() {
            report
                .entries
                .retain(|row| within_or_ancestor(&row.path, prefix));
        }
    }
    let value = serde_json::to_value(&report)
        .map_err(|error| UiResponse::error(500, "Internal Server Error", error.to_string()))?;
    Ok(UiResponse::json(200, "OK", &value))
}

fn api_search(
    vault_dir: &Path,
    query: &[(String, String)],
    scope: Option<&TokenScope>,
    metadata_key: Option<&crate::sealmeta::MetadataKey>,
) -> Result<UiResponse, UiResponse> {
    let text = query_get(query, "q").unwrap_or("").trim().to_string();
    if text.is_empty() {
        return Err(UiResponse::error(400, "Bad Request", "missing `q`"));
    }
    let limit = query_get(query, "limit")
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(100)
        .clamp(1, 500);
    let content = matches!(query_get(query, "content"), Some("1" | "true" | "yes"));
    let mut search = crate::search::SearchQuery {
        query: text,
        seq_from: query_get(query, "seq_from").and_then(|v| v.parse().ok()),
        seq_to: query_get(query, "seq_to").and_then(|v| v.parse().ok()),
        content,
        limit: Some(limit),
        ..crate::search::SearchQuery::default()
    };
    if let Some(scope) = scope {
        let prefix = scope.normalized_prefix();
        if !prefix.is_empty() {
            search.path = Some(prefix.clone());
        }
        if !scope.snapshots.is_empty() {
            let min = scope.snapshots.iter().min().copied();
            let max = scope.snapshots.iter().max().copied();
            if let Some(min) = min {
                search.seq_from = Some(search.seq_from.map_or(min, |current| current.max(min)));
            }
            if let Some(max) = max {
                search.seq_to = Some(search.seq_to.map_or(max, |current| current.min(max)));
            }
        }
    }
    let mut vault = open_vault(vault_dir, metadata_key)?;
    let mut report = vault.search(&search).map_err(vault_error)?;
    if let Some(scope) = scope {
        let times = snapshot_times(&vault, Some(scope));
        let prefix = scope.normalized_prefix();
        report.hits.retain_mut(|hit| {
            if !prefix.is_empty() && !scope.allows_path(&hit.path) {
                return false;
            }
            if scope.snapshots.is_empty() {
                return true;
            }
            narrow_versions(
                &mut hit.snapshots,
                &mut hit.snapshot_count,
                &mut hit.first_seq,
                &mut hit.first_seen_ms,
                &mut hit.last_seq,
                &mut hit.last_seen_ms,
                &times,
            )
        });
        report.total_hits = report.hits.len();
        report.returned = report.hits.len();
        report.truncated = false;
    }
    dlp_apply_share_search(vault_dir, &mut report);
    let value = serde_json::to_value(&report)
        .map_err(|error| UiResponse::error(500, "Internal Server Error", error.to_string()))?;
    Ok(UiResponse::json(200, "OK", &value))
}

fn api_versions(
    vault_dir: &Path,
    query: &[(String, String)],
    scope: Option<&TokenScope>,
    metadata_key: Option<&crate::sealmeta::MetadataKey>,
) -> Result<UiResponse, UiResponse> {
    let path = query_get(query, "path").unwrap_or("").trim().to_string();
    if path.is_empty() {
        return Err(UiResponse::error(400, "Bad Request", "missing `path`"));
    }
    check_scope_path(scope, &path)?;
    let vault = open_vault(vault_dir, metadata_key)?;
    let mut report = vault
        .path_history_with(&path, &crate::search::HistoryOptions::default())
        .map_err(vault_error)?;
    if let Some(scope) = scope {
        if !scope.snapshots.is_empty() {
            let times = snapshot_times(&vault, Some(scope));
            report.versions.retain_mut(|version| {
                narrow_versions(
                    &mut version.snapshots,
                    &mut version.snapshot_count,
                    &mut version.first_seq,
                    &mut version.first_seen_ms,
                    &mut version.last_seq,
                    &mut version.last_seen_ms,
                    &times,
                )
            });
        }
    }
    let value = serde_json::to_value(&report)
        .map_err(|error| UiResponse::error(500, "Internal Server Error", error.to_string()))?;
    Ok(UiResponse::json(200, "OK", &value))
}

/// Bounded writer for text previews: keeps at most `cap` bytes but
/// still drains and counts the whole file.
struct CappedBuffer {
    cap: usize,
    data: Vec<u8>,
    total: u64,
}

impl std::io::Write for CappedBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.total = self.total.saturating_add(buf.len() as u64);
        let room = self.cap.saturating_sub(self.data.len());
        if room > 0 {
            let take = room.min(buf.len());
            self.data.extend_from_slice(&buf[..take]);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn api_text(
    vault_dir: &Path,
    query: &[(String, String)],
    scope: Option<&TokenScope>,
    metadata_key: Option<&crate::sealmeta::MetadataKey>,
) -> Result<UiResponse, UiResponse> {
    let seq = require_u64(query, "seq")?;
    check_scope_snapshot(scope, seq)?;
    let path = query_get(query, "path").unwrap_or("").trim().to_string();
    if path.is_empty() {
        return Err(UiResponse::error(400, "Bad Request", "missing `path`"));
    }
    check_scope_path(scope, &path)?;
    let mut vault = open_vault(vault_dir, metadata_key)?;
    let mut buffer = CappedBuffer {
        cap: MAX_TEXT_PREVIEW_BYTES,
        data: Vec::new(),
        total: 0,
    };
    let size = vault.cat(seq, &path, &mut buffer).map_err(vault_error)?;
    let prefix = buffer.data.as_slice();
    if prefix.contains(&0) {
        return Err(UiResponse::error(
            415,
            "Unsupported Media Type",
            "no text preview for binary files",
        ));
    }
    let (text, consumed) = match std::str::from_utf8(prefix) {
        Ok(text) => (text, prefix.len()),
        Err(error) if error.error_len().is_none() => {
            let valid = error.valid_up_to();
            let text = std::str::from_utf8(&prefix[..valid]).unwrap_or("");
            (text, valid)
        }
        Err(_) => {
            return Err(UiResponse::error(
                415,
                "Unsupported Media Type",
                "no text preview for binary or non-UTF-8 files",
            ));
        }
    };
    let text = String::from_utf8_lossy(&dlp_apply_bytes(
        vault_dir,
        text.as_bytes().to_vec(),
        &format!("seq {seq} path {path}"),
    )?)
    .into_owned();
    Ok(UiResponse::json(
        200,
        "OK",
        &json!({
            "seq": seq,
            "path": path,
            "size": size,
            "returned_bytes": consumed,
            "truncated": u64::try_from(consumed).unwrap_or(u64::MAX) < size,
            "text": text
        }),
    ))
}

/// Apply the classification policy's share action to bytes leaving the
/// browser portal / share-token downloads (`/ui/api/file`,
/// `/ui/api/download`, `/ui/api/text`). Blocked transfers raise an
/// exfiltration alert when configured.
fn dlp_apply_bytes(
    vault_dir: &Path,
    bytes: Vec<u8>,
    label: &str,
) -> Result<Vec<u8>, UiResponse> {
    let policy = crate::classify::load_policy(vault_dir).unwrap_or_default();
    if !policy.enabled || policy.share == crate::policy::DlpAction::Allow {
        return Ok(bytes);
    }
    let config = crate::classify::ClassifyConfig::load(vault_dir).map_err(vault_error)?;
    match crate::classify::enforce_bytes(
        &bytes,
        policy.share,
        &config,
        &policy.categories,
        "share",
        label,
    ) {
        Ok((out, _hits)) => Ok(out),
        Err(crate::VaultError::PolicyRefused(message)) => {
            if policy.alert_on_exfiltration {
                let _ = crate::classify::record_alert(
                    vault_dir,
                    crate::notify::AlertKind::DataExfiltration,
                    &format!("share blocked by classification policy: {label}"),
                    &[("surface".to_string(), serde_json::Value::from("share"))],
                    crate::now_ms(),
                );
            }
            Err(UiResponse::error(403, "Forbidden", message))
        }
        Err(error) => Err(vault_error(error)),
    }
}

/// Apply the share action to a search report served through the portal.
fn dlp_apply_share_search(
    vault_dir: &Path,
    report: &mut crate::search::SearchReport,
) {
    let policy = crate::classify::load_policy(vault_dir).unwrap_or_default();
    if !policy.enabled || policy.share == crate::policy::DlpAction::Allow {
        return;
    }
    let tags = crate::classify::ClassificationTags::load(vault_dir, &policy.categories);
    if policy.share == crate::policy::DlpAction::Block {
        report
            .hits
            .retain(|hit| tags.tags_for(&hit.source, &hit.path).is_empty());
        report.total_hits = report.hits.len();
        report.returned = report.hits.len();
        report.truncated = false;
    } else if let Ok(config) = crate::classify::ClassifyConfig::load(vault_dir) {
        for hit in &mut report.hits {
            if let Some(snippet) = &hit.snippet {
                if let Ok(redacted) = crate::classify::redact_text(snippet, &config) {
                    if redacted.redacted > 0 {
                        hit.snippet = Some(redacted.text);
                        report.classification_redacted += 1;
                    }
                }
            }
        }
    }
}

fn safe_name(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
                ch
            } else {
                '_'
            }
        })
        .take(80)
        .collect();
    if cleaned.is_empty() {
        "download".to_string()
    } else {
        cleaned
    }
}

fn audit_download(
    vault_dir: &Path,
    host: &str,
    seq: u64,
    path: &str,
    format: &str,
    files: usize,
    bytes: u64,
) -> std::io::Result<()> {
    let line = json!({
        "ts_ms": crate::now_ms(),
        "host": host,
        "action": "download",
        "seq": seq,
        "path": path,
        "format": format,
        "files": files,
        "bytes": bytes,
    })
    .to_string();
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(vault_dir.join(AUDIT_FILE))?;
    writeln!(file, "{line}")?;
    file.flush()
}

fn audit_failed(vault_dir: &Path, error: &std::io::Error) -> UiResponse {
    UiResponse::error(
        500,
        "Internal Server Error",
        format!("cannot write audit log in {}: {error}", vault_dir.display()),
    )
}

fn selected_files(
    vault: &Vault,
    seq: u64,
    subpath: &str,
) -> Result<Vec<(String, String, u64)>, UiResponse> {
    let listing = vault.restore_listing(seq).map_err(vault_error)?;
    let prefix = if subpath.is_empty() {
        String::new()
    } else {
        format!("{subpath}/")
    };
    let mut out = Vec::new();
    for row in listing.rows {
        if row.kind != NodeKind::File {
            continue;
        }
        if subpath.is_empty() {
            out.push((row.path.clone(), row.path, row.size));
        } else if row.path == subpath {
            let name = row.path.rsplit('/').next().unwrap_or(&row.path).to_string();
            out.push((name, row.path, row.size));
        } else if let Some(rest) = row.path.strip_prefix(&prefix) {
            if !rest.is_empty() {
                out.push((rest.to_string(), row.path, row.size));
            }
        }
    }
    Ok(out)
}

fn api_file(
    vault_dir: &Path,
    query: &[(String, String)],
    host: &str,
    scope: Option<&TokenScope>,
    metadata_key: Option<&crate::sealmeta::MetadataKey>,
) -> Result<UiResponse, UiResponse> {
    let seq = require_u64(query, "seq")?;
    check_scope_snapshot(scope, seq)?;
    let subpath = normalize_subpath(query_get(query, "path"))?;
    if subpath.is_empty() {
        return Err(UiResponse::error(400, "Bad Request", "missing `path`"));
    }
    check_scope_path(scope, &subpath)?;
    let listing = {
        let vault = open_vault(vault_dir, metadata_key)?;
        vault.restore_listing(seq).map_err(vault_error)?
    };
    let row = listing
        .rows
        .iter()
        .find(|row| row.path == subpath && row.kind == NodeKind::File)
        .ok_or_else(|| UiResponse::error(404, "Not Found", "file not found in that snapshot"))?;
    if row.size > MAX_ARCHIVE_BYTES {
        return Err(UiResponse::error(
            413,
            "Payload Too Large",
            format!("file is larger than the {MAX_ARCHIVE_BYTES}-byte download limit"),
        ));
    }
    let mut vault = open_vault(vault_dir, metadata_key)?;
    let mut bytes = Vec::new();
    vault.cat(seq, &subpath, &mut bytes).map_err(vault_error)?;
    let bytes = dlp_apply_bytes(vault_dir, bytes, &format!("seq {seq} path {subpath}"))?;
    let length = bytes.len() as u64;
    audit_download(vault_dir, host, seq, &subpath, "file", 1, length)
        .map_err(|error| audit_failed(vault_dir, &error))?;
    let name = safe_name(subpath.rsplit('/').next().unwrap_or("download"));
    Ok(
        OrientedResponse::new(200, "OK", "application/octet-stream", bytes)
            .attachment(&format!("limnium-{seq}-{name}"))
            .into_ui(),
    )
}

/// Small helper to keep the response construction with attachment
/// headers readable.
struct OrientedResponse {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    bytes: Vec<u8>,
    disposition: String,
}

impl OrientedResponse {
    fn new(status: u16, reason: &'static str, content_type: &'static str, bytes: Vec<u8>) -> Self {
        Self {
            status,
            reason,
            content_type,
            bytes,
            disposition: String::new(),
        }
    }

    fn attachment(mut self, filename: &str) -> Self {
        self.disposition = filename.to_string();
        self
    }

    fn into_ui(self) -> UiResponse {
        let mut response = UiResponse::new(self.status, self.reason, self.content_type, self.bytes)
            .header("Cache-Control", "no-store")
            .header("X-Content-Type-Options", "nosniff");
        if !self.disposition.is_empty() {
            response = response.header(
                "Content-Disposition",
                format!("attachment; filename=\"{}\"", safe_name(&self.disposition)),
            );
        }
        response
    }
}

fn api_download(
    vault_dir: &Path,
    query: &[(String, String)],
    host: &str,
    scope: Option<&TokenScope>,
    metadata_key: Option<&crate::sealmeta::MetadataKey>,
) -> Result<UiResponse, UiResponse> {
    let seq = require_u64(query, "seq")?;
    check_scope_snapshot(scope, seq)?;
    let requested_subpath = normalize_subpath(query_get(query, "path"))?;
    let subpath = match scope {
        Some(scope) => {
            let prefix = scope.normalized_prefix();
            if prefix.is_empty() || scope.allows_path(&requested_subpath) {
                requested_subpath
            } else if within_or_ancestor(&requested_subpath, &prefix) {
                prefix
            } else {
                return Err(scope_forbidden("path is outside this token's scope"));
            }
        }
        None => requested_subpath,
    };
    let format = query_get(query, "format")
        .unwrap_or("zip")
        .to_ascii_lowercase();
    if format != "zip" && format != "tar" {
        return Err(UiResponse::error(
            400,
            "Bad Request",
            "`format` must be `zip` or `tar`",
        ));
    }
    let mut vault = open_vault(vault_dir, metadata_key)?;
    let files = selected_files(&vault, seq, &subpath)?;
    if files.is_empty() {
        return Err(UiResponse::error(
            404,
            "Not Found",
            "no files under that path in that snapshot",
        ));
    }
    if files.len() > MAX_ARCHIVE_FILES {
        return Err(UiResponse::error(
            413,
            "Payload Too Large",
            format!("more than {MAX_ARCHIVE_FILES} files; download a smaller folder"),
        ));
    }
    let total: u64 = files.iter().map(|(_, _, size)| *size).sum();
    if total > MAX_ARCHIVE_BYTES {
        return Err(UiResponse::error(
            413,
            "Payload Too Large",
            format!("archive would exceed the {MAX_ARCHIVE_BYTES}-byte download limit"),
        ));
    }
    let mut contents = Vec::with_capacity(files.len());
    for (name, source_path, _) in &files {
        let mut bytes = Vec::new();
        vault
            .cat(seq, source_path, &mut bytes)
            .map_err(vault_error)?;
        let bytes = dlp_apply_bytes(
            vault_dir,
            bytes,
            &format!("seq {seq} path {source_path}"),
        )?;
        contents.push((name.clone(), bytes));
    }
    let (archive, content_type) = if format == "zip" {
        (
            build_zip(&contents)
                .map_err(|message| UiResponse::error(500, "Internal Server Error", message))?,
            "application/zip",
        )
    } else {
        (
            build_tar(&contents)
                .map_err(|message| UiResponse::error(400, "Bad Request", message))?,
            "application/x-tar",
        )
    };
    let archive_len = archive.len() as u64;
    audit_download(
        vault_dir,
        host,
        seq,
        &subpath,
        &format,
        contents.len(),
        archive_len,
    )
    .map_err(|error| audit_failed(vault_dir, &error))?;
    let base = if subpath.is_empty() {
        "snapshot".to_string()
    } else {
        subpath.rsplit('/').next().unwrap_or("snapshot").to_string()
    };
    let filename = format!("limnium-{seq}-{}.{format}", safe_name(&base));
    Ok(OrientedResponse::new(200, "OK", content_type, archive)
        .attachment(&filename)
        .into_ui())
}

// ------------------------------------------------------------ Archives

/// CRC-32 (IEEE 802.3, reflected 0xEDB88320) for ZIP entries.
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if crc & 1 == 1 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Build a deterministic stored (uncompressed) ZIP archive (#214).
pub fn build_zip(files: &[(String, Vec<u8>)]) -> Result<Vec<u8>, String> {
    if files.len() > u16::MAX as usize {
        return Err("too many files for a ZIP archive".to_string());
    }
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let name_bytes = name.replace('\\', "/").into_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| format!("archive path too long for ZIP: {name}"))?;
        let crc = crc32(data);
        let size = u32::try_from(data.len())
            .map_err(|_| format!("file too large for ZIP (4 GiB): {name}"))?;
        let offset = u32::try_from(out.len())
            .map_err(|_| "archive exceeds the 4 GiB ZIP limit".to_string())?;
        // Local file header (stored, UTF-8 names).
        push_u32(&mut out, 0x0403_4b50);
        push_u16(&mut out, 20);
        push_u16(&mut out, 0x0800);
        push_u16(&mut out, 0);
        push_u16(&mut out, 0);
        push_u16(&mut out, 0x0021);
        push_u32(&mut out, crc);
        push_u32(&mut out, size);
        push_u32(&mut out, size);
        push_u16(&mut out, name_len);
        push_u16(&mut out, 0);
        out.extend_from_slice(&name_bytes);
        out.extend_from_slice(data);
        // Central directory record.
        push_u32(&mut central, 0x0201_4b50);
        push_u16(&mut central, 20);
        push_u16(&mut central, 20);
        push_u16(&mut central, 0x0800);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0x0021);
        push_u32(&mut central, crc);
        push_u32(&mut central, size);
        push_u32(&mut central, size);
        push_u16(&mut central, name_len);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u32(&mut central, 0);
        push_u32(&mut central, offset);
        central.extend_from_slice(&name_bytes);
    }
    let central_offset =
        u32::try_from(out.len()).map_err(|_| "archive exceeds the 4 GiB ZIP limit".to_string())?;
    let central_size = u32::try_from(central.len())
        .map_err(|_| "archive exceeds the 4 GiB ZIP limit".to_string())?;
    out.extend_from_slice(&central);
    // End of central directory.
    push_u32(&mut out, 0x0605_4b50);
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    push_u16(&mut out, files.len() as u16);
    push_u16(&mut out, files.len() as u16);
    push_u32(&mut out, central_size);
    push_u32(&mut out, central_offset);
    push_u16(&mut out, 0);
    Ok(out)
}

fn octal_field(value: u64, width: usize) -> Vec<u8> {
    let digits = width - 1;
    let text = format!("{value:0digits$o}");
    let mut out = text.into_bytes();
    out.truncate(digits);
    out.push(0);
    out
}

fn tar_header(name: &str, size: u64) -> Result<[u8; 512], String> {
    let full = name.replace('\\', "/");
    let (prefix, file_name) = if full.len() <= 100 {
        (String::new(), full)
    } else {
        let mut split = None;
        for (index, ch) in full.char_indices() {
            if ch == '/' && index <= 155 && full.len() - index - 1 <= 100 {
                split = Some(index);
            }
        }
        match split {
            Some(index) => (full[..index].to_string(), full[index + 1..].to_string()),
            None => return Err(format!("archive path too long for TAR: {name}")),
        }
    };
    let mut header = [0u8; 512];
    header[..file_name.len()].copy_from_slice(file_name.as_bytes());
    header[100..108].copy_from_slice(&octal_field(0o644, 8));
    header[108..116].copy_from_slice(&octal_field(0, 8));
    header[116..124].copy_from_slice(&octal_field(0, 8));
    header[124..136].copy_from_slice(&octal_field(size, 12));
    header[136..148].copy_from_slice(&octal_field(0, 12));
    header[148..156].copy_from_slice(b"        ");
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    header[329..337].copy_from_slice(&octal_field(0, 8));
    header[337..345].copy_from_slice(&octal_field(0, 8));
    header[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    let text = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(text.as_bytes());
    Ok(header)
}

/// Build a deterministic USTAR TAR archive of regular files (#214).
pub fn build_tar(files: &[(String, Vec<u8>)]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for (name, data) in files {
        let header = tar_header(name, data.len() as u64)?;
        out.extend_from_slice(&header);
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    out.extend(std::iter::repeat_n(0u8, 1024));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_the_standard_check_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn zip_archive_has_local_central_and_eocd_records() {
        let files = vec![
            ("docs/notes.txt".to_string(), b"hello lake".to_vec()),
            ("docs/sub/b.bin".to_string(), vec![1u8, 2, 3]),
        ];
        let zip = build_zip(&files).expect("zip");
        assert!(zip.starts_with(b"PK\x03\x04"));
        // EOCD is the last 22 bytes.
        let eocd = &zip[zip.len() - 22..];
        assert_eq!(&eocd[..4], b"PK\x05\x06");
        let entries = u16::from_le_bytes([eocd[10], eocd[11]]);
        assert_eq!(entries, 2);
        let central_offset = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]) as usize;
        assert_eq!(&zip[central_offset..central_offset + 4], b"PK\x01\x02");
        assert!(zip
            .windows(b"docs/notes.txt".len())
            .any(|w| w == b"docs/notes.txt"));
        // Stored data appears verbatim.
        assert!(zip.windows(10).any(|w| w == b"hello lake"));
    }

    #[test]
    fn tar_archive_uses_ustar_headers_and_valid_checksums() {
        let files = vec![("docs/notes.txt".to_string(), b"hello lake".to_vec())];
        let tar = build_tar(&files).expect("tar");
        assert_eq!(tar.len(), 512 + 512 + 1024);
        assert_eq!(&tar[257..263], b"ustar\0");
        assert_eq!(&tar[0..14], b"docs/notes.txt");
        let stored = std::str::from_utf8(&tar[148..156])
            .expect("checksum ascii")
            .trim_end_matches(['\0', ' ']);
        let expected = u32::from_str_radix(stored, 8).expect("octal checksum");
        let mut copy = tar[..512].to_vec();
        copy[148..156].copy_from_slice(b"        ");
        let actual: u32 = copy.iter().map(|b| u32::from(*b)).sum();
        assert_eq!(actual, expected);
        assert!(tar.windows(10).any(|w| w == b"hello lake"));
        assert!(tar[1024..].iter().all(|b| *b == 0));
    }

    #[test]
    fn tar_splits_long_paths_into_prefix_and_name() {
        let long = format!("{}/{}", "d".repeat(60), "f".repeat(60));
        let header = tar_header(&long, 0).expect("header");
        assert_eq!(&header[345..405], "d".repeat(60).as_bytes());
        assert_eq!(&header[..60], "f".repeat(60).as_bytes());
    }

    #[test]
    fn i18n_uses_the_repository_catalogs_and_falls_back_to_english() {
        let german = i18n_response(Some("de"));
        let value: Value = serde_json::from_slice(&german.body).expect("json");
        assert_eq!(value["locale"], "de");
        assert!(value["strings"]["nav.explorer"].as_str().is_some());
        let fallback = i18n_response(Some("xx-YY"));
        let value: Value = serde_json::from_slice(&fallback.body).expect("json");
        assert_eq!(value["locale"], "en");
        assert!(value["strings"]["web.title"].as_str().is_some());
    }
}
