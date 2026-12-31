//! Enterprise `SaaS` connectors (#300): `Salesforce`, `ServiceNow`, `Slack`,
//! `Box`, `Dropbox`, `Jira`, `Confluence`, `GitHub`, and `GitLab`.
//!
//! Every connector is read-only. OAuth connectors (`Salesforce`,
//! `ServiceNow`, `Slack`, `Box`, `Dropbox`, `Jira`, `Confluence`) use
//! the shared refresh-token manager and bounded retry/backoff over
//! `Retry-After`/429/503; GitHub and GitLab authenticate with a
//! keychain-only personal access token (`keychain:SERVICE/ACCOUNT`).
//! Cursors are resumable and persisted in `state.json`'s
//! `extra_cursors` map; removed items become tombstones.

mod box_source;
mod confluence;
mod dropbox_source;
mod github;
mod gitlab;
mod jira;
mod salesforce;
mod servicenow;
mod slack;

use std::sync::Arc;

use super::http::OAuthHttp;
use super::{MirrorPlan, SourceEndpoint, SourceError, SourceKind, SourceState};
use crate::credentials::KeychainBackend;
use crate::oauth;

/// Dispatch one sync pass for an enterprise connector; returns the count
/// of rate-limit / retryable-status retries consumed.
pub(crate) fn sync(
    endpoint: &SourceEndpoint,
    kind: SourceKind,
    services: &[String],
    backend: Arc<dyn KeychainBackend>,
    state: &mut SourceState,
    plan: &mut MirrorPlan,
    now_ms: u64,
) -> Result<u64, SourceError> {
    match kind {
        SourceKind::Salesforce => {
            salesforce::sync(endpoint, services, backend, state, plan, now_ms)
        }
        SourceKind::ServiceNow => {
            servicenow::sync(endpoint, services, backend, state, plan, now_ms)
        }
        SourceKind::Slack => slack::sync(endpoint, services, backend, state, plan, now_ms),
        SourceKind::Box => box_source::sync(endpoint, services, backend, state, plan, now_ms),
        SourceKind::Dropbox => {
            dropbox_source::sync(endpoint, services, backend, state, plan, now_ms)
        }
        SourceKind::Jira => jira::sync(endpoint, services, backend, state, plan, now_ms),
        SourceKind::Confluence => {
            confluence::sync(endpoint, services, backend, state, plan, now_ms)
        }
        SourceKind::GitHub => github::sync(endpoint, services, &backend, state, plan, now_ms),
        SourceKind::GitLab => gitlab::sync(endpoint, services, &backend, state, plan, now_ms),
        other => Err(SourceError::Config(format!(
            "unsupported enterprise source kind `{other}`"
        ))),
    }
}

/// Build the shared OAuth HTTP client for an enterprise connector.
pub(crate) fn oauth_http(
    endpoint: &SourceEndpoint,
    backend: Arc<dyn KeychainBackend>,
) -> Result<OAuthHttp, SourceError> {
    let token_url = endpoint.effective_token_url().ok_or_else(|| {
        SourceError::Config(format!(
            "{} source requires a token_url or site",
            endpoint.kind
        ))
    })?;
    OAuthHttp::new(endpoint, backend, &token_url)
}

/// Effective API root for the connector (validated during `source add`).
pub(crate) fn api_base(endpoint: &SourceEndpoint) -> Result<String, SourceError> {
    endpoint.effective_api_base().ok_or_else(|| {
        SourceError::Config(format!(
            "{} source requires an api_base or site",
            endpoint.kind
        ))
    })
}

/// True when `services` includes `name`.
pub(crate) fn service_enabled(services: &[String], name: &str) -> bool {
    services.iter().any(|service| service == name)
}

/// Sorted, deduplicated list from a configured override or defaults.
pub(crate) fn effective_list(configured: &[String], defaults: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = if configured.is_empty() {
        defaults.iter().map(|value| (*value).to_string()).collect()
    } else {
        configured.to_vec()
    };
    out.sort();
    out.dedup();
    out
}

/// Cursor map key (`<kind>:<scope>`).
pub(crate) fn cursor_key(endpoint: &SourceEndpoint, scope: &str) -> String {
    format!("{}:{scope}", endpoint.kind.as_str())
}

/// Read a persisted cursor.
pub(crate) fn get_cursor(state: &SourceState, key: &str) -> Option<String> {
    state
        .extra_cursors
        .get(key)
        .filter(|value| !value.is_empty())
        .cloned()
}

/// Persist a cursor (empty values clear it).
pub(crate) fn set_cursor(state: &mut SourceState, key: &str, value: &str) {
    if value.is_empty() {
        state.extra_cursors.remove(key);
    } else {
        state
            .extra_cursors
            .insert(key.to_string(), value.to_string());
    }
}

/// Percent-encode one URL path segment.
pub(crate) fn seg(value: &str) -> String {
    oauth::url_encode(value)
}

/// Delete a tracked item and its sidecar (when present) with tombstones.
#[allow(clippy::too_many_arguments)]
pub(crate) fn remove_tracked(
    state: &mut SourceState,
    plan: &mut MirrorPlan,
    service: &str,
    key: &str,
    item_id: &str,
    fallback_path: &str,
    sidecars: &[String],
    now_ms: u64,
) -> Result<(), SourceError> {
    state.remove_item(plan, key, service, item_id, fallback_path, now_ms)?;
    for sidecar in sidecars {
        if plan.root().join(sidecar).exists() {
            state.delete_path(plan, service, item_id, sidecar, now_ms)?;
        }
    }
    Ok(())
}

/// Store `bytes` under `path` and track it, unless the tracked item has
/// the same path and byte length and the mirror file already matches
/// (unchanged files keep their mtime for snapshot carry-forward).
#[allow(clippy::too_many_arguments)]
pub(crate) fn store_unchanged_aware(
    state: &mut SourceState,
    plan: &mut MirrorPlan,
    service: &str,
    key: &str,
    item_id: &str,
    path: &str,
    bytes: &[u8],
    etag: Option<String>,
    now_ms: u64,
) -> Result<(), SourceError> {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if let Some(existing) = state.items.get(key).cloned() {
        if existing.path == path && existing.size == len && plan.root().join(path).is_file() {
            if let Ok(current) = std::fs::read(plan.root().join(path)) {
                if current == bytes {
                    plan.mark_unchanged();
                    return Ok(());
                }
            }
        }
    }
    super::store_item_bytes(
        state, plan, service, key, item_id, path, bytes, etag, now_ms,
    )
}

/// Store JSON under `path` (through [`store_unchanged_aware`]).
#[allow(clippy::too_many_arguments)]
pub(crate) fn store_json_unchanged_aware<T: serde::Serialize + ?Sized>(
    state: &mut SourceState,
    plan: &mut MirrorPlan,
    service: &str,
    key: &str,
    item_id: &str,
    path: &str,
    value: &T,
    etag: Option<String>,
    now_ms: u64,
) -> Result<(), SourceError> {
    let mut text = serde_json::to_string_pretty(value)
        .map_err(|error| SourceError::Protocol(format!("serialize {path}: {error}")))?;
    text.push('\n');
    store_unchanged_aware(
        state,
        plan,
        service,
        key,
        item_id,
        path,
        text.as_bytes(),
        etag,
        now_ms,
    )
}

/// Remove every tracked item under `prefix` not present in `seen`.
pub(crate) fn prune_prefix(
    state: &mut SourceState,
    plan: &mut MirrorPlan,
    service: &str,
    prefix: &str,
    seen: &std::collections::BTreeSet<String>,
    now_ms: u64,
) -> Result<(), SourceError> {
    let obsolete: Vec<String> = state
        .items
        .keys()
        .filter(|key| key.starts_with(prefix) && !seen.contains(*key))
        .cloned()
        .collect();
    for key in obsolete {
        let Some(item) = state.items.remove(&key) else {
            continue;
        };
        let item_id = key
            .rsplit_once(':')
            .map_or_else(|| key.clone(), |(_, id)| id.to_string());
        state.delete_path(plan, service, &item_id, &item.path, now_ms)?;
    }
    Ok(())
}

/// URL-encode a query value (same helper as OAuth links).
pub(crate) fn enc(value: &str) -> String {
    oauth::url_encode(value)
}

/// Parse a Git LFS pointer file (`version https://git-lfs.github.com/spec/v1`,
/// `oid sha256:<hex>`, `size <n>`). Returns `(oid, size)`.
pub(crate) fn parse_lfs_pointer(bytes: &[u8]) -> Option<(String, u64)> {
    let text = std::str::from_utf8(bytes).ok()?;
    if !text.starts_with("version https://git-lfs.github.com/spec/v1") {
        return None;
    }
    let mut oid = None;
    let mut size = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("oid sha256:") {
            let value = value.trim();
            if !value.is_empty() && value.chars().all(|ch| ch.is_ascii_hexdigit()) {
                oid = Some(value.to_string());
            }
        } else if let Some(value) = line.strip_prefix("size ") {
            size = value.trim().parse::<u64>().ok();
        }
    }
    Some((oid?, size?))
}

/// Decode standard or URL-safe base64 (GitHub blob `content` fields).
pub(crate) fn base64_decode(input: &str) -> Option<Vec<u8>> {
    super::base64url_decode(input)
}
