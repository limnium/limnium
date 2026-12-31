//! Confluence Cloud read-only connector (#300): space page search with
//! `lastmodified` cursors, page body/metadata JSON snapshots, and
//! attachment downloads (attachment deletions reconciled on page update).

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::Value;

use super::super::http::{join_url, resolve_url, OAuthHttp};
use super::super::{sanitize_component, MirrorPlan, SourceEndpoint, SourceError, SourceState};
use super::{api_base, cursor_key, enc, get_cursor, oauth_http, service_enabled, set_cursor};
use crate::credentials::KeychainBackend;

const PAGE_SIZE: usize = 50;
const MAX_PAGES: usize = 10_000;

pub(crate) fn sync(
    endpoint: &SourceEndpoint,
    services: &[String],
    backend: Arc<dyn KeychainBackend>,
    state: &mut SourceState,
    plan: &mut MirrorPlan,
    now_ms: u64,
) -> Result<u64, SourceError> {
    let client = ConfluenceClient::new(endpoint, backend)?;
    let write_pages = service_enabled(services, "pages");
    let download_attachments = service_enabled(services, "attachments");
    if write_pages || download_attachments {
        for space in client.spaces(endpoint)? {
            client.sync_space(
                endpoint,
                &space,
                write_pages,
                download_attachments,
                state,
                plan,
                now_ms,
            )?;
        }
    }
    Ok(client.http.retries())
}

struct ConfluenceClient {
    base: String,
    http: OAuthHttp,
}

fn minute(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() >= 16 {
        let head = &trimmed[..16];
        head.replace('T', " ")
    } else {
        trimmed.to_string()
    }
}

impl ConfluenceClient {
    fn new(
        endpoint: &SourceEndpoint,
        backend: Arc<dyn KeychainBackend>,
    ) -> Result<Self, SourceError> {
        Ok(Self {
            base: api_base(endpoint)?,
            http: oauth_http(endpoint, backend)?,
        })
    }

    fn url(&self, path: &str) -> String {
        join_url(&self.base, path)
    }

    fn spaces(&self, endpoint: &SourceEndpoint) -> Result<Vec<String>, SourceError> {
        if !endpoint.projects.is_empty() {
            let mut spaces = endpoint.projects.clone();
            spaces.sort();
            spaces.dedup();
            return Ok(spaces);
        }
        let mut spaces = Vec::new();
        let mut start = 0usize;
        for _ in 0..MAX_PAGES {
            let url = self.url(&format!("space?start={start}&limit={PAGE_SIZE}"));
            let value = self.http.get_json("Confluence spaces", &url)?;
            let results = value
                .get("results")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for space in &results {
                if let Some(key) = space.get("key").and_then(Value::as_str) {
                    if !key.is_empty() {
                        spaces.push(key.to_string());
                    }
                }
            }
            let count = results.len();
            let total = value
                .get("totalSize")
                .or_else(|| value.get("size"))
                .and_then(Value::as_u64)
                .map_or(start + count, |total| total as usize);
            start += count;
            if count == 0 || start >= total {
                break;
            }
        }
        spaces.sort();
        spaces.dedup();
        Ok(spaces)
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn sync_space(
        &self,
        endpoint: &SourceEndpoint,
        space: &str,
        write_pages: bool,
        download_attachments: bool,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let key = cursor_key(endpoint, &format!("space:{space}"));
        let cursor = get_cursor(state, &key);
        let cql = match &cursor {
            Some(cursor) => format!(
                "space = \"{space}\" AND type = page AND lastmodified >= \"{cursor}\" \
                 ORDER BY lastmodified ASC"
            ),
            None => {
                format!("space = \"{space}\" AND type = page ORDER BY lastmodified ASC")
            }
        };
        let space_component = sanitize_component(space);
        let mut seen_pages = BTreeSet::new();
        let mut max_minute: Option<String> = None;
        let mut start = 0usize;
        for _ in 0..MAX_PAGES {
            let url = format!(
                "{}?cql={}&start={start}&limit={PAGE_SIZE}\
                 &expand=body.storage,version",
                self.url("search"),
                enc(&cql),
            );
            let value = self.http.get_json("Confluence search", &url)?;
            let results = value
                .get("results")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let total = value
                .get("totalSize")
                .and_then(Value::as_u64)
                .map_or(start + results.len(), |total| total as usize);
            for result in &results {
                let content = result.get("content").unwrap_or(result);
                let Some(id) = content
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|id| !id.is_empty())
                else {
                    continue;
                };
                let when = content
                    .get("version")
                    .and_then(|version| version.get("when"))
                    .and_then(Value::as_str);
                if let Some(when) = when {
                    let stamp = minute(when);
                    if max_minute
                        .as_deref()
                        .is_none_or(|current| stamp.as_str() > current)
                    {
                        max_minute = Some(stamp);
                    }
                }
                if write_pages {
                    let page_key = format!("confluence:page:{space}:{id}");
                    let path = format!(
                        "confluence/{space_component}/{}.json",
                        sanitize_component(id)
                    );
                    super::store_json_unchanged_aware(
                        state,
                        plan,
                        "confluence",
                        &page_key,
                        id,
                        &path,
                        content,
                        when.map(str::to_string),
                        now_ms,
                    )?;
                    seen_pages.insert(page_key);
                }
                if download_attachments {
                    self.sync_attachments(id, content, state, plan, now_ms)?;
                }
            }
            start += results.len();
            if results.is_empty() || start >= total {
                break;
            }
        }
        if cursor.is_none() && write_pages {
            let prefix = format!("confluence:page:{space}:");
            super::prune_prefix(state, plan, "confluence", &prefix, &seen_pages, now_ms)?;
        }
        if let Some(stamp) = max_minute {
            set_cursor(state, &key, &stamp);
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn sync_attachments(
        &self,
        page_id: &str,
        content: &Value,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let prefix = format!("confluence:attachment:{page_id}:");
        let mut seen = BTreeSet::new();
        let mut start = 0usize;
        for _ in 0..MAX_PAGES {
            let url = format!(
                "{}?start={start}&limit={PAGE_SIZE}",
                self.url(&format!("content/{}/child/attachment", enc(page_id)))
            );
            let value = self.http.get_json("Confluence attachments", &url)?;
            let results = value
                .get("results")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let count = results.len();
            for attachment in &results {
                let Some(att_id) = attachment
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|id| !id.is_empty())
                else {
                    continue;
                };
                let title = attachment
                    .get("title")
                    .and_then(Value::as_str)
                    .filter(|title| !title.is_empty())
                    .unwrap_or(att_id);
                let path = format!(
                    "confluence/attachments/{}/{}",
                    sanitize_component(page_id),
                    sanitize_component(title)
                );
                let att_key = format!("confluence:attachment:{page_id}:{att_id}");
                let size = attachment
                    .get("extensions")
                    .and_then(|extensions| extensions.get("fileSize"))
                    .and_then(Value::as_u64);
                if let (Some(size), Some(existing)) = (size, state.items.get(&att_key)) {
                    if existing.path == path
                        && existing.size == size
                        && plan.root().join(&path).is_file()
                    {
                        plan.mark_unchanged();
                        seen.insert(att_key);
                        continue;
                    }
                }
                let Some(download) = attachment
                    .get("_links")
                    .and_then(|links| links.get("download"))
                    .and_then(Value::as_str)
                else {
                    continue;
                };
                let download_url = resolve_url(&self.base, download);
                match self
                    .http
                    .get_bytes("Confluence attachment download", &download_url)
                {
                    Ok(bytes) => {
                        super::store_unchanged_aware(
                            state,
                            plan,
                            "confluence",
                            &att_key,
                            att_id,
                            &path,
                            &bytes,
                            None,
                            now_ms,
                        )?;
                        seen.insert(att_key);
                    }
                    Err(SourceError::NotFound(_)) => {}
                    Err(error) => return Err(error),
                }
            }
            let total = value
                .get("totalSize")
                .or_else(|| value.get("size"))
                .and_then(Value::as_u64)
                .map_or(start + count, |total| total as usize);
            start += count;
            if count == 0 || start >= total {
                break;
            }
        }
        let _ = content;
        let obsolete: Vec<String> = state
            .items
            .keys()
            .filter(|key| key.starts_with(&prefix) && !seen.contains(*key))
            .cloned()
            .collect();
        for key in obsolete {
            if let Some(item) = state.items.remove(&key) {
                let att_id = key.rsplit(':').next().unwrap_or(&key).to_string();
                state.delete_path(plan, "confluence", &att_id, &item.path, now_ms)?;
            }
        }
        Ok(())
    }
}
