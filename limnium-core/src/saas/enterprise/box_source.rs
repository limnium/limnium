//! Box read-only connector (#300): recursive folder listing for the
//! initial sync, files + metadata download, then the `events` stream
//! cursor (`stream_position`) for incremental uploads, moves, and
//! deletions with tombstones.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::Value;

use super::super::http::{join_url, OAuthHttp};
use super::super::{
    sanitize_component, sanitize_relative_path, MirrorPlan, SourceEndpoint, SourceError,
    SourceState,
};
use super::{api_base, enc, oauth_http, service_enabled};
use crate::credentials::KeychainBackend;

const PAGE_LIMIT: usize = 1000;
const EVENT_LIMIT: usize = 100;
const MAX_PAGES: usize = 10_000;
const MAX_DEPTH: usize = 64;

pub(crate) fn sync(
    endpoint: &SourceEndpoint,
    services: &[String],
    backend: Arc<dyn KeychainBackend>,
    state: &mut SourceState,
    plan: &mut MirrorPlan,
    now_ms: u64,
) -> Result<u64, SourceError> {
    let client = BoxClient::new(endpoint, backend)?;
    if service_enabled(services, "files") {
        match state.extra_cursors.get("box:events").cloned() {
            Some(cursor) => client.sync_events(&cursor, state, plan, now_ms)?,
            None => client.sync_initial(endpoint, state, plan, now_ms)?,
        }
    }
    Ok(client.http.retries())
}

struct BoxClient {
    base: String,
    http: OAuthHttp,
}

impl BoxClient {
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

    fn list_folder(&self, folder_id: &str) -> Result<Vec<Value>, SourceError> {
        let mut items = Vec::new();
        let mut offset = 0usize;
        for _ in 0..MAX_PAGES {
            let url = self.url(&format!(
                "folders/{}/items?limit={PAGE_LIMIT}&offset={offset}\
                 &fields=id,name,type,size,modified_at,sha1",
                enc(folder_id)
            ));
            let value = self.http.get_json("Box folder items", &url)?;
            let entries = value
                .get("entries")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let count = entries.len();
            items.extend(entries);
            let total = value.get("total_count").and_then(Value::as_u64);
            if count == 0
                || total.is_some_and(|total| items.len() >= total as usize)
                || (total.is_none() && count < PAGE_LIMIT)
            {
                break;
            }
            offset += count;
        }
        items.sort_by(|a, b| {
            let key = |item: &Value| {
                (
                    item.get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    item.get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    item.get("id")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                )
            };
            key(a).cmp(&key(b))
        });
        Ok(items)
    }

    fn resolve_root_folder(&self, remote_path: Option<&str>) -> Result<String, SourceError> {
        let Some(path) = remote_path.filter(|path| !path.trim_matches('/').is_empty()) else {
            return Ok("0".to_string());
        };
        let mut current = "0".to_string();
        for segment in path.split('/').filter(|segment| !segment.is_empty()) {
            let items = self.list_folder(&current)?;
            let found = items.iter().find(|item| {
                item.get("type").and_then(Value::as_str) == Some("folder")
                    && item.get("name").and_then(Value::as_str) == Some(segment)
            });
            let Some(id) = found
                .and_then(|item| item.get("id"))
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
            else {
                return Err(SourceError::NotFound(format!(
                    "Box remote_path segment `{segment}` not found"
                )));
            };
            current = id.to_string();
        }
        Ok(current)
    }

    fn sync_initial(
        &self,
        endpoint: &SourceEndpoint,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let root = self.resolve_root_folder(endpoint.remote_path.as_deref())?;
        let mut seen = BTreeSet::new();
        self.walk_folder(&root, "", state, plan, now_ms, &mut seen)?;
        super::prune_prefix(state, plan, "box", "box:", &seen, now_ms)?;
        let position_url = self.url("events?stream_position=now&limit=1");
        let value = self.http.get_json("Box events position", &position_url)?;
        let position = value
            .get("next_stream_position")
            .and_then(|position| {
                position
                    .as_str()
                    .map(str::to_string)
                    .or_else(|| position.as_u64().map(|value| value.to_string()))
            })
            .unwrap_or_else(|| "0".to_string());
        state
            .extra_cursors
            .insert("box:events".to_string(), position);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn walk_folder(
        &self,
        folder_id: &str,
        prefix: &str,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
        seen: &mut BTreeSet<String>,
    ) -> Result<(), SourceError> {
        for item in self.list_folder(folder_id)? {
            let item_type = item.get("type").and_then(Value::as_str).unwrap_or("");
            let name = item.get("name").and_then(Value::as_str).unwrap_or("");
            let Some(id) = item
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
            else {
                continue;
            };
            let combined = if prefix.is_empty() {
                name.to_string()
            } else {
                format!("{prefix}/{name}")
            };
            let Some(rel) = sanitize_relative_path(&combined) else {
                continue;
            };
            if item_type == "folder" {
                self.walk_folder(id, &combined, state, plan, now_ms, seen)?;
            } else if item_type == "file" {
                self.store_file(id, &rel, &item, state, plan, now_ms)?;
                seen.insert(format!("box:{id}"));
            }
        }
        Ok(())
    }

    fn store_file(
        &self,
        id: &str,
        rel: &str,
        item: &Value,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let key = format!("box:{id}");
        let path = format!("box/{rel}");
        let sidecar = format!("_limnium/box/{}.json", sanitize_component(id));
        let content_url = self.url(&format!("files/{}/content", enc(id)));
        let bytes = self.http.get_bytes("Box file download", &content_url)?;
        let etag = item
            .get("sha1")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| {
                item.get("modified_at")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            });
        super::store_unchanged_aware(state, plan, "box", &key, id, &path, &bytes, etag, now_ms)?;
        plan.write_json(
            &sidecar,
            &serde_json::json!({
                "stored_path": path,
                "item": item,
            }),
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn sync_events(
        &self,
        cursor: &str,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let mut position = cursor.to_string();
        for _ in 0..MAX_PAGES {
            let url = self.url(&format!(
                "events?stream_position={}&limit={EVENT_LIMIT}&stream_type=all",
                enc(&position)
            ));
            let value = self.http.get_json("Box events", &url)?;
            let entries = value
                .get("entries")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let next = value
                .get("next_stream_position")
                .and_then(|position| {
                    position
                        .as_str()
                        .map(str::to_string)
                        .or_else(|| position.as_u64().map(|value| value.to_string()))
                })
                .unwrap_or_else(|| position.clone());
            let empty = entries.is_empty();
            for entry in &entries {
                self.apply_event(entry, state, plan, now_ms)?;
            }
            let advanced = next != position;
            position = next;
            if empty || !advanced {
                state
                    .extra_cursors
                    .insert("box:events".to_string(), position);
                return Ok(());
            }
        }
        Err(SourceError::Protocol(
            "Box events pagination did not terminate".to_string(),
        ))
    }

    fn apply_event(
        &self,
        entry: &Value,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let event_type = entry
            .get("event_type")
            .and_then(Value::as_str)
            .unwrap_or("");
        let Some(source) = entry.get("source") else {
            return Ok(());
        };
        let Some(id) = source
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
        else {
            return Ok(());
        };
        let source_type = source.get("type").and_then(Value::as_str).unwrap_or("file");
        match event_type {
            "ITEM_DELETE" | "ITEM_TRASH" if source_type == "file" => {
                let key = format!("box:{id}");
                let fallback = format!("box/{}", sanitize_component(id));
                let sidecar = format!("_limnium/box/{}.json", sanitize_component(id));
                super::remove_tracked(
                    state,
                    plan,
                    "box",
                    &key,
                    id,
                    &fallback,
                    std::slice::from_ref(&sidecar),
                    now_ms,
                )?;
            }
            "ITEM_DELETE" | "ITEM_TRASH" if source_type == "folder" => {
                let prefix = self.folder_prefix(id).unwrap_or_default();
                if !prefix.is_empty() {
                    self.remove_under_prefix(&prefix, state, plan, now_ms)?;
                }
            }
            "ITEM_UPLOAD" | "ITEM_CREATE" | "ITEM_UPDATE" | "ITEM_RESTORE" | "ITEM_MOVE"
            | "ITEM_COPY"
                if source_type == "file" =>
            {
                let (rel, item) = self.file_location(id)?;
                self.store_file(id, &rel, &item, state, plan, now_ms)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn folder_prefix(&self, folder_id: &str) -> Result<String, SourceError> {
        let mut names = Vec::new();
        let mut current = folder_id.to_string();
        for _ in 0..MAX_DEPTH {
            if current == "0" || current.is_empty() {
                names.reverse();
                let combined = names.join("/");
                return Ok(sanitize_relative_path(&combined)
                    .map(|rel| format!("box/{rel}/"))
                    .unwrap_or_default());
            }
            let url = self.url(&format!("folders/{}?fields=id,name,parent", enc(&current)));
            let value = self.http.get_json("Box folder", &url)?;
            if let Some(name) = value.get("name").and_then(Value::as_str) {
                names.push(name.to_string());
            }
            current = value
                .get("parent")
                .and_then(|parent| parent.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
        }
        Err(SourceError::Protocol(
            "Box folder hierarchy exceeds depth limit".to_string(),
        ))
    }

    fn file_location(&self, id: &str) -> Result<(String, Value), SourceError> {
        let url = self.url(&format!(
            "files/{}?fields=id,name,type,size,modified_at,sha1,parent",
            enc(id)
        ));
        let item = self.http.get_json("Box file info", &url)?;
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .ok_or_else(|| SourceError::Protocol(format!("Box file `{id}` has no name")))?;
        let parent_id = item
            .get("parent")
            .and_then(|parent| parent.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("0");
        let parent_prefix = self.folder_prefix(parent_id)?;
        let rel = sanitize_relative_path(&format!(
            "{}{name}",
            parent_prefix.strip_prefix("box/").unwrap_or("")
        ))
        .ok_or_else(|| SourceError::Protocol(format!("Box file `{id}` has an unsafe path")))?;
        Ok((rel, item))
    }

    #[allow(clippy::unused_self)]
    fn remove_under_prefix(
        &self,
        path_prefix: &str,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let keys: Vec<String> = state
            .items
            .iter()
            .filter(|(_, item)| item.path.starts_with(path_prefix))
            .map(|(key, _)| key.clone())
            .collect();
        for key in keys {
            if let Some(item) = state.items.remove(&key) {
                let id = key.strip_prefix("box:").unwrap_or(&key).to_string();
                state.delete_path(plan, "box", &id, &item.path, now_ms)?;
                let sidecar = format!("_limnium/box/{}.json", sanitize_component(&id));
                if plan.root().join(&sidecar).exists() {
                    state.delete_path(plan, "box", &id, &sidecar, now_ms)?;
                }
            }
        }
        Ok(())
    }
}
