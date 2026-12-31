//! Dropbox read-only connector (#300): recursive `files/list_folder`
//! initial sync, resumable `files/list_folder/continue` cursor deltas,
//! file downloads, and deleted-entry tombstones.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::{json, Value};

use super::super::http::{join_url, OAuthHttp};
use super::super::{
    sanitize_component, sanitize_relative_path, MirrorPlan, SourceEndpoint, SourceError,
    SourceState,
};
use super::{api_base, oauth_http, service_enabled};
use crate::credentials::KeychainBackend;

const MAX_PAGES: usize = 10_000;

pub(crate) fn sync(
    endpoint: &SourceEndpoint,
    services: &[String],
    backend: Arc<dyn KeychainBackend>,
    state: &mut SourceState,
    plan: &mut MirrorPlan,
    now_ms: u64,
) -> Result<u64, SourceError> {
    let client = DropboxClient::new(endpoint, backend)?;
    if service_enabled(services, "files") {
        client.sync_files(endpoint, state, plan, now_ms)?;
    }
    Ok(client.http.retries())
}

struct DropboxClient {
    base: String,
    http: OAuthHttp,
}

impl DropboxClient {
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

    fn root_path(endpoint: &SourceEndpoint) -> String {
        match endpoint
            .remote_path
            .as_deref()
            .map(str::trim)
            .filter(|path| !path.trim_matches('/').is_empty())
        {
            Some(path) => format!("/{}", path.trim_matches('/')),
            None => String::new(),
        }
    }

    fn relative_path(endpoint: &SourceEndpoint, entry: &Value) -> Option<String> {
        let raw = entry
            .get("path_display")
            .or_else(|| entry.get("path_lower"))
            .and_then(Value::as_str)?;
        let root = Self::root_path(endpoint);
        let relative = if root.is_empty() {
            raw.trim_start_matches('/').to_string()
        } else {
            let prefix = format!("{root}/");
            raw.strip_prefix(&prefix)?.to_string()
        };
        sanitize_relative_path(&relative)
    }

    fn entry_id(entry: &Value) -> Option<String> {
        entry
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .map(str::to_string)
            .or_else(|| {
                entry
                    .get("path_lower")
                    .or_else(|| entry.get("path_display"))
                    .and_then(Value::as_str)
                    .filter(|path| !path.is_empty())
                    .map(str::to_string)
            })
    }

    fn sync_files(
        &self,
        endpoint: &SourceEndpoint,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let cursor_key = "dropbox:files".to_string();
        let saved = state.extra_cursors.get(&cursor_key).cloned();
        let initial = saved.is_none();
        let mut cursor = match &saved {
            Some(cursor) => cursor.clone(),
            None => String::new(),
        };
        let mut entries = Vec::new();
        if initial {
            let root = Self::root_path(endpoint);
            let value = self.http.post_json(
                "Dropbox list_folder",
                &self.url("files/list_folder"),
                &json!({
                    "path": root,
                    "recursive": true,
                    "include_deleted": false,
                    "include_non_downloadable_files": false,
                }),
            )?;
            cursor = value
                .get("cursor")
                .and_then(Value::as_str)
                .filter(|cursor| !cursor.is_empty())
                .ok_or_else(|| {
                    SourceError::Protocol("Dropbox list_folder missing cursor".to_string())
                })?
                .to_string();
            let mut has_more = value
                .get("has_more")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if let Some(page) = value.get("entries").and_then(Value::as_array) {
                entries.extend(page.iter().cloned());
            }
            let mut pages = 1usize;
            while has_more {
                if pages >= MAX_PAGES {
                    return Err(SourceError::Protocol(
                        "Dropbox list_folder pagination did not terminate".to_string(),
                    ));
                }
                let next = self.continue_folder(&cursor)?;
                cursor = next.0;
                has_more = next.1;
                entries.extend(next.2);
                pages += 1;
            }
        } else {
            let mut pages = 0usize;
            loop {
                if pages >= MAX_PAGES {
                    return Err(SourceError::Protocol(
                        "Dropbox list_folder/continue pagination did not terminate".to_string(),
                    ));
                }
                let (next_cursor, has_more, page) = self.continue_folder(&cursor)?;
                cursor = next_cursor;
                entries.extend(page);
                pages += 1;
                if !has_more {
                    break;
                }
            }
        }

        let mut seen = BTreeSet::new();
        for entry in &entries {
            let tag = entry.get(".tag").and_then(Value::as_str).unwrap_or("");
            match tag {
                "file" => {
                    if let Some(key) = self.store_file(endpoint, entry, state, plan, now_ms)? {
                        seen.insert(key);
                    }
                }
                "deleted" => {
                    self.remove_deleted(endpoint, entry, state, plan, now_ms)?;
                }
                _ => {}
            }
        }
        if initial {
            super::prune_prefix(state, plan, "dropbox", "dropbox:", &seen, now_ms)?;
        }
        if !cursor.is_empty() {
            state.extra_cursors.insert(cursor_key, cursor);
        }
        Ok(())
    }

    fn continue_folder(&self, cursor: &str) -> Result<(String, bool, Vec<Value>), SourceError> {
        let value = self.http.post_json(
            "Dropbox list_folder/continue",
            &self.url("files/list_folder/continue"),
            &json!({"cursor": cursor}),
        )?;
        let next = value
            .get("cursor")
            .and_then(Value::as_str)
            .filter(|next| !next.is_empty())
            .unwrap_or(cursor)
            .to_string();
        let has_more = value
            .get("has_more")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let entries = value
            .get("entries")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok((next, has_more, entries))
    }

    fn store_file(
        &self,
        endpoint: &SourceEndpoint,
        entry: &Value,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<Option<String>, SourceError> {
        let Some(rel) = Self::relative_path(endpoint, entry) else {
            return Ok(None);
        };
        let Some(item_id) = Self::entry_id(entry) else {
            return Ok(None);
        };
        let key = format!("dropbox:{item_id}");
        let path = format!("dropbox/{rel}");
        let sidecar = format!("_limnium/dropbox/{}.json", sanitize_component(&item_id));
        let dropbox_path = entry
            .get("path_lower")
            .or_else(|| entry.get("path_display"))
            .and_then(Value::as_str)
            .map_or_else(|| format!("/{rel}"), str::to_string);
        let arg = json!({"path": dropbox_path}).to_string();
        let headers = vec![
            ("Dropbox-API-Arg".to_string(), arg),
            (
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            ),
        ];
        let bytes = self.http.request_bytes(
            "Dropbox download",
            "POST",
            &self.url("files/download"),
            &headers,
            Some(b""),
        )?;
        let etag = entry
            .get("rev")
            .or_else(|| entry.get("content_hash"))
            .and_then(Value::as_str)
            .map(str::to_string);
        super::store_unchanged_aware(
            state, plan, "dropbox", &key, &item_id, &path, &bytes, etag, now_ms,
        )?;
        plan.write_json(
            &sidecar,
            &json!({
                "stored_path": path,
                "entry": entry,
            }),
        )?;
        Ok(Some(key))
    }

    #[allow(clippy::unused_self)]
    fn remove_deleted(
        &self,
        endpoint: &SourceEndpoint,
        entry: &Value,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let Some(item_id) = Self::entry_id(entry) else {
            return Ok(());
        };
        let key = format!("dropbox:{item_id}");
        let rel =
            Self::relative_path(endpoint, entry).unwrap_or_else(|| sanitize_component(&item_id));
        let fallback = format!("dropbox/{rel}");
        let sidecar = format!("_limnium/dropbox/{}.json", sanitize_component(&item_id));
        super::remove_tracked(
            state,
            plan,
            "dropbox",
            &key,
            &item_id,
            &fallback,
            std::slice::from_ref(&sidecar),
            now_ms,
        )
    }
}
