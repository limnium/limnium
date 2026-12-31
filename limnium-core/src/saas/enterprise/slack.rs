//! Slack read-only connector (#300): conversations, users, channel
//! message history (cursor via `oldest`), and files, with channel/file
//! removal reconciliation and OAuth token rotation.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::Arc;

use serde_json::Value;

use super::super::http::{join_url, resolve_url, OAuthHttp};
use super::super::{sanitize_component, MirrorPlan, SourceEndpoint, SourceError, SourceState};
use super::{api_base, oauth_http, service_enabled, store_json_unchanged_aware};
use crate::credentials::KeychainBackend;
use crate::oauth;

const MAX_PAGES: usize = 10_000;

pub(crate) fn sync(
    endpoint: &SourceEndpoint,
    services: &[String],
    backend: Arc<dyn KeychainBackend>,
    state: &mut SourceState,
    plan: &mut MirrorPlan,
    now_ms: u64,
) -> Result<u64, SourceError> {
    let client = SlackClient::new(endpoint, backend)?;
    if service_enabled(services, "users") {
        client.sync_users(plan)?;
    }
    if service_enabled(services, "channels") {
        client.sync_channels(endpoint, state, plan, now_ms)?;
    }
    if service_enabled(services, "files") {
        client.sync_files(state, plan, now_ms)?;
    }
    Ok(client.http.retries())
}

struct SlackClient {
    base: String,
    http: OAuthHttp,
}

impl SlackClient {
    fn new(
        endpoint: &SourceEndpoint,
        backend: Arc<dyn KeychainBackend>,
    ) -> Result<Self, SourceError> {
        Ok(Self {
            base: api_base(endpoint)?,
            http: oauth_http(endpoint, backend)?,
        })
    }

    fn api_get(
        &self,
        context: &str,
        method: &str,
        params: &[(&str, &str)],
    ) -> Result<Value, SourceError> {
        let mut url = join_url(&self.base, method);
        if !params.is_empty() {
            let _ = write!(url, "?{}", oauth::form_encode(params));
        }
        let value = self.http.get_json(context, &url)?;
        if value.get("ok").and_then(Value::as_bool) != Some(true) {
            let error = value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown_error");
            if error.contains("ratelimited") {
                return Err(SourceError::RateLimited {
                    code: 429,
                    message: format!("Slack {context}: {error}"),
                });
            }
            if matches!(
                error,
                "invalid_auth" | "token_expired" | "token_revoked" | "not_authed"
            ) {
                return Err(SourceError::Status {
                    code: 401,
                    message: format!("Slack {context}: {error}"),
                });
            }
            return Err(SourceError::Protocol(format!("Slack {context}: {error}")));
        }
        Ok(value)
    }

    fn sync_users(&self, plan: &mut MirrorPlan) -> Result<(), SourceError> {
        let mut users = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut params: Vec<(&str, &str)> = vec![("limit", "200")];
            if let Some(cursor) = &cursor {
                params.push(("cursor", cursor.as_str()));
            }
            let value = self.api_get("users.list", "users.list", &params)?;
            if let Some(members) = value.get("members").and_then(Value::as_array) {
                users.extend(members.iter().cloned());
            }
            cursor = next_cursor(&value);
            if cursor.is_none() {
                users.sort_by(|a, b| {
                    a.get("id")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .cmp(b.get("id").and_then(Value::as_str).unwrap_or(""))
                });
                plan.write_json("slack/users.json", &users)?;
                return Ok(());
            }
        }
        Err(SourceError::Protocol(
            "Slack users.list pagination did not terminate".to_string(),
        ))
    }

    fn list_channels(&self) -> Result<Vec<Value>, SourceError> {
        let mut channels = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut params: Vec<(&str, &str)> = vec![
                ("limit", "200"),
                ("types", "public_channel,private_channel,mpim,im"),
                ("exclude_archived", "false"),
            ];
            if let Some(cursor) = &cursor {
                params.push(("cursor", cursor.as_str()));
            }
            let value = self.api_get("conversations.list", "conversations.list", &params)?;
            if let Some(items) = value.get("channels").and_then(Value::as_array) {
                channels.extend(items.iter().cloned());
            }
            cursor = next_cursor(&value);
            if cursor.is_none() {
                channels.sort_by(|a, b| {
                    a.get("id")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .cmp(b.get("id").and_then(Value::as_str).unwrap_or(""))
                });
                return Ok(channels);
            }
        }
        Err(SourceError::Protocol(
            "Slack conversations.list pagination did not terminate".to_string(),
        ))
    }

    fn sync_channels(
        &self,
        endpoint: &SourceEndpoint,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let channels = self.list_channels()?;
        let selected: Vec<Value> = channels
            .iter()
            .filter(|channel| channel_selected(channel, &endpoint.channels))
            .cloned()
            .collect();
        plan.write_json("slack/channels.json", &channels)?;
        let mut selected_ids = BTreeSet::new();
        for channel in &selected {
            let Some(id) = channel
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
            else {
                continue;
            };
            selected_ids.insert(id.to_string());
            let _ = endpoint;
            self.sync_channel_messages(id, state, plan, now_ms)?;
        }
        // Channels that disappeared from the listing (deleted/archived
        // from the account) have their tracked messages removed and
        // tombstoned.
        let tracked_channels: BTreeSet<String> = state
            .items
            .keys()
            .filter_map(|key| {
                key.strip_prefix("slack:msg:")
                    .and_then(|rest| rest.split_once(':'))
                    .map(|(channel, _)| channel.to_string())
            })
            .collect();
        for channel in tracked_channels {
            if !selected_ids.contains(&channel)
                && channel_filter_matches_id(&channel, &endpoint.channels)
            {
                // `channel` is absent from the current listing.
                self.remove_channel_messages(&channel, state, plan, now_ms)?;
            }
        }
        Ok(())
    }

    fn sync_channel_messages(
        &self,
        channel: &str,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let cursor_key = format!("slack:channel:{channel}");
        let oldest = state.extra_cursors.get(&cursor_key).cloned();
        let mut cursor: Option<String> = None;
        let mut max_ts: Option<String> = oldest.clone();
        let channel_component = sanitize_component(channel);
        for _ in 0..MAX_PAGES {
            let mut params: Vec<(&str, &str)> = vec![
                ("channel", channel),
                ("limit", "200"),
                ("inclusive", "false"),
            ];
            if let Some(oldest) = &oldest {
                params.push(("oldest", oldest.as_str()));
            }
            if let Some(cursor) = &cursor {
                params.push(("cursor", cursor.as_str()));
            }
            let value = self.api_get(
                &format!("conversations.history ({channel})"),
                "conversations.history",
                &params,
            )?;
            if let Some(messages) = value.get("messages").and_then(Value::as_array) {
                for message in messages {
                    let Some(ts) = message
                        .get("ts")
                        .and_then(Value::as_str)
                        .filter(|ts| !ts.is_empty())
                    else {
                        continue;
                    };
                    if max_ts.as_deref().is_none_or(|current| ts > current) {
                        max_ts = Some(ts.to_string());
                    }
                    let key = format!("slack:msg:{channel}:{ts}");
                    let path = format!(
                        "slack/channels/{channel_component}/{}.json",
                        sanitize_component(ts)
                    );
                    store_json_unchanged_aware(
                        state,
                        plan,
                        "slack",
                        &key,
                        ts,
                        &path,
                        message,
                        Some(ts.to_string()),
                        now_ms,
                    )?;
                }
            }
            cursor = next_cursor(&value);
            if cursor.is_none() {
                if let Some(ts) = max_ts {
                    state.extra_cursors.insert(cursor_key, ts);
                }
                return Ok(());
            }
        }
        Err(SourceError::Protocol(
            "Slack conversations.history pagination did not terminate".to_string(),
        ))
    }

    #[allow(clippy::unused_self)]
    fn remove_channel_messages(
        &self,
        channel: &str,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let prefix = format!("slack:msg:{channel}:");
        let keys: Vec<String> = state
            .items
            .keys()
            .filter(|key| key.starts_with(&prefix))
            .cloned()
            .collect();
        for key in keys {
            if let Some(item) = state.items.remove(&key) {
                let ts = key.rsplit(':').next().unwrap_or(&key).to_string();
                state.delete_path(
                    plan,
                    "slack",
                    &format!("{channel}:{ts}"),
                    &item.path,
                    now_ms,
                )?;
            }
        }
        state
            .extra_cursors
            .remove(&format!("slack:channel:{channel}"));
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn sync_files(
        &self,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let mut seen = BTreeSet::new();
        let mut page = 1u64;
        for _ in 0..MAX_PAGES {
            let page_text = page.to_string();
            let value = self.api_get(
                "files.list",
                "files.list",
                &[("page", page_text.as_str()), ("limit", "200")],
            )?;
            if let Some(files) = value.get("files").and_then(Value::as_array) {
                for file in files {
                    let Some(id) = file
                        .get("id")
                        .and_then(Value::as_str)
                        .filter(|id| !id.is_empty())
                    else {
                        continue;
                    };
                    let key = format!("slack:file:{id}");
                    let name = file
                        .get("name")
                        .and_then(Value::as_str)
                        .filter(|name| !name.is_empty())
                        .unwrap_or(id);
                    let path = format!(
                        "slack/files/{}/{}",
                        sanitize_component(id),
                        sanitize_component(name)
                    );
                    let etag = file
                        .get("updated")
                        .map(Value::to_string)
                        .or_else(|| file.get("timestamp").map(Value::to_string));
                    let unchanged = state.items.get(&key).is_some_and(|item| {
                        item.path == path && item.etag == etag && plan.root().join(&path).is_file()
                    });
                    if unchanged {
                        plan.mark_unchanged();
                    } else if let Some(url) = file
                        .get("url_private_download")
                        .or_else(|| file.get("url_private"))
                        .and_then(Value::as_str)
                        .filter(|url| !url.is_empty())
                    {
                        let resolved = resolve_url(&self.base, url);
                        let bytes = self.http.get_bytes_following_redirect(
                            "Slack file download",
                            &resolved,
                            &self.base,
                        )?;
                        super::store_unchanged_aware(
                            state,
                            plan,
                            "slack",
                            &key,
                            id,
                            &path,
                            &bytes,
                            etag.clone(),
                            now_ms,
                        )?;
                    } else {
                        // Metadata-only entry (no download URL).
                        let mut text = serde_json::to_string_pretty(file)
                            .map_err(|error| SourceError::Protocol(error.to_string()))?;
                        text.push('\n');
                        super::store_unchanged_aware(
                            state,
                            plan,
                            "slack",
                            &key,
                            id,
                            &path,
                            text.as_bytes(),
                            etag.clone(),
                            now_ms,
                        )?;
                    }
                    seen.insert(key);
                }
            }
            let pages = value
                .get("paging")
                .and_then(|paging| paging.get("pages"))
                .and_then(Value::as_u64)
                .unwrap_or(1);
            if page >= pages {
                super::prune_prefix(state, plan, "slack", "slack:file:", &seen, now_ms)?;
                return Ok(());
            }
            page += 1;
        }
        Err(SourceError::Protocol(
            "Slack files.list pagination did not terminate".to_string(),
        ))
    }
}

fn next_cursor(value: &Value) -> Option<String> {
    value
        .get("response_metadata")
        .and_then(|meta| meta.get("next_cursor"))
        .and_then(Value::as_str)
        .filter(|cursor| !cursor.is_empty())
        .map(str::to_string)
}

fn channel_selected(channel: &Value, filters: &[String]) -> bool {
    if filters.is_empty() {
        return true;
    }
    let id = channel.get("id").and_then(Value::as_str).unwrap_or("");
    let name = channel.get("name").and_then(Value::as_str).unwrap_or("");
    filters.iter().any(|filter| {
        let normalized = filter.trim_start_matches('#');
        filter == id || normalized == name || normalized == id
    })
}

fn channel_filter_matches_id(channel: &str, filters: &[String]) -> bool {
    filters.is_empty()
        || filters
            .iter()
            .any(|filter| filter.trim_start_matches('#') == channel)
}
