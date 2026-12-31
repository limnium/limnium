//! Microsoft 365 backup source (#219): Microsoft Graph delta queries
//! for `OneDrive` files and Outlook mail, exported as `.eml` plus JSON
//! metadata. All requests are read-only over [`OAuthHttp`] with
//! resumable delta links stored per service/folder.
//!
//! `OneDrive` files keep their original open format (`.docx`, `.xlsx`,
//! `.pptx`, PDF, images, ...); Outlook messages are stored as RFC 822
//! `.eml` bytes with a JSON metadata sidecar. Graph `@odata.deltaLink`
//! URLs are opaque and replayed verbatim until the next delta.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::http::{join_url, resolve_url, OAuthHttp};
use super::{
    sanitize_component, sanitize_relative_path, MirrorPlan, SourceEndpoint, SourceError,
    SourceItemState, SourceState, DEFAULT_MICROSOFT_TOKEN_URL,
};
use crate::credentials::KeychainBackend;
use crate::oauth;

const MAX_PAGES: usize = 10_000;

/// Sync the configured Microsoft 365 services; returns the count of
/// rate-limit / retryable-status retries consumed.
pub(crate) fn sync(
    endpoint: &SourceEndpoint,
    services: &[String],
    backend: Arc<dyn KeychainBackend>,
    state: &mut SourceState,
    plan: &mut MirrorPlan,
    now_ms: u64,
) -> Result<u64, SourceError> {
    let client = MicrosoftClient::new(endpoint, backend)?;
    for service in services {
        match service.as_str() {
            "onedrive" => client.sync_onedrive(state, plan, now_ms)?,
            "outlook" => client.sync_outlook(state, plan, now_ms)?,
            other => {
                return Err(SourceError::Config(format!(
                    "unsupported Microsoft 365 service `{other}`"
                )));
            }
        }
    }
    Ok(client.http.retries())
}

struct MicrosoftClient {
    endpoint: SourceEndpoint,
    http: OAuthHttp,
}

#[derive(Clone, Debug, Deserialize)]
struct GraphDeltaPage {
    #[serde(default)]
    value: Vec<Value>,
    #[serde(default, rename = "@odata.nextLink")]
    next_link: Option<String>,
    #[serde(default, rename = "@odata.deltaLink")]
    delta_link: Option<String>,
}

/// JSON metadata sidecar written next to every stored Outlook `.eml`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OutlookMetadata {
    pub folder: String,
    pub stored_path: String,
    /// Raw Graph delta item (typed fields: `id`, `subject`, `from`,
    /// `toRecipients`, `receivedDateTime`, `internetMessageId`, ...).
    pub item: Value,
}

struct DriveDeltaItem {
    id: String,
    name: String,
    parent_path: Option<String>,
    deleted: bool,
    folder: bool,
    last_modified: Option<String>,
    raw: Value,
}

fn json_u64(value: Option<&Value>) -> u64 {
    value
        .and_then(|value| {
            value
                .as_u64()
                .or_else(|| value.as_str().and_then(|text| text.parse::<u64>().ok()))
        })
        .unwrap_or(0)
}

fn is_removed(value: &Value) -> bool {
    value.get("@removed").is_some()
        || value.get("@odata.removed").is_some()
        || value.get("deleted").is_some()
}

fn parse_drive_item(value: &Value) -> Option<DriveDeltaItem> {
    let id = value.get("id").and_then(Value::as_str)?;
    if id.is_empty() {
        return None;
    }
    let deleted = is_removed(value);
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let parent_path = value
        .get("parentReference")
        .and_then(|parent| parent.get("path"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let folder = value.get("folder").is_some();
    let last_modified = value
        .get("lastModifiedDateTime")
        .and_then(Value::as_str)
        .map(str::to_string);
    Some(DriveDeltaItem {
        id: id.to_string(),
        name,
        parent_path,
        deleted,
        folder,
        last_modified,
        raw: value.clone(),
    })
}

/// Derive a mirror-relative path from Graph `parentReference.path`
/// (`/drive/root:/Documents/Sub`) plus the item name.
fn onedrive_relative_path(parent_path: Option<&str>, name: &str) -> Option<String> {
    let parent = parent_path
        .and_then(|path| path.split_once("root:").map(|(_, rest)| rest))
        .map_or("", str::trim);
    let combined = if parent.is_empty() {
        name.to_string()
    } else {
        format!("{}/{}", parent.trim_matches('/'), name)
    };
    sanitize_relative_path(&combined)
}

fn allocate_onedrive_path(state: &SourceState, key: &str, id: &str, rel: &str) -> String {
    let candidate = format!("onedrive/{rel}");
    if let Some(existing) = state.items.get(key) {
        if existing.path == candidate {
            return candidate;
        }
    }
    let taken = state
        .items
        .iter()
        .any(|(other_key, item)| other_key != key && item.path == candidate);
    if taken {
        let base = rel.rsplit('/').next().unwrap_or(rel);
        format!("onedrive/{}__{base}", sanitize_component(id))
    } else {
        candidate
    }
}

fn onedrive_metadata_path(id: &str) -> String {
    format!("_limnium/onedrive/{}.json", sanitize_component(id))
}

fn outlook_eml_path(folder: &str, id: &str) -> String {
    format!(
        "outlook/{}/{}.eml",
        sanitize_component(folder),
        sanitize_component(id)
    )
}

fn outlook_metadata_path(folder: &str, id: &str) -> String {
    format!(
        "outlook/{}/messages/{}.json",
        sanitize_component(folder),
        sanitize_component(id)
    )
}

impl MicrosoftClient {
    fn new(
        endpoint: &SourceEndpoint,
        backend: Arc<dyn KeychainBackend>,
    ) -> Result<Self, SourceError> {
        let http = OAuthHttp::new(endpoint, backend, DEFAULT_MICROSOFT_TOKEN_URL)?;
        Ok(Self {
            endpoint: endpoint.clone(),
            http,
        })
    }

    fn graph_url(&self, path: &str) -> String {
        join_url(self.endpoint.graph_base(), path)
    }

    // -----------------------------------------------------------------
    // OneDrive: /me/drive/root/delta
    // -----------------------------------------------------------------

    fn sync_onedrive(
        &self,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let initial = state.onedrive_delta_link.is_none();
        let mut url = state
            .onedrive_delta_link
            .clone()
            .unwrap_or_else(|| self.graph_url("me/drive/root/delta"));
        let mut seen = BTreeSet::new();
        for _ in 0..MAX_PAGES {
            let value = self.http.get_json("OneDrive delta", &url)?;
            let page: GraphDeltaPage = serde_json::from_value(value)
                .map_err(|error| SourceError::Protocol(format!("OneDrive delta JSON: {error}")))?;
            for item in &page.value {
                if let Some(parsed) = parse_drive_item(item) {
                    if initial && !parsed.deleted && !parsed.folder {
                        seen.insert(format!("onedrive:{}", parsed.id));
                    }
                    self.apply_drive_delta(&parsed, state, plan, now_ms)?;
                }
            }
            if let Some(next) = page.next_link.filter(|link| !link.is_empty()) {
                url = resolve_url(self.endpoint.graph_base(), &next);
                continue;
            }
            let delta_link = page
                .delta_link
                .filter(|link| !link.is_empty())
                .ok_or_else(|| {
                    SourceError::Protocol(
                        "OneDrive delta response missing @odata.deltaLink".to_string(),
                    )
                })?;
            if initial {
                state.remove_stale_items(plan, "onedrive", "onedrive:", &seen, now_ms)?;
            }
            state.onedrive_delta_link = Some(resolve_url(self.endpoint.graph_base(), &delta_link));
            return Ok(());
        }
        Err(SourceError::Protocol(
            "OneDrive delta pagination did not terminate".to_string(),
        ))
    }

    #[allow(clippy::too_many_lines)]
    fn apply_drive_delta(
        &self,
        item: &DriveDeltaItem,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let key = format!("onedrive:{}", item.id);
        let fallback = format!("onedrive/{}", sanitize_component(&item.id));
        if item.deleted {
            state.remove_item(plan, &key, "onedrive", &item.id, &fallback, now_ms)?;
            let metadata_path = onedrive_metadata_path(&item.id);
            if plan.root().join(&metadata_path).exists() {
                state.delete_path(plan, "onedrive", &item.id, &metadata_path, now_ms)?;
            }
            return Ok(());
        }
        if item.folder {
            return Ok(());
        }
        let rel = onedrive_relative_path(item.parent_path.as_deref(), &item.name);
        let Some(rel) = rel else {
            // Without a name the item cannot be addressed; keep an
            // existing tracked path if one exists.
            return Err(SourceError::Protocol(format!(
                "OneDrive item `{}` has no usable name/parent path",
                item.id
            )));
        };
        let path = allocate_onedrive_path(state, &key, &item.id, &rel);
        if let Some(existing) = state.items.get(&key).cloned() {
            if existing.path != path {
                state.delete_path(plan, "onedrive", &item.id, &existing.path, now_ms)?;
            }
        }
        let url = self.graph_url(&format!(
            "me/drive/items/{}/content",
            oauth::url_encode(&item.id)
        ));
        let bytes = self.http.get_bytes_following_redirect(
            "OneDrive download",
            &url,
            self.endpoint.graph_base(),
        )?;
        plan.write(&path, &bytes)?;
        let metadata_path = onedrive_metadata_path(&item.id);
        plan.write_json(
            &metadata_path,
            &serde_json::json!({
                "stored_path": path,
                "item": item.raw,
            }),
        )?;
        state.items.insert(
            key,
            SourceItemState {
                path,
                size: json_u64(item.raw.get("size")).max(u64::try_from(bytes.len()).unwrap_or(0)),
                etag: item.last_modified.clone(),
            },
        );
        Ok(())
    }

    // -----------------------------------------------------------------
    // Outlook mail: /me/mailFolders/{folder}/messages/delta
    // -----------------------------------------------------------------

    fn sync_outlook(
        &self,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        for folder in self.endpoint.effective_mail_folders() {
            let initial = !state.outlook_delta_links.contains_key(&folder);
            let mut url = state
                .outlook_delta_links
                .get(&folder)
                .cloned()
                .unwrap_or_else(|| {
                    self.graph_url(&format!(
                        "me/mailFolders/{}/messages/delta",
                        oauth::url_encode(&folder)
                    ))
                });
            let mut seen = BTreeSet::new();
            let mut completed = None;
            for _ in 0..MAX_PAGES {
                let value = self
                    .http
                    .get_json(&format!("Outlook delta ({folder})"), &url)?;
                let page: GraphDeltaPage = serde_json::from_value(value).map_err(|error| {
                    SourceError::Protocol(format!("Outlook delta JSON: {error}"))
                })?;
                for item in &page.value {
                    let Some(id) = item.get("id").and_then(Value::as_str) else {
                        continue;
                    };
                    if id.is_empty() {
                        continue;
                    }
                    if initial && !is_removed(item) {
                        seen.insert(format!("outlook:{folder}:{id}"));
                    }
                    self.apply_outlook_delta(&folder, id, item, state, plan, now_ms)?;
                }
                if let Some(next) = page.next_link.filter(|link| !link.is_empty()) {
                    url = resolve_url(self.endpoint.graph_base(), &next);
                    continue;
                }
                let delta_link =
                    page.delta_link
                        .filter(|link| !link.is_empty())
                        .ok_or_else(|| {
                            SourceError::Protocol(format!(
                                "Outlook delta ({folder}) missing @odata.deltaLink"
                            ))
                        })?;
                completed = Some(resolve_url(self.endpoint.graph_base(), &delta_link));
                break;
            }
            let Some(delta_link) = completed else {
                return Err(SourceError::Protocol(format!(
                    "Outlook delta ({folder}) pagination did not terminate"
                )));
            };
            if initial {
                let prefix = format!("outlook:{folder}:");
                state.remove_stale_items(plan, "outlook", &prefix, &seen, now_ms)?;
            }
            state.outlook_delta_links.insert(folder, delta_link);
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn apply_outlook_delta(
        &self,
        folder: &str,
        id: &str,
        item: &Value,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let key = format!("outlook:{folder}:{id}");
        let eml_path = outlook_eml_path(folder, id);
        let metadata_path = outlook_metadata_path(folder, id);
        if is_removed(item) {
            state.remove_item(plan, &key, "outlook", id, &eml_path, now_ms)?;
            if plan.root().join(&metadata_path).exists() {
                state.delete_path(plan, "outlook", id, &metadata_path, now_ms)?;
            }
            return Ok(());
        }
        let url = self.graph_url(&format!("me/messages/{}/$value", oauth::url_encode(id)));
        let bytes = self.http.get_bytes_following_redirect(
            "Outlook message download",
            &url,
            self.endpoint.graph_base(),
        )?;
        plan.write(&eml_path, &bytes)?;
        plan.write_json(
            &metadata_path,
            &OutlookMetadata {
                folder: folder.to_string(),
                stored_path: eml_path.clone(),
                item: item.clone(),
            },
        )?;
        state.items.insert(
            key,
            SourceItemState {
                path: eml_path,
                size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                etag: item
                    .get("changeKey")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            },
        );
        Ok(())
    }
}
