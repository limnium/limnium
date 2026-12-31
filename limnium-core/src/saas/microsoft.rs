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
            "exchange" => client.sync_exchange(state, plan, now_ms)?,
            "sharepoint" => client.sync_sharepoint(state, plan, now_ms)?,
            "teams" => client.sync_teams(state, plan, now_ms)?,
            "entra" => client.sync_entra(state, plan, now_ms)?,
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

// ---------------------------------------------------------------------------
// Microsoft 365 enterprise coverage (#300): Exchange calendars/contacts,
// SharePoint sites/libraries, Teams channels/messages/files, Entra
// groups/teams metadata.
// ---------------------------------------------------------------------------

fn m365_cursor_key(scope: &str) -> String {
    format!("microsoft-365:{scope}")
}

fn sort_by_id(items: &mut [Value]) {
    items.sort_by(|a, b| {
        a.get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .cmp(b.get("id").and_then(Value::as_str).unwrap_or(""))
    });
}

fn outlook_event_ics(event: &Value) -> String {
    fn escape(text: &str) -> String {
        text.replace('\\', "\\\\")
            .replace(';', "\\;")
            .replace(',', "\\,")
            .replace(['\r', '\n'], "\\n")
    }
    fn compact(input: &str) -> String {
        let value: String = input.chars().filter(char::is_ascii_alphanumeric).collect();
        value
    }
    let id = event.get("id").and_then(Value::as_str).unwrap_or("");
    let subject = event.get("subject").and_then(Value::as_str).unwrap_or("");
    let body = event
        .get("bodyPreview")
        .or_else(|| event.get("body").and_then(|body| body.get("content")))
        .and_then(Value::as_str)
        .unwrap_or("");
    let location = event
        .get("location")
        .and_then(|location| location.get("displayName"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let updated = event
        .get("lastModifiedDateTime")
        .and_then(Value::as_str)
        .unwrap_or("1970-01-01T00:00:00Z");
    let start = event
        .get("start")
        .and_then(|time| time.get("dateTime"))
        .and_then(Value::as_str)
        .unwrap_or("1970-01-01T00:00:00Z");
    let end = event
        .get("end")
        .and_then(|time| time.get("dateTime"))
        .and_then(Value::as_str)
        .unwrap_or("1970-01-01T00:00:00Z");
    let mut attendees: Vec<String> = event
        .get("attendees")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|attendee| {
                    attendee
                        .get("emailAddress")
                        .and_then(|email| email.get("address"))
                        .and_then(Value::as_str)
                        .filter(|email| !email.is_empty())
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default();
    attendees.sort();
    attendees.dedup();
    let mut lines = vec![
        "BEGIN:VCALENDAR".to_string(),
        "VERSION:2.0".to_string(),
        "PRODID:-//Limnium//SaaS Source//EN".to_string(),
        "CALSCALE:GREGORIAN".to_string(),
        "BEGIN:VEVENT".to_string(),
        format!("UID:{}", escape(id)),
        format!("DTSTAMP:{}Z", compact(updated)),
        format!("DTSTART:{}Z", compact(start)),
        format!("DTEND:{}Z", compact(end)),
        format!("SUMMARY:{}", escape(subject)),
    ];
    if !body.is_empty() {
        lines.push(format!("DESCRIPTION:{}", escape(body)));
    }
    if !location.is_empty() {
        lines.push(format!("LOCATION:{}", escape(location)));
    }
    lines.push("STATUS:CONFIRMED".to_string());
    for email in attendees {
        lines.push(format!("ATTENDEE:mailto:{}", escape(&email)));
    }
    lines.push("END:VEVENT".to_string());
    lines.push("END:VCALENDAR".to_string());
    let mut out = lines.join("\r\n");
    out.push_str("\r\n");
    out
}

fn outlook_contact_vcf(contact: &Value) -> String {
    let display = contact
        .get("displayName")
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut emails: Vec<String> = contact
        .get("emailAddresses")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.get("address").and_then(Value::as_str))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    emails.sort();
    let mut phones: Vec<String> = contact
        .get("businessPhones")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if let Some(mobile) = contact.get("mobilePhone").and_then(Value::as_str) {
        phones.push(mobile.to_string());
    }
    phones.sort();
    let company = contact
        .get("companyName")
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut lines = vec![
        "BEGIN:VCARD".to_string(),
        "VERSION:3.0".to_string(),
        format!("FN:{display}"),
        format!("N:;{display};;;"),
    ];
    for email in &emails {
        lines.push(format!("EMAIL;TYPE=INTERNET:{email}"));
    }
    for phone in &phones {
        lines.push(format!("TEL:{phone}"));
    }
    if !company.is_empty() {
        lines.push(format!("ORG:{company}"));
    }
    lines.push("END:VCARD".to_string());
    let mut out = lines.join("\r\n");
    out.push_str("\r\n");
    out
}

impl MicrosoftClient {
    fn fetch_graph_delta(
        &self,
        context: &str,
        url: &str,
    ) -> Result<(Vec<Value>, String), SourceError> {
        let mut items = Vec::new();
        let mut current = url.to_string();
        for _ in 0..MAX_PAGES {
            let value = self.http.get_json(context, &current)?;
            let page: GraphDeltaPage = serde_json::from_value(value)
                .map_err(|error| SourceError::Protocol(format!("{context} JSON: {error}")))?;
            items.extend(page.value);
            if let Some(next) = page.next_link.filter(|link| !link.is_empty()) {
                current = resolve_url(self.endpoint.graph_base(), &next);
                continue;
            }
            let delta = page
                .delta_link
                .filter(|link| !link.is_empty())
                .ok_or_else(|| {
                    SourceError::Protocol(format!("{context} missing @odata.deltaLink"))
                })?;
            return Ok((items, resolve_url(self.endpoint.graph_base(), &delta)));
        }
        Err(SourceError::Protocol(format!(
            "{context} pagination did not terminate"
        )))
    }

    fn list_graph_values(&self, context: &str, path: &str) -> Result<Vec<Value>, SourceError> {
        let mut items = Vec::new();
        let mut current = self.graph_url(path);
        for _ in 0..MAX_PAGES {
            let value = self.http.get_json(context, &current)?;
            let page: GraphDeltaPage = serde_json::from_value(value)
                .map_err(|error| SourceError::Protocol(format!("{context} JSON: {error}")))?;
            items.extend(page.value);
            if let Some(next) = page.next_link.filter(|link| !link.is_empty()) {
                current = resolve_url(self.endpoint.graph_base(), &next);
                continue;
            }
            return Ok(items);
        }
        Err(SourceError::Protocol(format!(
            "{context} pagination did not terminate"
        )))
    }

    fn sync_exchange(
        &self,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        self.sync_exchange_calendars(state, plan, now_ms)?;
        self.sync_exchange_contacts(state, plan, now_ms)?;
        Ok(())
    }

    fn sync_exchange_calendars(
        &self,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let mut calendars = self.list_graph_values("Exchange calendars", "me/calendars")?;
        sort_by_id(&mut calendars);
        plan.write_json("exchange/calendars.json", &calendars)?;
        for calendar in &calendars {
            let Some(calendar_id) = calendar
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
            else {
                continue;
            };
            let calendar_component = sanitize_component(calendar_id);
            let cursor_key = m365_cursor_key(&format!("exchange-calendar:{calendar_id}"));
            let saved = state.extra_cursors.get(&cursor_key).cloned();
            let initial = saved.is_none();
            let url = saved.unwrap_or_else(|| {
                self.graph_url(&format!(
                    "me/calendars/{}/events/delta",
                    oauth::url_encode(calendar_id)
                ))
            });
            let (events, delta_link) = self.fetch_graph_delta("Exchange calendar delta", &url)?;
            let mut seen = BTreeSet::new();
            for event in &events {
                let Some(id) = event
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|id| !id.is_empty())
                else {
                    continue;
                };
                let key = format!("exchange-event:{calendar_id}:{id}");
                let ics_path = format!(
                    "exchange/calendar/{calendar_component}/{}.ics",
                    sanitize_component(id)
                );
                let metadata_path = format!(
                    "exchange/calendar/{calendar_component}/{}.json",
                    sanitize_component(id)
                );
                let removed = is_removed(event)
                    || event.get("isCancelled").and_then(Value::as_bool) == Some(true);
                if removed {
                    super::enterprise::remove_tracked(
                        state,
                        plan,
                        "exchange",
                        &key,
                        id,
                        &ics_path,
                        std::slice::from_ref(&metadata_path),
                        now_ms,
                    )?;
                    continue;
                }
                let ics = outlook_event_ics(event);
                super::enterprise::store_unchanged_aware(
                    state,
                    plan,
                    "exchange",
                    &key,
                    id,
                    &ics_path,
                    ics.as_bytes(),
                    event
                        .get("lastModifiedDateTime")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    now_ms,
                )?;
                plan.write_json(
                    &metadata_path,
                    &serde_json::json!({
                        "calendar_id": calendar_id,
                        "stored_ics_path": ics_path,
                        "event": event,
                    }),
                )?;
                seen.insert(key);
            }
            if initial {
                let prefix = format!("exchange-event:{calendar_id}:");
                super::enterprise::prune_prefix(state, plan, "exchange", &prefix, &seen, now_ms)?;
            }
            state.extra_cursors.insert(cursor_key, delta_link);
        }
        Ok(())
    }

    fn sync_exchange_contacts(
        &self,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let cursor_key = m365_cursor_key("exchange-contacts");
        let saved = state.extra_cursors.get(&cursor_key).cloned();
        let initial = saved.is_none();
        let url = saved.unwrap_or_else(|| self.graph_url("me/contacts/delta"));
        let (contacts, delta_link) = self.fetch_graph_delta("Exchange contacts delta", &url)?;
        let mut seen = BTreeSet::new();
        for contact in &contacts {
            let Some(id) = contact
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
            else {
                continue;
            };
            let key = format!("exchange-contact:{id}");
            let json_path = format!("exchange/contacts/{}.json", sanitize_component(id));
            let vcf_path = format!("exchange/contacts/{}.vcf", sanitize_component(id));
            if is_removed(contact) {
                super::enterprise::remove_tracked(
                    state,
                    plan,
                    "exchange",
                    &key,
                    id,
                    &json_path,
                    std::slice::from_ref(&vcf_path),
                    now_ms,
                )?;
                let vcf_key = format!("exchange-contact-vcf:{id}");
                if let Some(item) = state.items.remove(&vcf_key) {
                    state.delete_path(plan, "exchange", id, &item.path, now_ms)?;
                }
                continue;
            }
            let etag = contact
                .get("lastModifiedDateTime")
                .and_then(Value::as_str)
                .map(str::to_string);
            super::enterprise::store_json_unchanged_aware(
                state,
                plan,
                "exchange",
                &key,
                id,
                &json_path,
                contact,
                etag.clone(),
                now_ms,
            )?;
            let vcf = outlook_contact_vcf(contact);
            super::enterprise::store_unchanged_aware(
                state,
                plan,
                "exchange",
                &format!("exchange-contact-vcf:{id}"),
                id,
                &vcf_path,
                vcf.as_bytes(),
                etag,
                now_ms,
            )?;
            seen.insert(key);
            seen.insert(format!("exchange-contact-vcf:{id}"));
        }
        if initial {
            super::enterprise::prune_prefix(
                state,
                plan,
                "exchange",
                "exchange-contact:",
                &seen,
                now_ms,
            )?;
        }
        state.extra_cursors.insert(cursor_key, delta_link);
        Ok(())
    }

    fn sync_sharepoint(
        &self,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let mut sites = self.list_graph_values(
            "SharePoint sites",
            "sites?$select=id,name,displayName,webUrl",
        )?;
        sort_by_id(&mut sites);
        plan.write_json("sharepoint/sites.json", &sites)?;
        for site in &sites {
            let Some(site_id) = site
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
            else {
                continue;
            };
            let site_component = sanitize_component(site_id);
            let mut drives = self.list_graph_values(
                "SharePoint drives",
                &format!("sites/{}/drives", oauth::url_encode(site_id)),
            )?;
            sort_by_id(&mut drives);
            plan.write_json(
                &format!("sharepoint/sites/{site_component}/drives.json"),
                &drives,
            )?;
            for drive in &drives {
                let Some(drive_id) = drive
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|id| !id.is_empty())
                else {
                    continue;
                };
                self.sync_graph_drive_delta(
                    state,
                    plan,
                    now_ms,
                    &format!(
                        "sharepoint/{site_component}/{}",
                        sanitize_component(drive_id)
                    ),
                    "sharepoint",
                    &format!("sharepoint:{drive_id}:"),
                    &format!("microsoft-365:sharepoint-drive:{drive_id}"),
                    "SharePoint drive delta",
                    &format!("drives/{}/root/delta", oauth::url_encode(drive_id)),
                    &format!("drives/{}/items", oauth::url_encode(drive_id)),
                    "_limnium/sharepoint",
                    &serde_json::json!({"site_id": site_id, "drive_id": drive_id}),
                )?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn sync_graph_drive_delta(
        &self,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
        mirror_prefix: &str,
        service: &str,
        key_prefix: &str,
        cursor_key: &str,
        context: &str,
        delta_path: &str,
        items_path: &str,
        metadata_dir: &str,
        extra: &Value,
    ) -> Result<(), SourceError> {
        let saved = state.extra_cursors.get(cursor_key).cloned();
        let initial = saved.is_none();
        let url = saved.unwrap_or_else(|| self.graph_url(delta_path));
        let (items, delta_link) = self.fetch_graph_delta(context, &url)?;
        let mut seen = BTreeSet::new();
        for item in &items {
            let Some(id) = item
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
            else {
                continue;
            };
            let key = format!("{key_prefix}{id}");
            let metadata_path = format!("{metadata_dir}/{}.json", sanitize_component(id));
            let fallback = format!("{mirror_prefix}/{}", sanitize_component(id));
            if is_removed(item) {
                super::enterprise::remove_tracked(
                    state,
                    plan,
                    service,
                    &key,
                    id,
                    &fallback,
                    std::slice::from_ref(&metadata_path),
                    now_ms,
                )?;
                continue;
            }
            if item.get("folder").is_some() {
                continue;
            }
            let name = item.get("name").and_then(Value::as_str).unwrap_or("");
            let parent = item
                .get("parentReference")
                .and_then(|parent| parent.get("path"))
                .and_then(Value::as_str);
            let rel = onedrive_relative_path(parent, name).or_else(|| sanitize_relative_path(name));
            let Some(rel) = rel else {
                continue;
            };
            let path = format!("{mirror_prefix}/{rel}");
            let content_url =
                self.graph_url(&format!("{items_path}/{}/content", oauth::url_encode(id)));
            let bytes = self.http.get_bytes_following_redirect(
                &format!("{service} download"),
                &content_url,
                self.endpoint.graph_base(),
            )?;
            super::enterprise::store_unchanged_aware(
                state,
                plan,
                service,
                &key,
                id,
                &path,
                &bytes,
                item.get("lastModifiedDateTime")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                now_ms,
            )?;
            let mut metadata = extra.clone();
            if let Some(object) = metadata.as_object_mut() {
                object.insert("stored_path".to_string(), Value::String(path.clone()));
                object.insert("item".to_string(), item.clone());
            }
            plan.write_json(&metadata_path, &metadata)?;
            seen.insert(key);
        }
        if initial {
            super::enterprise::prune_prefix(state, plan, service, key_prefix, &seen, now_ms)?;
        }
        state
            .extra_cursors
            .insert(cursor_key.to_string(), delta_link);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn sync_teams(
        &self,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let mut teams = self.list_graph_values("Teams", "teams")?;
        sort_by_id(&mut teams);
        plan.write_json("teams/teams.json", &teams)?;
        for team in &teams {
            let Some(team_id) = team
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
            else {
                continue;
            };
            let team_component = sanitize_component(team_id);
            let mut channels = self.list_graph_values(
                "Teams channels",
                &format!("teams/{}/channels", oauth::url_encode(team_id)),
            )?;
            sort_by_id(&mut channels);
            plan.write_json(&format!("teams/{team_component}/channels.json"), &channels)?;
            for channel in &channels {
                let Some(channel_id) = channel
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|id| !id.is_empty())
                else {
                    continue;
                };
                let channel_component = sanitize_component(channel_id);
                let cursor_key = m365_cursor_key(&format!("teams-messages:{team_id}:{channel_id}"));
                let saved = state.extra_cursors.get(&cursor_key).cloned();
                let initial = saved.is_none();
                let url = saved.unwrap_or_else(|| {
                    self.graph_url(&format!(
                        "teams/{}/channels/{}/messages/delta",
                        oauth::url_encode(team_id),
                        oauth::url_encode(channel_id)
                    ))
                });
                let (messages, delta_link) =
                    self.fetch_graph_delta(&format!("Teams messages ({channel_id})"), &url)?;
                let key_prefix = format!("teams-message:{team_id}:{channel_id}:");
                let mut seen = BTreeSet::new();
                for message in &messages {
                    let Some(id) = message
                        .get("id")
                        .and_then(Value::as_str)
                        .filter(|id| !id.is_empty())
                    else {
                        continue;
                    };
                    let key = format!("{key_prefix}{id}");
                    let path = format!(
                        "teams/{team_component}/{channel_component}/messages/{}.json",
                        sanitize_component(id)
                    );
                    if is_removed(message) {
                        super::enterprise::remove_tracked(
                            state,
                            plan,
                            "teams",
                            &key,
                            id,
                            &path,
                            &[],
                            now_ms,
                        )?;
                        continue;
                    }
                    super::enterprise::store_json_unchanged_aware(
                        state,
                        plan,
                        "teams",
                        &key,
                        id,
                        &path,
                        message,
                        message
                            .get("lastModifiedDateTime")
                            .or_else(|| message.get("createdDateTime"))
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        now_ms,
                    )?;
                    seen.insert(key);
                }
                if initial {
                    super::enterprise::prune_prefix(
                        state,
                        plan,
                        "teams",
                        &key_prefix,
                        &seen,
                        now_ms,
                    )?;
                }
                state.extra_cursors.insert(cursor_key, delta_link);

                // Channel files live in a backing document library.
                let files_url = self.graph_url(&format!(
                    "teams/{}/channels/{}/filesFolder",
                    oauth::url_encode(team_id),
                    oauth::url_encode(channel_id)
                ));
                match self.http.get_json("Teams filesFolder", &files_url) {
                    Ok(folder) => {
                        let folder_id = folder
                            .get("id")
                            .and_then(Value::as_str)
                            .filter(|id| !id.is_empty());
                        let drive_id = folder
                            .get("parentReference")
                            .and_then(|parent| parent.get("driveId"))
                            .and_then(Value::as_str)
                            .filter(|id| !id.is_empty());
                        if let (Some(folder_id), Some(drive_id)) = (folder_id, drive_id) {
                            self.sync_graph_drive_delta(
                                state,
                                plan,
                                now_ms,
                                &format!("teams/{team_component}/{channel_component}/files"),
                                "teams",
                                &format!("teams-file:{team_id}:{channel_id}:"),
                                &m365_cursor_key(&format!("teams-files:{team_id}:{channel_id}")),
                                "Teams channel files delta",
                                &format!(
                                    "drives/{}/items/{}/delta",
                                    oauth::url_encode(drive_id),
                                    oauth::url_encode(folder_id)
                                ),
                                &format!("drives/{}/items", oauth::url_encode(drive_id)),
                                &format!(
                                    "_limnium/teams/{team_component}/{channel_component}/files"
                                ),
                                &serde_json::json!({
                                    "team_id": team_id,
                                    "channel_id": channel_id,
                                    "drive_id": drive_id,
                                }),
                            )?;
                        }
                    }
                    Err(SourceError::NotFound(_)) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(())
    }

    fn sync_entra(
        &self,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let cursor_key = m365_cursor_key("entra-groups");
        let saved = state.extra_cursors.get(&cursor_key).cloned();
        let initial = saved.is_none();
        let url = saved.unwrap_or_else(|| self.graph_url("groups/delta"));
        let (groups, delta_link) = self.fetch_graph_delta("Entra groups delta", &url)?;
        let mut seen = BTreeSet::new();
        for group in &groups {
            let Some(id) = group
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
            else {
                continue;
            };
            let key = format!("entra-group:{id}");
            let path = format!("entra/groups/{}.json", sanitize_component(id));
            if is_removed(group) {
                super::enterprise::remove_tracked(
                    state,
                    plan,
                    "entra",
                    &key,
                    id,
                    &path,
                    &[],
                    now_ms,
                )?;
                continue;
            }
            super::enterprise::store_json_unchanged_aware(
                state,
                plan,
                "entra",
                &key,
                id,
                &path,
                group,
                group
                    .get("lastModifiedDateTime")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                now_ms,
            )?;
            seen.insert(key);
        }
        if initial {
            super::enterprise::prune_prefix(state, plan, "entra", "entra-group:", &seen, now_ms)?;
        }
        state.extra_cursors.insert(cursor_key, delta_link);

        let mut teams = self.list_graph_values("Entra teams", "teams")?;
        sort_by_id(&mut teams);
        plan.write_json("entra/teams.json", &teams)?;
        let mut organization = self.list_graph_values("Entra organization", "organization")?;
        sort_by_id(&mut organization);
        plan.write_json("entra/organization.json", &organization)?;
        let mut roles = self.list_graph_values("Entra directory roles", "directoryRoles")?;
        sort_by_id(&mut roles);
        plan.write_json("entra/directory_roles.json", &roles)?;
        Ok(())
    }
}
