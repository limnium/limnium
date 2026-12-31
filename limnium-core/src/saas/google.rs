//! Google Workspace backup source (#219): Drive `changes.list` deltas,
//! Gmail messages (`.eml` + metadata) and labels, and Google Calendar
//! events (`.ics` + metadata).
//!
//! All requests are read-only over [`OAuthHttp`] (OAuth token refresh
//! with `file:PATH` or `keychain:SERVICE/ACCOUNT` references, bounded
//! retry with `Retry-After`/quota backoff). Cursors are resumable per
//! service: Drive `startPageToken`/`newStartPageToken`, Gmail
//! `historyId`, and Calendar `nextSyncToken` per calendar.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::http::{join_url, OAuthHttp};
use super::{
    base64url_decode, sanitize_component, MirrorPlan, SourceEndpoint, SourceError, SourceItemState,
    SourceState, DEFAULT_GOOGLE_TOKEN_URL,
};
use crate::credentials::KeychainBackend;
use crate::oauth;

const DRIVE_FOLDER_MIME: &str = "application/vnd.google-apps.folder";
const DRIVE_SHORTCUT_MIME: &str = "application/vnd.google-apps.shortcut";
const GOOGLE_DOC_MIME: &str = "application/vnd.google-apps.document";
const GOOGLE_SHEET_MIME: &str = "application/vnd.google-apps.spreadsheet";
const GOOGLE_SLIDES_MIME: &str = "application/vnd.google-apps.presentation";
const GOOGLE_DRAWING_MIME: &str = "application/vnd.google-apps.drawing";
const DOCX_MIME: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
const XLSX_MIME: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
const PPTX_MIME: &str = "application/vnd.openxmlformats-officedocument.presentationml.presentation";
const MAX_PAGES: usize = 10_000;

/// Sync the configured Google Workspace services; returns the count of
/// rate-limit / retryable-status retries consumed.
pub(crate) fn sync(
    endpoint: &SourceEndpoint,
    services: &[String],
    backend: Arc<dyn KeychainBackend>,
    state: &mut SourceState,
    plan: &mut MirrorPlan,
    now_ms: u64,
) -> Result<u64, SourceError> {
    let client = GoogleClient::new(endpoint, backend)?;
    for service in services {
        match service.as_str() {
            "drive" => client.sync_drive(state, plan, now_ms)?,
            "gmail" => client.sync_gmail(state, plan, now_ms)?,
            "calendar" => client.sync_calendar(state, plan, now_ms)?,
            "contacts" => client.sync_contacts(state, plan, now_ms)?,
            "chat" => client.sync_chat(state, plan, now_ms)?,
            "admin" => client.sync_admin(plan)?,
            other => {
                return Err(SourceError::Config(format!(
                    "unsupported Google Workspace service `{other}`"
                )));
            }
        }
    }
    Ok(client.retries())
}

pub(crate) struct GoogleClient {
    endpoint: SourceEndpoint,
    http: OAuthHttp,
}

impl GoogleClient {
    pub fn new(
        endpoint: &SourceEndpoint,
        backend: Arc<dyn KeychainBackend>,
    ) -> Result<Self, SourceError> {
        let http = OAuthHttp::new(endpoint, backend, DEFAULT_GOOGLE_TOKEN_URL)?;
        Ok(Self {
            endpoint: endpoint.clone(),
            http,
        })
    }

    fn retries(&self) -> u64 {
        self.http.retries()
    }

    // -----------------------------------------------------------------
    // Drive: changes.list deltas
    // -----------------------------------------------------------------

    fn drive_start_page_token(&self) -> Result<String, SourceError> {
        let url = join_url(self.endpoint.drive_base(), "changes/startPageToken");
        let value = self.http.get_json("Google Drive startPageToken", &url)?;
        value
            .get("startPageToken")
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
            .map(str::to_string)
            .ok_or_else(|| {
                SourceError::Protocol(
                    "Google Drive startPageToken response missing startPageToken".to_string(),
                )
            })
    }

    fn drive_list_files(&self) -> Result<Vec<DriveFile>, SourceError> {
        let fields = "nextPageToken,files(id,name,mimeType,size,modifiedTime)";
        let mut files = Vec::new();
        let mut page_token: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut url = format!(
                "{}?q={}&pageSize=1000&fields={}",
                join_url(self.endpoint.drive_base(), "files"),
                oauth::url_encode("trashed = false"),
                oauth::url_encode(fields),
            );
            if let Some(token) = &page_token {
                let _ = write!(url, "&pageToken={}", oauth::url_encode(token));
            }
            let value = self.http.get_json("Google Drive files.list", &url)?;
            if let Some(items) = value.get("files").and_then(Value::as_array) {
                for item in items {
                    if let Ok(file) = serde_json::from_value::<DriveFile>(item.clone()) {
                        if !file.id.is_empty() {
                            files.push(file);
                        }
                    }
                }
            }
            page_token = value
                .get("nextPageToken")
                .and_then(Value::as_str)
                .filter(|token| !token.is_empty())
                .map(str::to_string);
            if page_token.is_none() {
                return Ok(files);
            }
        }
        Err(SourceError::Protocol(
            "Google Drive files.list pagination did not terminate".to_string(),
        ))
    }

    fn drive_changes(&self, page_token: &str) -> Result<(Vec<DriveChange>, String), SourceError> {
        let fields = "nextPageToken,newStartPageToken,\
            changes(changeType,fileId,removed,file(id,name,mimeType,size,modifiedTime))";
        let mut changes = Vec::new();
        let mut token = page_token.to_string();
        for _ in 0..MAX_PAGES {
            let url = format!(
                "{}?pageToken={}&pageSize=100&includeRemoved=true&fields={}",
                join_url(self.endpoint.drive_base(), "changes"),
                oauth::url_encode(&token),
                oauth::url_encode(fields),
            );
            let value = self.http.get_json("Google Drive changes.list", &url)?;
            if let Some(items) = value.get("changes").and_then(Value::as_array) {
                for item in items {
                    if let Ok(change) = serde_json::from_value::<DriveChange>(item.clone()) {
                        if !change.file_id.is_empty() {
                            changes.push(change);
                        }
                    }
                }
            }
            if let Some(next) = value
                .get("nextPageToken")
                .and_then(Value::as_str)
                .filter(|next| !next.is_empty())
            {
                token = next.to_string();
                continue;
            }
            let new_start = value
                .get("newStartPageToken")
                .and_then(Value::as_str)
                .filter(|next| !next.is_empty())
                .map(str::to_string)
                .unwrap_or(token);
            // Stable sort preserves API order for repeated changes to the
            // same file while making cross-file processing deterministic.
            changes.sort_by(|a, b| a.file_id.cmp(&b.file_id));
            return Ok((changes, new_start));
        }
        Err(SourceError::Protocol(
            "Google Drive changes.list pagination did not terminate".to_string(),
        ))
    }

    fn drive_shared_drives(&self, plan: &mut MirrorPlan) -> Result<(), SourceError> {
        let fields = "nextPageToken,drives(id,name,createdTime)";
        let mut drives = Vec::new();
        let mut page_token: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut url = format!(
                "{}?pageSize=100&fields={}",
                join_url(self.endpoint.drive_base(), "drives"),
                oauth::url_encode(fields),
            );
            if let Some(token) = &page_token {
                let _ = write!(url, "&pageToken={}", oauth::url_encode(token));
            }
            let value = self.http.get_json("Google Drive drives.list", &url)?;
            if let Some(items) = value.get("drives").and_then(Value::as_array) {
                drives.extend(items.iter().cloned());
            }
            page_token = value
                .get("nextPageToken")
                .and_then(Value::as_str)
                .filter(|token| !token.is_empty())
                .map(str::to_string);
            if page_token.is_none() {
                drives.sort_by(|a, b| {
                    a.get("id")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .cmp(b.get("id").and_then(Value::as_str).unwrap_or(""))
                });
                plan.write_json("_limnium/drive/shared_drives.json", &drives)?;
                return Ok(());
            }
        }
        Err(SourceError::Protocol(
            "Google Drive drives.list pagination did not terminate".to_string(),
        ))
    }

    fn sync_drive(
        &self,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        self.drive_shared_drives(plan)?;
        let Some(cursor) = state.drive_cursor.clone() else {
            // Fetch the start token before listing so changes that land
            // during the initial listing are picked up by the next delta.
            let start = self.drive_start_page_token()?;
            let mut files = self.drive_list_files()?;
            files.sort_by(|a, b| a.id.cmp(&b.id));
            let mut seen = BTreeSet::new();
            for file in &files {
                self.upsert_drive_file(file, state, plan, now_ms)?;
                if !is_drive_directory(file) {
                    seen.insert(format!("drive:{}", file.id));
                }
            }
            state.remove_stale_items(plan, "drive", "drive:", &seen, now_ms)?;
            state.drive_cursor = Some(start);
            return Ok(());
        };
        let (changes, new_cursor) = self.drive_changes(&cursor)?;
        for change in changes {
            let key = format!("drive:{}", change.file_id);
            if change.removed {
                let fallback = format!("drive/{}", sanitize_component(&change.file_id));
                state.remove_item(plan, &key, "drive", &change.file_id, &fallback, now_ms)?;
                let metadata_path = drive_metadata_path(&change.file_id);
                if plan.root().join(&metadata_path).exists() {
                    state.delete_path(plan, "drive", &change.file_id, &metadata_path, now_ms)?;
                }
            } else if let Some(file) = &change.file {
                if is_drive_directory(file) {
                    continue;
                }
                self.upsert_drive_file(file, state, plan, now_ms)?;
            }
        }
        state.drive_cursor = Some(new_cursor);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn upsert_drive_file(
        &self,
        file: &DriveFile,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        if is_drive_directory(file) {
            return Ok(());
        }
        let key = format!("drive:{}", file.id);
        let (bytes, display_name) =
            if let Some((export_mime, extension)) = export_target(&file.mime_type) {
                let base_name = sanitize_component(&file.name);
                let name = if base_name.to_ascii_lowercase().ends_with(extension) {
                    base_name
                } else {
                    format!("{base_name}{extension}")
                };
                let url = format!(
                    "{}/files/{}/export?mimeType={}",
                    self.endpoint.drive_base(),
                    oauth::url_encode(&file.id),
                    oauth::url_encode(export_mime),
                );
                let bytes = self.http.get_bytes("Google Drive export", &url)?;
                (bytes, name)
            } else {
                let url = format!(
                    "{}/files/{}?alt=media",
                    self.endpoint.drive_base(),
                    oauth::url_encode(&file.id),
                );
                let bytes = self.http.get_bytes("Google Drive download", &url)?;
                (bytes, sanitize_component(&file.name))
            };

        let path = allocate_drive_path(state, &key, &file.id, &display_name);
        if let Some(existing) = state.items.get(&key).cloned() {
            if existing.path != path {
                state.delete_path(plan, "drive", &file.id, &existing.path, now_ms)?;
            }
        }
        plan.write(&path, &bytes)?;
        self.drive_write_metadata(file, &path, plan)?;
        state.items.insert(
            key,
            SourceItemState {
                path,
                size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                etag: file.modified_time.clone(),
            },
        );
        Ok(())
    }

    fn drive_write_metadata(
        &self,
        file: &DriveFile,
        stored_path: &str,
        plan: &mut MirrorPlan,
    ) -> Result<(), SourceError> {
        let permissions_url = format!(
            "{}?fields=permissions(id,type,role,emailAddress,domain)",
            join_url(
                self.endpoint.drive_base(),
                &format!("files/{}/permissions", oauth::url_encode(&file.id)),
            ),
        );
        let permissions = self
            .http
            .get_json("Google Drive permissions", &permissions_url)?;
        let revisions_url = format!(
            "{}?fields=revisions(id,modifiedTime,size,lastModifyingUser)",
            join_url(
                self.endpoint.drive_base(),
                &format!("files/{}/revisions", oauth::url_encode(&file.id)),
            ),
        );
        let revisions = self
            .http
            .get_json("Google Drive revisions", &revisions_url)?;
        let metadata_path = drive_metadata_path(&file.id);
        plan.write_json(
            &metadata_path,
            &serde_json::json!({
                "file_id": file.id,
                "stored_path": stored_path,
                "name": file.name,
                "mime_type": file.mime_type,
                "drive_id": file.drive_id,
                "permissions": permissions.get("permissions").cloned().unwrap_or(Value::Null),
                "revisions": revisions.get("revisions").cloned().unwrap_or(Value::Null),
            }),
        )?;
        Ok(())
    }

    // -----------------------------------------------------------------
    // Gmail: messages (.eml + metadata) and labels
    // -----------------------------------------------------------------

    fn gmail_profile(&self) -> Result<GmailProfile, SourceError> {
        let url = join_url(self.endpoint.gmail_base(), "users/me/profile");
        let value = self.http.get_json("Gmail profile", &url)?;
        let profile: GmailProfile = serde_json::from_value(value)
            .map_err(|error| SourceError::Protocol(format!("Gmail profile JSON: {error}")))?;
        if profile.history_id.is_empty() {
            return Err(SourceError::Protocol(
                "Gmail profile missing historyId".to_string(),
            ));
        }
        Ok(profile)
    }

    fn gmail_labels(&self) -> Result<(Vec<Value>, BTreeMap<String, String>), SourceError> {
        let url = join_url(self.endpoint.gmail_base(), "users/me/labels");
        let value = self.http.get_json("Gmail labels", &url)?;
        let mut labels: Vec<Value> = value
            .get("labels")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        labels.sort_by(|a, b| {
            let key = |value: &Value| {
                value
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string()
            };
            key(a).cmp(&key(b))
        });
        let mut names = BTreeMap::new();
        for label in &labels {
            if let (Some(id), Some(name)) = (
                label.get("id").and_then(Value::as_str),
                label.get("name").and_then(Value::as_str),
            ) {
                names.insert(id.to_string(), name.to_string());
            }
        }
        Ok((labels, names))
    }

    fn gmail_list_message_ids(&self) -> Result<Vec<String>, SourceError> {
        let mut ids = Vec::new();
        let mut page_token: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut url = format!(
                "{}?maxResults=500",
                join_url(self.endpoint.gmail_base(), "users/me/messages")
            );
            if let Some(token) = &page_token {
                let _ = write!(url, "&pageToken={}", oauth::url_encode(token));
            }
            let value = self.http.get_json("Gmail messages.list", &url)?;
            if let Some(messages) = value.get("messages").and_then(Value::as_array) {
                for message in messages {
                    if let Some(id) = message.get("id").and_then(Value::as_str) {
                        if !id.is_empty() {
                            ids.push(id.to_string());
                        }
                    }
                }
            }
            page_token = value
                .get("nextPageToken")
                .and_then(Value::as_str)
                .filter(|token| !token.is_empty())
                .map(str::to_string);
            if page_token.is_none() {
                ids.sort();
                ids.dedup();
                return Ok(ids);
            }
        }
        Err(SourceError::Protocol(
            "Gmail messages.list pagination did not terminate".to_string(),
        ))
    }

    fn gmail_history(
        &self,
        start_history_id: &str,
    ) -> Result<(BTreeSet<String>, BTreeSet<String>, String), SourceError> {
        let mut added = BTreeSet::new();
        let mut deleted = BTreeSet::new();
        let mut history_id = start_history_id.to_string();
        let mut page_token: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut url = format!(
                "{}?startHistoryId={}&historyTypes=messageAdded&historyTypes=messageDeleted",
                join_url(self.endpoint.gmail_base(), "users/me/history"),
                oauth::url_encode(start_history_id),
            );
            if let Some(token) = &page_token {
                let _ = write!(url, "&pageToken={}", oauth::url_encode(token));
            }
            let value = self.http.get_json("Gmail history.list", &url)?;
            let page: GmailHistoryResponse = serde_json::from_value(value)
                .map_err(|error| SourceError::Protocol(format!("Gmail history JSON: {error}")))?;
            for entry in &page.history {
                for added_message in &entry.messages_added {
                    added.insert(added_message.message.id.clone());
                }
                for deleted_message in &entry.messages_deleted {
                    deleted.insert(deleted_message.message.id.clone());
                }
            }
            if !page.history_id.is_empty() {
                history_id = page.history_id;
            }
            page_token = page.next_page_token.filter(|token| !token.is_empty());
            if page_token.is_none() {
                return Ok((added, deleted, history_id));
            }
        }
        Err(SourceError::Protocol(
            "Gmail history.list pagination did not terminate".to_string(),
        ))
    }

    fn gmail_fetch_message(&self, id: &str) -> Result<GmailRawMessage, SourceError> {
        let url = format!(
            "{}/users/me/messages/{}?format=raw",
            self.endpoint.gmail_base(),
            oauth::url_encode(id),
        );
        let value = self.http.get_json("Gmail messages.get", &url)?;
        serde_json::from_value(value)
            .map_err(|error| SourceError::Protocol(format!("Gmail message JSON: {error}")))
    }

    fn gmail_fetch_full(&self, id: &str) -> Result<Value, SourceError> {
        let url = format!(
            "{}/users/me/messages/{}?format=full",
            self.endpoint.gmail_base(),
            oauth::url_encode(id),
        );
        self.http.get_json("Gmail messages.get full", &url)
    }

    fn gmail_thread(&self, thread_id: &str, plan: &mut MirrorPlan) -> Result<(), SourceError> {
        if thread_id.is_empty() {
            return Ok(());
        }
        let url = format!(
            "{}/users/me/threads/{}?format=metadata",
            self.endpoint.gmail_base(),
            oauth::url_encode(thread_id),
        );
        let value = self.http.get_json("Gmail threads.get", &url)?;
        plan.write_json(
            &format!("gmail/threads/{}.json", sanitize_component(thread_id)),
            &value,
        )?;
        Ok(())
    }

    fn gmail_attachment(
        &self,
        message_id: &str,
        attachment: &GmailAttachmentMetadata,
    ) -> Result<Vec<u8>, SourceError> {
        let url = format!(
            "{}/users/me/messages/{}/attachments/{}",
            self.endpoint.gmail_base(),
            oauth::url_encode(message_id),
            oauth::url_encode(&attachment.attachment_id),
        );
        let value = self.http.get_json("Gmail attachments.get", &url)?;
        let data = value
            .get("data")
            .and_then(Value::as_str)
            .filter(|data| !data.is_empty())
            .ok_or_else(|| {
                SourceError::Protocol(format!(
                    "Gmail attachment `{}` has no data payload",
                    attachment.attachment_id
                ))
            })?;
        base64url_decode(data).ok_or_else(|| {
            SourceError::Protocol(format!(
                "Gmail attachment `{}` data is not base64url",
                attachment.attachment_id
            ))
        })
    }

    #[allow(clippy::too_many_lines)]
    fn gmail_store_message(
        &self,
        id: &str,
        labels: &BTreeMap<String, String>,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<Vec<String>, SourceError> {
        let message = match self.gmail_fetch_message(id) {
            Ok(message) => message,
            Err(SourceError::NotFound(_)) => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let raw = message
            .raw
            .as_deref()
            .filter(|raw| !raw.is_empty())
            .ok_or_else(|| {
                SourceError::Protocol(format!("Gmail message `{id}` has no raw payload"))
            })?;
        let bytes = base64url_decode(raw).ok_or_else(|| {
            SourceError::Protocol(format!("Gmail message `{id}` raw payload is not base64url"))
        })?;
        let component = sanitize_component(id);
        let eml_path = format!("gmail/{component}.eml");
        let metadata_path = format!("gmail/messages/{component}.json");
        let mut label_ids = message.label_ids.clone();
        label_ids.sort();
        let mut resolved_labels: Vec<String> = label_ids
            .iter()
            .map(|label| labels.get(label).cloned().unwrap_or_else(|| label.clone()))
            .collect();
        resolved_labels.sort();
        let full = self.gmail_fetch_full(id).unwrap_or(Value::Null);
        let mut attachment_parts = Vec::new();
        collect_gmail_attachments(
            full.get("payload").unwrap_or(&Value::Null),
            &mut attachment_parts,
        );
        attachment_parts.sort_by(|a, b| a.attachment_id.cmp(&b.attachment_id));
        let mut attachments = Vec::new();
        let mut seen_keys = BTreeSet::new();
        let mut keys = vec![format!("gmail:{id}")];
        seen_keys.insert(format!("gmail:{id}"));
        for mut attachment in attachment_parts {
            let filename = if attachment.filename.is_empty() {
                attachment.attachment_id.clone()
            } else {
                attachment.filename.clone()
            };
            let stored_path = format!(
                "gmail/attachments/{}/{}",
                component,
                sanitize_component(&filename)
            );
            let data = match self.gmail_attachment(id, &attachment) {
                Ok(data) => data,
                Err(SourceError::NotFound(_)) => continue,
                Err(error) => return Err(error),
            };
            attachment.stored_path.clone_from(&stored_path);
            attachment.size = u64::try_from(data.len()).unwrap_or(attachment.size);
            let att_key = format!("gmail:{id}:attachment:{}", attachment.attachment_id);
            plan.write(&stored_path, &data)?;
            state.items.insert(
                att_key.clone(),
                SourceItemState {
                    path: stored_path.clone(),
                    size: attachment.size,
                    etag: Some(attachment.attachment_id.clone()),
                },
            );
            seen_keys.insert(att_key.clone());
            keys.push(att_key);
            attachments.push(attachment);
        }
        // Attachment deletions are detected when a message is re-read.
        let prefix = format!("gmail:{id}:attachment:");
        let obsolete: Vec<String> = state
            .items
            .keys()
            .filter(|key| key.starts_with(&prefix) && !seen_keys.contains(*key))
            .cloned()
            .collect();
        for key in obsolete {
            if let Some(item) = state.items.remove(&key) {
                let att_id = key.rsplit(':').next().unwrap_or(&key).to_string();
                state.delete_path(plan, "gmail", &att_id, &item.path, now_ms)?;
            }
        }
        plan.write(&eml_path, &bytes)?;
        plan.write_json(
            &metadata_path,
            &GmailMessageMetadata {
                id: message.id.clone().unwrap_or_else(|| id.to_string()),
                thread_id: message.thread_id.clone(),
                label_ids,
                labels: resolved_labels,
                internal_date: message.internal_date.clone(),
                snippet: message.snippet.clone(),
                history_id: message.history_id.clone(),
                stored_path: eml_path.clone(),
                attachments,
            },
        )?;
        self.gmail_thread(&message.thread_id, plan)?;
        state.items.insert(
            format!("gmail:{id}"),
            SourceItemState {
                path: eml_path,
                size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                etag: message.history_id.clone(),
            },
        );
        Ok(keys)
    }

    #[allow(clippy::too_many_lines)]
    fn sync_gmail(
        &self,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let (labels_json, label_names) = self.gmail_labels()?;
        plan.write_json("gmail/labels.json", &labels_json)?;

        let Some(cursor) = state.gmail_cursor.clone() else {
            let profile = self.gmail_profile()?;
            let ids = self.gmail_list_message_ids()?;
            let mut seen = BTreeSet::new();
            for id in &ids {
                for key in self.gmail_store_message(id, &label_names, state, plan, now_ms)? {
                    seen.insert(key);
                }
            }
            state.remove_stale_items(plan, "gmail", "gmail:", &seen, now_ms)?;
            state.gmail_cursor = Some(profile.history_id);
            return Ok(());
        };

        match self.gmail_history(&cursor) {
            Ok((added, deleted, history_id)) => {
                for id in &added {
                    self.gmail_store_message(id, &label_names, state, plan, now_ms)?;
                }
                for id in &deleted {
                    gmail_delete_message(id, state, plan, now_ms)?;
                }
                state.gmail_cursor = Some(history_id);
                Ok(())
            }
            Err(SourceError::NotFound(_) | SourceError::Status { code: 410, .. }) => {
                // History expired: fall back to a full resync and reset
                // the cursor from the newest profile historyId.
                let profile = self.gmail_profile()?;
                let ids = self.gmail_list_message_ids()?;
                let mut seen = BTreeSet::new();
                for id in &ids {
                    for key in self.gmail_store_message(id, &label_names, state, plan, now_ms)? {
                        seen.insert(key);
                    }
                }
                state.remove_stale_items(plan, "gmail", "gmail:", &seen, now_ms)?;
                state.gmail_cursor = Some(profile.history_id);
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    // -----------------------------------------------------------------
    // Calendar: events.list with syncToken, exported as .ics
    // -----------------------------------------------------------------

    fn calendar_list_events(
        &self,
        calendar_id: &str,
        sync_token: Option<&str>,
    ) -> Result<(Vec<IcsEvent>, String), SourceError> {
        let mut events = Vec::new();
        let mut page_token: Option<String> = None;
        let mut next_sync_token: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut url = format!(
                "{}/calendars/{}/events?maxResults=250&singleEvents=false",
                self.endpoint.calendar_base(),
                oauth::url_encode(calendar_id),
            );
            if let Some(token) = sync_token {
                let _ = write!(url, "&syncToken={}", oauth::url_encode(token));
            }
            if let Some(token) = &page_token {
                let _ = write!(url, "&pageToken={}", oauth::url_encode(token));
            }
            let value = self.http.get_json("Google Calendar events.list", &url)?;
            let page: CalendarEventsResponse = serde_json::from_value(value)
                .map_err(|error| SourceError::Protocol(format!("Calendar events JSON: {error}")))?;
            for event in page.items {
                if !event.id.is_empty() {
                    events.push(event);
                }
            }
            if let Some(token) = page.next_page_token.filter(|token| !token.is_empty()) {
                page_token = Some(token);
                continue;
            }
            next_sync_token = page.next_sync_token.filter(|token| !token.is_empty());
            break;
        }
        let next_sync_token = next_sync_token.ok_or_else(|| {
            SourceError::Protocol(format!(
                "Google Calendar `{calendar_id}` events.list missing nextSyncToken"
            ))
        })?;
        events.sort_by(|a, b| a.id.cmp(&b.id));
        Ok((events, next_sync_token))
    }

    #[allow(clippy::too_many_lines)]
    fn sync_calendar(
        &self,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        for calendar_id in self.endpoint.effective_calendars() {
            let key_prefix = format!("calendar:{calendar_id}:");
            if let Some(cursor) = state.calendar_cursors.get(&calendar_id).cloned() {
                match self.calendar_list_events(&calendar_id, Some(&cursor)) {
                    Ok((events, next_sync_token)) => {
                        for event in &events {
                            calendar_apply_event(&calendar_id, event, state, plan, now_ms)?;
                        }
                        state
                            .calendar_cursors
                            .insert(calendar_id.clone(), next_sync_token);
                        continue;
                    }
                    Err(SourceError::Status { code: 410, .. } | SourceError::NotFound(_)) => {
                        // Sync token invalid/expired: fall through to a
                        // full resync of this calendar.
                        state.calendar_cursors.remove(&calendar_id);
                    }
                    Err(error) => return Err(error),
                }
            }
            let (events, next_sync_token) = self.calendar_list_events(&calendar_id, None)?;
            let mut seen = BTreeSet::new();
            for event in &events {
                if event.status.as_deref() == Some("cancelled") {
                    continue;
                }
                calendar_apply_event(&calendar_id, event, state, plan, now_ms)?;
                seen.insert(format!("calendar:{calendar_id}:{}", event.id));
            }
            state.remove_stale_items(plan, "calendar", &key_prefix, &seen, now_ms)?;
            state
                .calendar_cursors
                .insert(calendar_id.clone(), next_sync_token);
        }
        Ok(())
    }

    // -----------------------------------------------------------------
    // Contacts (People API), Chat, and Admin directory metadata
    // -----------------------------------------------------------------

    #[allow(clippy::too_many_lines)]
    fn sync_contacts(
        &self,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let mut people = Vec::new();
        let mut page_token: Option<String> = None;
        let mut terminated = false;
        for _ in 0..MAX_PAGES {
            let mut url = format!(
                "{}?personFields=names,emailAddresses,phoneNumbers,organizations&pageSize=1000",
                join_url(self.endpoint.people_base(), "people/me/connections"),
            );
            if let Some(token) = &page_token {
                let _ = write!(url, "&pageToken={}", oauth::url_encode(token));
            }
            let value = self.http.get_json("Google Contacts connections", &url)?;
            if let Some(items) = value.get("connections").and_then(Value::as_array) {
                people.extend(items.iter().cloned());
            }
            page_token = value
                .get("nextPageToken")
                .and_then(Value::as_str)
                .filter(|token| !token.is_empty())
                .map(str::to_string);
            if page_token.is_none() {
                terminated = true;
                break;
            }
        }
        if !terminated {
            return Err(SourceError::Protocol(
                "Google Contacts pagination did not terminate".to_string(),
            ));
        }
        people.sort_by(|a, b| {
            a.get("resourceName")
                .and_then(Value::as_str)
                .unwrap_or("")
                .cmp(b.get("resourceName").and_then(Value::as_str).unwrap_or(""))
        });
        let mut seen = BTreeSet::new();
        for person in &people {
            let resource = person
                .get("resourceName")
                .and_then(Value::as_str)
                .unwrap_or("");
            let id = resource.strip_prefix("people/").unwrap_or(resource);
            if id.is_empty() {
                continue;
            }
            let key = format!("contacts:{id}");
            let json_path = format!("contacts/{}.json", sanitize_component(id));
            let vcf_path = format!("contacts/{}.vcf", sanitize_component(id));
            let etag = person
                .get("etag")
                .and_then(Value::as_str)
                .map(str::to_string);
            super::store_json_unchanged_aware(
                state,
                plan,
                "contacts",
                &key,
                id,
                &json_path,
                person,
                etag.clone(),
                now_ms,
            )?;
            let vcf = render_contact_vcf(person);
            super::store_unchanged_aware(
                state,
                plan,
                "contacts",
                &format!("contacts-vcf:{id}"),
                id,
                &vcf_path,
                vcf.as_bytes(),
                etag,
                now_ms,
            )?;
            seen.insert(key);
            seen.insert(format!("contacts-vcf:{id}"));
        }
        plan.write_json("contacts/contacts.json", &people)?;
        super::prune_prefix(state, plan, "contacts", "contacts:", &seen, now_ms)?;
        super::prune_prefix(state, plan, "contacts", "contacts-vcf:", &seen, now_ms)?;
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn sync_chat(
        &self,
        state: &mut SourceState,
        plan: &mut MirrorPlan,
        now_ms: u64,
    ) -> Result<(), SourceError> {
        let mut spaces = Vec::new();
        let mut page_token: Option<String> = None;
        let mut terminated = false;
        for _ in 0..MAX_PAGES {
            let mut url = format!(
                "{}?pageSize=1000",
                join_url(self.endpoint.chat_base(), "spaces"),
            );
            if let Some(token) = &page_token {
                let _ = write!(url, "&pageToken={}", oauth::url_encode(token));
            }
            let value = self.http.get_json("Google Chat spaces", &url)?;
            if let Some(items) = value.get("spaces").and_then(Value::as_array) {
                spaces.extend(items.iter().cloned());
            }
            page_token = value
                .get("nextPageToken")
                .and_then(Value::as_str)
                .filter(|token| !token.is_empty())
                .map(str::to_string);
            if page_token.is_none() {
                terminated = true;
                break;
            }
        }
        if !terminated {
            return Err(SourceError::Protocol(
                "Google Chat spaces pagination did not terminate".to_string(),
            ));
        }
        spaces.sort_by(|a, b| {
            a.get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .cmp(b.get("name").and_then(Value::as_str).unwrap_or(""))
        });
        plan.write_json("chat/spaces.json", &spaces)?;
        let mut listed_spaces = BTreeSet::new();
        for space in &spaces {
            let Some(name) = space
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty())
            else {
                continue;
            };
            listed_spaces.insert(name.to_string());
            let space_component = sanitize_component(name);
            let mut messages = Vec::new();
            let mut msg_token: Option<String> = None;
            let mut msg_terminated = false;
            for _ in 0..MAX_PAGES {
                let mut url = format!(
                    "{}?pageSize=1000",
                    join_url(self.endpoint.chat_base(), &format!("{name}/messages")),
                );
                if let Some(token) = &msg_token {
                    let _ = write!(url, "&pageToken={}", oauth::url_encode(token));
                }
                let value = self
                    .http
                    .get_json(&format!("Google Chat messages ({name})"), &url)?;
                if let Some(items) = value.get("messages").and_then(Value::as_array) {
                    messages.extend(items.iter().cloned());
                }
                msg_token = value
                    .get("nextPageToken")
                    .and_then(Value::as_str)
                    .filter(|token| !token.is_empty())
                    .map(str::to_string);
                if msg_token.is_none() {
                    msg_terminated = true;
                    break;
                }
            }
            if !msg_terminated {
                return Err(SourceError::Protocol(format!(
                    "Google Chat messages pagination did not terminate for `{name}`"
                )));
            }
            messages.sort_by(|a, b| {
                a.get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .cmp(b.get("name").and_then(Value::as_str).unwrap_or(""))
            });
            let mut seen = BTreeSet::new();
            for message in &messages {
                let Some(message_name) = message
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
                else {
                    continue;
                };
                let msg_id = message_name.rsplit('/').next().unwrap_or(message_name);
                let key = format!("chat:{name}:{msg_id}");
                let path = format!("chat/{space_component}/{}.json", sanitize_component(msg_id));
                super::store_json_unchanged_aware(
                    state,
                    plan,
                    "chat",
                    &key,
                    msg_id,
                    &path,
                    message,
                    message
                        .get("createTime")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    now_ms,
                )?;
                seen.insert(key);
            }
            super::prune_prefix(state, plan, "chat", &format!("chat:{name}:"), &seen, now_ms)?;
        }
        // Remove messages belonging to spaces that disappeared.
        let stale_spaces: Vec<String> = state
            .items
            .keys()
            .filter_map(|key| {
                key.strip_prefix("chat:")
                    .and_then(|rest| rest.rsplit_once(':'))
                    .map(|(space, _)| space.to_string())
            })
            .filter(|space| !listed_spaces.contains(space))
            .collect();
        for space in stale_spaces {
            let prefix = format!("chat:{space}:");
            let keys: Vec<String> = state
                .items
                .keys()
                .filter(|key| key.starts_with(&prefix))
                .cloned()
                .collect();
            for key in keys {
                if let Some(item) = state.items.remove(&key) {
                    let msg_id = key.rsplit(':').next().unwrap_or(&key).to_string();
                    state.delete_path(plan, "chat", &msg_id, &item.path, now_ms)?;
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn sync_admin(&self, plan: &mut MirrorPlan) -> Result<(), SourceError> {
        let mut users = Vec::new();
        let mut page_token: Option<String> = None;
        let mut terminated = false;
        for _ in 0..MAX_PAGES {
            let mut url = format!(
                "{}?customer=my_customer&maxResults=200",
                join_url(self.endpoint.admin_base(), "users"),
            );
            if let Some(token) = &page_token {
                let _ = write!(url, "&pageToken={}", oauth::url_encode(token));
            }
            let value = self.http.get_json("Google Admin users", &url)?;
            if let Some(items) = value.get("users").and_then(Value::as_array) {
                users.extend(items.iter().cloned());
            }
            page_token = value
                .get("nextPageToken")
                .and_then(Value::as_str)
                .filter(|token| !token.is_empty())
                .map(str::to_string);
            if page_token.is_none() {
                terminated = true;
                break;
            }
        }
        if !terminated {
            return Err(SourceError::Protocol(
                "Google Admin users pagination did not terminate".to_string(),
            ));
        }
        users.sort_by(|a, b| {
            a.get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .cmp(b.get("id").and_then(Value::as_str).unwrap_or(""))
        });
        plan.write_json("admin/users.json", &users)?;

        let mut groups = Vec::new();
        let mut page_token: Option<String> = None;
        let mut terminated = false;
        for _ in 0..MAX_PAGES {
            let mut url = format!(
                "{}?customer=my_customer&maxResults=200",
                join_url(self.endpoint.admin_base(), "groups"),
            );
            if let Some(token) = &page_token {
                let _ = write!(url, "&pageToken={}", oauth::url_encode(token));
            }
            let value = self.http.get_json("Google Admin groups", &url)?;
            if let Some(items) = value.get("groups").and_then(Value::as_array) {
                groups.extend(items.iter().cloned());
            }
            page_token = value
                .get("nextPageToken")
                .and_then(Value::as_str)
                .filter(|token| !token.is_empty())
                .map(str::to_string);
            if page_token.is_none() {
                terminated = true;
                break;
            }
        }
        if !terminated {
            return Err(SourceError::Protocol(
                "Google Admin groups pagination did not terminate".to_string(),
            ));
        }
        groups.sort_by(|a, b| {
            a.get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .cmp(b.get("id").and_then(Value::as_str).unwrap_or(""))
        });
        plan.write_json("admin/groups.json", &groups)?;

        let orgunits_url = format!(
            "{}?type=all",
            join_url(self.endpoint.admin_base(), "customer/my_customer/orgunits")
        );
        let orgunits = self.http.get_json("Google Admin orgunits", &orgunits_url)?;
        let mut units = orgunits
            .get("organizationUnits")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        units.sort_by(|a, b| {
            a.get("orgUnitPath")
                .and_then(Value::as_str)
                .unwrap_or("")
                .cmp(b.get("orgUnitPath").and_then(Value::as_str).unwrap_or(""))
        });
        plan.write_json("admin/orgunits.json", &units)?;
        Ok(())
    }
}

fn vcard_escape(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace(';', "\\;")
        .replace(',', "\\,")
        .replace(['\r', '\n'], "\\n")
}

fn render_contact_vcf(person: &Value) -> String {
    let display = person
        .get("names")
        .and_then(Value::as_array)
        .and_then(|names| names.first())
        .and_then(|name| name.get("displayName"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut emails: Vec<String> = person
        .get("emailAddresses")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.get("value").and_then(Value::as_str))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    emails.sort();
    let mut phones: Vec<String> = person
        .get("phoneNumbers")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.get("value").and_then(Value::as_str))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    phones.sort();
    let org = person
        .get("organizations")
        .and_then(Value::as_array)
        .and_then(|orgs| orgs.first())
        .and_then(|org| org.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut lines = vec![
        "BEGIN:VCARD".to_string(),
        "VERSION:3.0".to_string(),
        format!("FN:{}", vcard_escape(display)),
        format!("N:;{};;;", vcard_escape(display)),
    ];
    for email in &emails {
        lines.push(format!("EMAIL;TYPE=INTERNET:{}", vcard_escape(email)));
    }
    for phone in &phones {
        lines.push(format!("TEL:{}", vcard_escape(phone)));
    }
    if !org.is_empty() {
        lines.push(format!("ORG:{}", vcard_escape(org)));
    }
    lines.push("END:VCARD".to_string());
    let mut out = lines.join("\r\n");
    out.push_str("\r\n");
    out
}

fn gmail_delete_message(
    id: &str,
    state: &mut SourceState,
    plan: &mut MirrorPlan,
    now_ms: u64,
) -> Result<(), SourceError> {
    let component = sanitize_component(id);
    let eml_fallback = format!("gmail/{component}.eml");
    state.remove_item(
        plan,
        &format!("gmail:{id}"),
        "gmail",
        id,
        &eml_fallback,
        now_ms,
    )?;
    let metadata_path = format!("gmail/messages/{component}.json");
    if plan.root().join(&metadata_path).exists() {
        state.delete_path(plan, "gmail", id, &metadata_path, now_ms)?;
    }
    let prefix = format!("gmail:{id}:attachment:");
    let keys: Vec<String> = state
        .items
        .keys()
        .filter(|key| key.starts_with(&prefix))
        .cloned()
        .collect();
    for key in keys {
        if let Some(item) = state.items.remove(&key) {
            let att_id = key.rsplit(':').next().unwrap_or(&key).to_string();
            state.delete_path(plan, "gmail", &format!("{id}:{att_id}"), &item.path, now_ms)?;
        }
    }
    Ok(())
}

fn collect_gmail_attachments(part: &Value, out: &mut Vec<GmailAttachmentMetadata>) {
    let filename = part
        .get("filename")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mime_type = part
        .get("mimeType")
        .and_then(Value::as_str)
        .map(str::to_string);
    if let Some(attachment_id) = part
        .get("body")
        .and_then(|body| body.get("attachmentId"))
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
    {
        let size = part
            .get("body")
            .and_then(|body| body.get("size"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        out.push(GmailAttachmentMetadata {
            attachment_id: attachment_id.to_string(),
            filename,
            mime_type,
            size,
            stored_path: String::new(),
        });
    }
    if let Some(parts) = part.get("parts").and_then(Value::as_array) {
        for child in parts {
            collect_gmail_attachments(child, out);
        }
    }
}

fn calendar_apply_event(
    calendar_id: &str,
    event: &IcsEvent,
    state: &mut SourceState,
    plan: &mut MirrorPlan,
    now_ms: u64,
) -> Result<(), SourceError> {
    let calendar_component = sanitize_component(calendar_id);
    let event_component = sanitize_component(&event.id);
    let key = format!("calendar:{calendar_id}:{}", event.id);
    let ics_path = format!("calendar/{calendar_component}/{event_component}.ics");
    let metadata_path = format!("calendar/{calendar_component}/{event_component}.json");
    if event.status.as_deref() == Some("cancelled") {
        if state.items.remove(&key).is_some() {
            state.delete_path(plan, "calendar", &event.id, &ics_path, now_ms)?;
            state.delete_path(plan, "calendar", &event.id, &metadata_path, now_ms)?;
        } else {
            plan.delete(&ics_path)?;
            plan.delete(&metadata_path)?;
        }
        return Ok(());
    }
    let ics = render_event_ics(event);
    plan.write(&ics_path, ics.as_bytes())?;
    plan.write_json(
        &metadata_path,
        &CalendarEventMetadata {
            calendar_id: calendar_id.to_string(),
            stored_ics_path: ics_path.clone(),
            event: event.clone(),
        },
    )?;
    state.items.insert(
        key,
        SourceItemState {
            path: ics_path,
            size: u64::try_from(ics.len()).unwrap_or(u64::MAX),
            etag: event.updated.clone(),
        },
    );
    Ok(())
}

fn is_drive_directory(file: &DriveFile) -> bool {
    file.mime_type == DRIVE_FOLDER_MIME || file.mime_type == DRIVE_SHORTCUT_MIME
}

fn export_target(mime_type: &str) -> Option<(&'static str, &'static str)> {
    match mime_type {
        GOOGLE_DOC_MIME => Some((DOCX_MIME, ".docx")),
        GOOGLE_SHEET_MIME => Some((XLSX_MIME, ".xlsx")),
        GOOGLE_SLIDES_MIME => Some((PPTX_MIME, ".pptx")),
        GOOGLE_DRAWING_MIME => Some(("application/pdf", ".pdf")),
        _ => None,
    }
}

fn allocate_drive_path(
    state: &SourceState,
    key: &str,
    file_id: &str,
    display_name: &str,
) -> String {
    if let Some(existing) = state.items.get(key) {
        if existing.path.rsplit('/').next() == Some(display_name) {
            return existing.path.clone();
        }
    }
    let candidate = format!("drive/{display_name}");
    let taken = state
        .items
        .iter()
        .any(|(other_key, item)| other_key != key && item.path == candidate);
    if taken {
        format!("drive/{}__{display_name}", sanitize_component(file_id))
    } else {
        candidate
    }
}

#[derive(Clone, Debug, Deserialize)]
struct DriveFile {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default, rename = "mimeType")]
    mime_type: String,
    #[serde(default, rename = "modifiedTime")]
    modified_time: Option<String>,
    #[serde(default, rename = "driveId")]
    drive_id: Option<String>,
}

fn drive_metadata_path(id: &str) -> String {
    format!("_limnium/drive/{}.json", sanitize_component(id))
}

#[derive(Clone, Debug, Deserialize)]
struct DriveChange {
    #[serde(default, rename = "fileId")]
    file_id: String,
    #[serde(default)]
    removed: bool,
    #[serde(default)]
    file: Option<DriveFile>,
}

#[derive(Clone, Debug, Deserialize)]
struct GmailProfile {
    #[serde(default, rename = "historyId")]
    history_id: String,
}

#[derive(Clone, Debug, Deserialize)]
struct GmailHistoryResponse {
    #[serde(default)]
    history: Vec<GmailHistoryEntry>,
    #[serde(default, rename = "nextPageToken")]
    next_page_token: Option<String>,
    #[serde(default, rename = "historyId")]
    history_id: String,
}

#[derive(Clone, Debug, Deserialize)]
struct GmailHistoryEntry {
    #[serde(default, rename = "messagesAdded")]
    messages_added: Vec<GmailHistoryMessageEntry>,
    #[serde(default, rename = "messagesDeleted")]
    messages_deleted: Vec<GmailHistoryMessageEntry>,
}

#[derive(Clone, Debug, Deserialize)]
struct GmailHistoryMessageEntry {
    message: GmailHistoryMessage,
}

#[derive(Clone, Debug, Deserialize)]
struct GmailHistoryMessage {
    id: String,
}

#[derive(Clone, Debug, Deserialize)]
struct GmailRawMessage {
    #[serde(default)]
    id: Option<String>,
    #[serde(default, rename = "threadId")]
    thread_id: String,
    #[serde(default, rename = "labelIds")]
    label_ids: Vec<String>,
    #[serde(default, rename = "internalDate")]
    internal_date: Option<String>,
    #[serde(default)]
    snippet: Option<String>,
    #[serde(default, rename = "historyId")]
    history_id: Option<String>,
    #[serde(default)]
    raw: Option<String>,
}

/// Open JSON metadata sidecar written next to every stored Gmail `.eml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmailMessageMetadata {
    pub id: String,
    pub thread_id: String,
    pub label_ids: Vec<String>,
    pub labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_id: Option<String>,
    pub stored_path: String,
    /// Downloaded attachment metadata (sorted by attachment id).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<GmailAttachmentMetadata>,
}

/// One downloaded Gmail attachment sidecar.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmailAttachmentMetadata {
    pub attachment_id: String,
    pub filename: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    pub size: u64,
    pub stored_path: String,
}

#[derive(Clone, Debug, Deserialize)]
struct CalendarEventsResponse {
    #[serde(default)]
    items: Vec<IcsEvent>,
    #[serde(default, rename = "nextPageToken")]
    next_page_token: Option<String>,
    #[serde(default, rename = "nextSyncToken")]
    next_sync_token: Option<String>,
}

/// One calendar event rendered to `.ics`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcsEvent {
    #[serde(default)]
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<IcsEventTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<IcsEventTime>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attendees: Vec<IcsAttendee>,
}

/// Event start/end: either an RFC 3339 `dateTime` or a `date`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcsEventTime {
    #[serde(default, rename = "dateTime", skip_serializing_if = "Option::is_none")]
    pub date_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
}

/// Event attendee (`email` exported as an `ATTENDEE:mailto:` line).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcsAttendee {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CalendarEventMetadata {
    calendar_id: String,
    stored_ics_path: String,
    event: IcsEvent,
}

fn ics_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\n' | '\r' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

fn ics_datetime(input: &str) -> String {
    let compact: String = input.chars().filter(char::is_ascii_alphanumeric).collect();
    if compact.len() == 8 && compact.chars().all(|ch| ch.is_ascii_digit()) {
        return compact;
    }
    // Keep the first `YYYYMMDDTHHMMSS`, appending Z for UTC inputs.
    if compact.len() >= 15 {
        let stamp: String = compact.chars().take(15).collect();
        let upper = stamp.to_ascii_uppercase();
        let is_utc = input.trim_end().ends_with('Z')
            || input.trim_end().ends_with("+00:00")
            || input.trim_end().ends_with("-00:00");
        return if is_utc { format!("{upper}Z") } else { upper };
    }
    compact
}

fn ics_event_time(time: Option<&IcsEventTime>) -> String {
    if let Some(time) = time {
        if let Some(date_time) = time.date_time.as_deref().filter(|value| !value.is_empty()) {
            return ics_datetime(date_time);
        }
        if let Some(date) = time.date.as_deref().filter(|value| !value.is_empty()) {
            return format!(";VALUE=DATE:{}", ics_datetime(date));
        }
    }
    "19700101T000000Z".to_string()
}

/// Render one event as a minimal RFC 5545 `VCALENDAR` with one `VEVENT`
/// (CRLF line endings, deterministic field order).
#[must_use]
pub fn render_event_ics(event: &IcsEvent) -> String {
    let mut lines: Vec<String> = vec![
        "BEGIN:VCALENDAR".to_string(),
        "VERSION:2.0".to_string(),
        "PRODID:-//Limnium//SaaS Source//EN".to_string(),
        "CALSCALE:GREGORIAN".to_string(),
        "BEGIN:VEVENT".to_string(),
        format!("UID:{}", ics_escape(&event.id)),
        format!(
            "DTSTAMP:{}",
            ics_datetime(event.updated.as_deref().unwrap_or("1970-01-01T00:00:00Z"))
        ),
    ];
    let start = ics_event_time(event.start.as_ref());
    let end = ics_event_time(event.end.as_ref());
    if let Some(prefix) = start.strip_prefix(";VALUE=DATE:") {
        lines.push(format!("DTSTART;VALUE=DATE:{prefix}"));
    } else {
        lines.push(format!("DTSTART:{start}"));
    }
    if let Some(prefix) = end.strip_prefix(";VALUE=DATE:") {
        lines.push(format!("DTEND;VALUE=DATE:{prefix}"));
    } else {
        lines.push(format!("DTEND:{end}"));
    }
    lines.push(format!(
        "SUMMARY:{}",
        ics_escape(event.summary.as_deref().unwrap_or(""))
    ));
    if let Some(description) = event.description.as_deref().filter(|text| !text.is_empty()) {
        lines.push(format!("DESCRIPTION:{}", ics_escape(description)));
    }
    if let Some(location) = event.location.as_deref().filter(|text| !text.is_empty()) {
        lines.push(format!("LOCATION:{}", ics_escape(location)));
    }
    lines.push("STATUS:CONFIRMED".to_string());
    let mut attendees: Vec<&str> = event
        .attendees
        .iter()
        .filter_map(|attendee| attendee.email.as_deref())
        .filter(|email| !email.is_empty())
        .collect();
    attendees.sort_unstable();
    for email in attendees {
        lines.push(format!("ATTENDEE:mailto:{}", ics_escape(email)));
    }
    lines.push("END:VEVENT".to_string());
    lines.push("END:VCALENDAR".to_string());
    let mut out = lines.join("\r\n");
    out.push_str("\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ics_rendering_is_deterministic_and_escaped() {
        let event = IcsEvent {
            id: "ev-1".to_string(),
            status: Some("confirmed".to_string()),
            summary: Some("Sync; review, plan".to_string()),
            description: Some("line1\nline2".to_string()),
            location: Some("Room A".to_string()),
            updated: Some("2024-05-01T10:00:00Z".to_string()),
            start: Some(IcsEventTime {
                date_time: Some("2024-05-02T09:00:00Z".to_string()),
                date: None,
            }),
            end: Some(IcsEventTime {
                date_time: Some("2024-05-02T10:00:00Z".to_string()),
                date: None,
            }),
            attendees: vec![
                IcsAttendee {
                    email: Some("b@example.com".to_string()),
                },
                IcsAttendee {
                    email: Some("a@example.com".to_string()),
                },
            ],
        };
        let ics = render_event_ics(&event);
        assert!(ics.contains("UID:ev-1\r\n"));
        assert!(ics.contains("DTSTAMP:20240501T100000Z\r\n"));
        assert!(ics.contains("DTSTART:20240502T090000Z\r\n"));
        assert!(ics.contains("SUMMARY:Sync\\; review\\, plan\r\n"));
        assert!(ics.contains("DESCRIPTION:line1\\nline2\r\n"));
        let first = ics.find("a@example.com").expect("a attendee");
        let second = ics.find("b@example.com").expect("b attendee");
        assert!(first < second, "attendees sorted");
        assert_eq!(ics, render_event_ics(&event), "deterministic");

        let all_day = IcsEvent {
            id: "ev-2".to_string(),
            status: None,
            summary: None,
            description: None,
            location: None,
            updated: None,
            start: Some(IcsEventTime {
                date_time: None,
                date: Some("2024-05-03".to_string()),
            }),
            end: Some(IcsEventTime {
                date_time: None,
                date: Some("2024-05-04".to_string()),
            }),
            attendees: Vec::new(),
        };
        let ics = render_event_ics(&all_day);
        assert!(ics.contains("DTSTART;VALUE=DATE:20240503\r\n"), "{ics}");
        assert!(ics.contains("DTEND;VALUE=DATE:20240504\r\n"), "{ics}");
    }
}
