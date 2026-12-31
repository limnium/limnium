//! Local mock servers for `SaaS` backup sources (#219): Google Workspace
//! (Drive changes, Gmail history, Calendar syncToken), Microsoft 365
//! (Graph `OneDrive` + Outlook delta), and Nextcloud (`WebDAV` PROPFIND +
//! ranged GET). Std TCP only, reusing the shared HTTP mock harness.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use super::{
    dav_encode_path, parse_range, percent_decode, respond, respond_json, serve_mocked_bytes,
    spawn_http_mock, xml_escape, MockHttpState, RecordedRequest,
};
use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// Mock Google Workspace (Drive + Gmail + Calendar)
// ---------------------------------------------------------------------------

struct MockDriveFile {
    id: String,
    name: String,
    mime_type: String,
    bytes: Vec<u8>,
    export: Option<Vec<u8>>,
    deleted: bool,
    modified: String,
}

struct MockGmailAttachment {
    id: String,
    filename: String,
    mime_type: String,
    bytes: Vec<u8>,
}

struct MockGmailMessage {
    id: String,
    thread_id: String,
    label_ids: Vec<String>,
    raw: Vec<u8>,
    internal_date: String,
    snippet: String,
    attachments: Vec<MockGmailAttachment>,
}

struct MockGmailChange {
    seq: u64,
    added: Option<String>,
    deleted: Option<String>,
}

#[derive(Default)]
struct MockCalendarState {
    events: BTreeMap<String, (Value, u64)>,
    version: u64,
}

struct MockGoogleState {
    requests: Vec<RecordedRequest>,
    fail_next: VecDeque<u16>,
    quota_fail_next: usize,
    token: Option<String>,
    drive_files: BTreeMap<String, MockDriveFile>,
    next_drive_id: u64,
    drive_version: u64,
    drive_changes: BTreeMap<u64, (String, bool)>,
    gmail_labels: Vec<Value>,
    gmail_messages: BTreeMap<String, MockGmailMessage>,
    gmail_version: u64,
    gmail_changes: Vec<MockGmailChange>,
    calendars: BTreeMap<String, MockCalendarState>,
    shared_drives: BTreeMap<String, Value>,
    contacts: BTreeMap<String, Value>,
    chat_spaces: BTreeMap<String, Value>,
    chat_messages: BTreeMap<String, BTreeMap<String, Value>>,
    admin_users: BTreeMap<String, Value>,
    admin_groups: BTreeMap<String, Value>,
    admin_orgunits: BTreeMap<String, Value>,
    page_size: usize,
}

impl MockHttpState for MockGoogleState {
    fn requests_mut(&mut self) -> &mut Vec<RecordedRequest> {
        &mut self.requests
    }

    fn fail_next_mut(&mut self) -> &mut VecDeque<u16> {
        &mut self.fail_next
    }

    fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }
}

/// Handle to a local Google Workspace mock server (Drive + Gmail + Calendar).
#[derive(Clone)]
pub struct MockGoogleWorkspace {
    base: String,
    state: Arc<Mutex<MockGoogleState>>,
}

impl MockGoogleWorkspace {
    pub fn start() -> Self {
        let mut calendars = BTreeMap::new();
        calendars.insert("primary".to_string(), MockCalendarState::default());
        let state = Arc::new(Mutex::new(MockGoogleState {
            requests: Vec::new(),
            fail_next: VecDeque::new(),
            quota_fail_next: 0,
            token: None,
            drive_files: BTreeMap::new(),
            next_drive_id: 0,
            drive_version: 0,
            drive_changes: BTreeMap::new(),
            gmail_labels: vec![
                json!({"id": "INBOX", "name": "INBOX", "type": "system"}),
                json!({"id": "Label_1", "name": "Work", "type": "user"}),
                json!({"id": "Label_2", "name": "Personal", "type": "user"}),
            ],
            gmail_messages: BTreeMap::new(),
            gmail_version: 0,
            gmail_changes: Vec::new(),
            calendars,
            shared_drives: BTreeMap::new(),
            contacts: BTreeMap::new(),
            chat_spaces: BTreeMap::new(),
            chat_messages: BTreeMap::new(),
            admin_users: BTreeMap::new(),
            admin_groups: BTreeMap::new(),
            admin_orgunits: BTreeMap::new(),
            page_size: 1000,
        }));
        let base = spawn_http_mock(Arc::clone(&state), handle_google);
        Self { base, state }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn drive_base(&self) -> String {
        format!("{}/drive/v3", self.base)
    }

    pub fn gmail_base(&self) -> String {
        format!("{}/gmail/v1", self.base)
    }

    pub fn calendar_base(&self) -> String {
        format!("{}/calendar/v3", self.base)
    }

    pub fn people_base(&self) -> String {
        format!("{}/people/v1", self.base)
    }

    pub fn chat_base(&self) -> String {
        format!("{}/chat/v1", self.base)
    }

    pub fn admin_base(&self) -> String {
        format!("{}/admin/directory/v1", self.base)
    }

    pub fn add_shared_drive(&self, id: &str, name: &str) {
        self.state
            .lock()
            .expect("google state")
            .shared_drives
            .insert(id.to_string(), json!({"id": id, "name": name}));
    }

    pub fn add_gmail_attachment(
        &self,
        message_id: &str,
        attachment_id: &str,
        filename: &str,
        mime_type: &str,
        bytes: &[u8],
    ) {
        let mut state = self.state.lock().expect("google state");
        if let Some(message) = state.gmail_messages.get_mut(message_id) {
            message.attachments.push(MockGmailAttachment {
                id: attachment_id.to_string(),
                filename: filename.to_string(),
                mime_type: mime_type.to_string(),
                bytes: bytes.to_vec(),
            });
        }
    }

    pub fn put_contact(&self, id: &str, display_name: &str, email: &str) {
        self.state.lock().expect("google state").contacts.insert(
            format!("people/{id}"),
            json!({
                "resourceName": format!("people/{id}"),
                "etag": format!("etag-{id}"),
                "names": [{"displayName": display_name}],
                "emailAddresses": [{"value": email}],
            }),
        );
    }

    pub fn delete_contact(&self, id: &str) {
        self.state
            .lock()
            .expect("google state")
            .contacts
            .remove(&format!("people/{id}"));
    }

    pub fn put_chat_space(&self, name: &str, display_name: &str) {
        self.state.lock().expect("google state").chat_spaces.insert(
            name.to_string(),
            json!({"name": name, "displayName": display_name}),
        );
    }

    pub fn put_chat_message(&self, space: &str, id: &str, text: &str) {
        self.state
            .lock()
            .expect("google state")
            .chat_messages
            .entry(space.to_string())
            .or_default()
            .insert(
                format!("{space}/messages/{id}"),
                json!({
                    "name": format!("{space}/messages/{id}"),
                    "text": text,
                    "createTime": "2024-01-01T00:00:00Z",
                }),
            );
    }

    pub fn put_admin_user(&self, id: &str, email: &str) {
        self.state
            .lock()
            .expect("google state")
            .admin_users
            .insert(id.to_string(), json!({"id": id, "primaryEmail": email}));
    }

    pub fn put_admin_group(&self, id: &str, email: &str) {
        self.state
            .lock()
            .expect("google state")
            .admin_groups
            .insert(id.to_string(), json!({"id": id, "email": email}));
    }

    pub fn put_admin_orgunit(&self, path: &str) {
        self.state
            .lock()
            .expect("google state")
            .admin_orgunits
            .insert(
                path.to_string(),
                json!({"orgUnitPath": path, "name": path.trim_start_matches('/')}),
            );
    }

    pub fn set_page_size(&self, size: usize) {
        self.state.lock().expect("google state").page_size = size.max(1);
    }

    pub fn require_token(&self, token: &str) {
        self.state.lock().expect("google state").token = Some(token.to_string());
    }

    pub fn fail_next(&self, status: u16, count: usize) {
        let mut state = self.state.lock().expect("google state");
        for _ in 0..count {
            state.fail_next.push_back(status);
        }
    }

    /// Make the next `count` requests return Google's 403
    /// `rateLimitExceeded` quota response (exercises quota backoff).
    pub fn fail_quota_next(&self, count: usize) {
        self.state.lock().expect("google state").quota_fail_next = count;
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.state.lock().expect("google state").requests.clone()
    }

    pub fn reset_requests(&self) {
        self.state.lock().expect("google state").requests.clear();
    }

    fn new_drive_file(
        &self,
        name: &str,
        mime_type: &str,
        bytes: &[u8],
        export: Option<Vec<u8>>,
    ) -> String {
        let mut state = self.state.lock().expect("google state");
        state.next_drive_id += 1;
        let id = format!("drive-{}", state.next_drive_id);
        state.drive_version += 1;
        let version = state.drive_version;
        state.drive_changes.insert(version, (id.clone(), false));
        state.drive_files.insert(
            id.clone(),
            MockDriveFile {
                id: id.clone(),
                name: name.to_string(),
                mime_type: mime_type.to_string(),
                bytes: bytes.to_vec(),
                export,
                deleted: false,
                modified: format!("2024-01-01T00:00:{:02}Z", version % 60),
            },
        );
        id
    }

    pub fn put_drive_file(&self, name: &str, bytes: &[u8]) -> String {
        self.new_drive_file(name, "application/octet-stream", bytes, None)
    }

    pub fn put_drive_document(&self, name: &str, export_bytes: &[u8]) -> String {
        self.new_drive_file(
            name,
            "application/vnd.google-apps.document",
            b"",
            Some(export_bytes.to_vec()),
        )
    }

    pub fn update_drive_file(&self, id: &str, bytes: &[u8]) {
        let mut state = self.state.lock().expect("google state");
        state.drive_version += 1;
        let version = state.drive_version;
        let updated = if let Some(file) = state.drive_files.get_mut(id) {
            file.bytes = bytes.to_vec();
            file.modified = format!("2024-01-02T00:00:{:02}Z", version % 60);
            true
        } else {
            false
        };
        if updated {
            state.drive_changes.insert(version, (id.to_string(), false));
        }
    }

    pub fn delete_drive_file(&self, id: &str) {
        let mut state = self.state.lock().expect("google state");
        state.drive_version += 1;
        let version = state.drive_version;
        let removed = if let Some(file) = state.drive_files.get_mut(id) {
            file.deleted = true;
            true
        } else {
            false
        };
        if removed {
            state.drive_changes.insert(version, (id.to_string(), true));
        }
    }

    pub fn put_gmail_message(&self, id: &str, raw: &[u8], label_ids: &[&str]) {
        let mut state = self.state.lock().expect("google state");
        state.gmail_version += 1;
        let seq = state.gmail_version;
        state.gmail_changes.push(MockGmailChange {
            seq,
            added: Some(id.to_string()),
            deleted: None,
        });
        state.gmail_messages.insert(
            id.to_string(),
            MockGmailMessage {
                id: id.to_string(),
                thread_id: format!("thread-{id}"),
                label_ids: label_ids.iter().map(|label| (*label).to_string()).collect(),
                raw: raw.to_vec(),
                internal_date: format!("170000000{}000", seq % 10),
                snippet: format!("snippet {id}"),
                attachments: Vec::new(),
            },
        );
    }

    pub fn delete_gmail_message(&self, id: &str) {
        let mut state = self.state.lock().expect("google state");
        state.gmail_version += 1;
        let seq = state.gmail_version;
        state.gmail_messages.remove(id);
        state.gmail_changes.push(MockGmailChange {
            seq,
            added: None,
            deleted: Some(id.to_string()),
        });
    }

    pub fn put_calendar_event(&self, calendar: &str, mut event: Value) {
        let mut state = self.state.lock().expect("google state");
        let entry = state.calendars.entry(calendar.to_string()).or_default();
        let id = event
            .get("id")
            .and_then(Value::as_str)
            .expect("calendar event id")
            .to_string();
        entry.version += 1;
        let version = entry.version;
        event["etag"] = json!(format!("\"cal-{version}\""));
        entry.events.insert(id, (event, version));
    }

    pub fn cancel_calendar_event(&self, calendar: &str, id: &str) {
        let mut state = self.state.lock().expect("google state");
        let entry = state.calendars.get_mut(calendar).expect("mock calendar");
        entry.version += 1;
        let version = entry.version;
        if let Some((event, event_version)) = entry.events.get_mut(id) {
            event["status"] = json!("cancelled");
            *event_version = version;
        }
    }
}

fn google_error(
    stream: &mut dyn std::io::Write,
    status: u16,
    message: &str,
) -> std::io::Result<()> {
    respond_json(
        stream,
        status,
        &json!({"error": {"code": status, "message": message}}),
    )
}

fn drive_file_json(file: &MockDriveFile) -> Value {
    json!({
        "id": file.id,
        "name": file.name,
        "mimeType": file.mime_type,
        "size": file.bytes.len().to_string(),
        "modifiedTime": file.modified,
    })
}

fn gmail_message_json(message: &MockGmailMessage, raw: bool, full: bool) -> Value {
    let mut body = json!({
        "id": message.id,
        "threadId": message.thread_id,
        "labelIds": message.label_ids,
        "internalDate": message.internal_date,
        "snippet": message.snippet,
        "sizeEstimate": message.raw.len(),
    });
    if raw {
        body["raw"] = json!(base64url_encode(&message.raw));
    }
    if full {
        let parts: Vec<Value> = message
            .attachments
            .iter()
            .map(|attachment| {
                json!({
                    "mimeType": attachment.mime_type,
                    "filename": attachment.filename,
                    "body": {
                        "attachmentId": attachment.id,
                        "size": attachment.bytes.len(),
                    }
                })
            })
            .collect();
        body["payload"] = json!({
            "mimeType": "multipart/mixed",
            "filename": "",
            "parts": parts,
        });
    }
    body
}

fn base64url_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(ALPHABET[(b0 >> 2) as usize] as char);
        out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(b2 & 0x3F) as usize] as char);
        }
    }
    out
}

fn page_slice(
    all: &[Value],
    request: &RecordedRequest,
    page_size: usize,
) -> (Vec<Value>, Option<String>) {
    let offset = request
        .query("pageToken")
        .and_then(|token| token.parse::<usize>().ok())
        .unwrap_or(0);
    let end = (offset + page_size).min(all.len());
    let slice = if offset >= all.len() {
        Vec::new()
    } else {
        all[offset..end].to_vec()
    };
    let next = (end < all.len()).then(|| end.to_string());
    (slice, next)
}

#[allow(clippy::too_many_lines)]
fn handle_google(
    stream: &mut dyn std::io::Write,
    state: &mut MockGoogleState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    if state.quota_fail_next > 0 {
        state.quota_fail_next -= 1;
        return respond_json(
            stream,
            403,
            &json!({
                "error": {
                    "code": 403,
                    "message": "Rate Limit Exceeded",
                    "errors": [{"reason": "rateLimitExceeded", "message": "Rate Limit Exceeded"}]
                }
            }),
        );
    }
    let method = request.method.as_str();
    let path = request.path.as_str();
    if method == "GET" {
        // ---- Drive ----
        if path == "/drive/v3/drives" {
            let drives: Vec<Value> = state.shared_drives.values().cloned().collect();
            return respond_json(stream, 200, &json!({"drives": drives}));
        }
        if path == "/drive/v3/changes/startPageToken" {
            return respond_json(
                stream,
                200,
                &json!({"startPageToken": state.drive_version.to_string()}),
            );
        }
        if path == "/drive/v3/files" {
            let files: Vec<Value> = state
                .drive_files
                .values()
                .filter(|file| !file.deleted)
                .map(drive_file_json)
                .collect();
            return respond_json(stream, 200, &json!({"files": files}));
        }
        if path == "/drive/v3/changes" {
            let token = request
                .query("pageToken")
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            let mut changes = Vec::new();
            for (seq, (file_id, removed)) in &state.drive_changes {
                if *seq <= token {
                    continue;
                }
                if *removed {
                    changes.push(json!({
                        "changeType": "file",
                        "fileId": file_id,
                        "removed": true,
                    }));
                } else if let Some(file) = state.drive_files.get(file_id) {
                    if !file.deleted {
                        changes.push(json!({
                            "changeType": "file",
                            "fileId": file_id,
                            "removed": false,
                            "file": drive_file_json(file),
                        }));
                    }
                }
            }
            return respond_json(
                stream,
                200,
                &json!({
                    "changes": changes,
                    "newStartPageToken": state.drive_version.to_string(),
                }),
            );
        }
        if let Some(rest) = path.strip_prefix("/drive/v3/files/") {
            if let Some(id_encoded) = rest.strip_suffix("/permissions") {
                let id = percent_decode(id_encoded);
                let Some(file) = state.drive_files.get(&id).filter(|file| !file.deleted) else {
                    return google_error(stream, 404, "File not found");
                };
                return respond_json(
                    stream,
                    200,
                    &json!({
                        "permissions": [{
                            "id": format!("perm-{}", file.id),
                            "type": "user",
                            "role": "owner",
                            "emailAddress": "owner@example.test",
                        }]
                    }),
                );
            }
            if let Some(id_encoded) = rest.strip_suffix("/revisions") {
                let id = percent_decode(id_encoded);
                let Some(file) = state.drive_files.get(&id).filter(|file| !file.deleted) else {
                    return google_error(stream, 404, "File not found");
                };
                return respond_json(
                    stream,
                    200,
                    &json!({
                        "revisions": [{
                            "id": format!("rev-{}", file.id),
                            "modifiedTime": file.modified,
                            "size": file.bytes.len().to_string(),
                        }]
                    }),
                );
            }
            let (id_encoded, is_export) = match rest.split_once("/export") {
                Some((id, _)) => (id, true),
                None => (rest, false),
            };
            let id = percent_decode(id_encoded);
            let Some(file) = state.drive_files.get(&id).filter(|file| !file.deleted) else {
                return google_error(stream, 404, "File not found");
            };
            if is_export {
                if request.query("mimeType").is_none_or(str::is_empty) {
                    return google_error(stream, 400, "mimeType required");
                }
                let Some(bytes) = &file.export else {
                    return google_error(stream, 400, "not an exportable document");
                };
                return respond(stream, 200, vec![], bytes);
            }
            if request.query("alt") == Some("media") {
                return respond(stream, 200, vec![], &file.bytes);
            }
            return respond_json(stream, 200, &drive_file_json(file));
        }

        // ---- Gmail ----
        if path == "/gmail/v1/users/me/profile" {
            return respond_json(
                stream,
                200,
                &json!({
                    "historyId": state.gmail_version.to_string(),
                    "emailAddress": "user@example.test",
                }),
            );
        }
        if path == "/gmail/v1/users/me/labels" {
            return respond_json(stream, 200, &json!({"labels": state.gmail_labels}));
        }
        if path == "/gmail/v1/users/me/messages" {
            let messages: Vec<Value> = state
                .gmail_messages
                .values()
                .map(|message| json!({"id": message.id, "threadId": message.thread_id}))
                .collect();
            return respond_json(stream, 200, &json!({"messages": messages}));
        }
        if let Some(rest) = path.strip_prefix("/gmail/v1/users/me/messages/") {
            if let Some((id_part, att_part)) = rest.split_once("/attachments/") {
                let id = percent_decode(id_part);
                let att_id = percent_decode(att_part);
                let Some(message) = state.gmail_messages.get(&id) else {
                    return google_error(stream, 404, "Message not found");
                };
                let Some(attachment) = message.attachments.iter().find(|a| a.id == att_id) else {
                    return google_error(stream, 404, "Attachment not found");
                };
                return respond_json(
                    stream,
                    200,
                    &json!({
                        "size": attachment.bytes.len(),
                        "data": base64url_encode(&attachment.bytes),
                    }),
                );
            }
            let id = percent_decode(rest);
            let Some(message) = state.gmail_messages.get(&id) else {
                return google_error(stream, 404, "Message not found");
            };
            let raw = request.query("format") == Some("raw");
            let full = request.query("format") == Some("full");
            return respond_json(stream, 200, &gmail_message_json(message, raw, full));
        }
        if let Some(rest) = path.strip_prefix("/gmail/v1/users/me/threads/") {
            let thread_id = percent_decode(rest);
            let messages: Vec<Value> = state
                .gmail_messages
                .values()
                .filter(|message| message.thread_id == thread_id)
                .map(|message| json!({"id": message.id, "threadId": message.thread_id}))
                .collect();
            return respond_json(
                stream,
                200,
                &json!({
                    "id": thread_id,
                    "historyId": state.gmail_version.to_string(),
                    "messages": messages,
                }),
            );
        }
        if path == "/gmail/v1/users/me/history" {
            let start = request
                .query("startHistoryId")
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            let mut history = Vec::new();
            for change in &state.gmail_changes {
                if change.seq <= start {
                    continue;
                }
                if let Some(id) = &change.added {
                    if let Some(message) = state.gmail_messages.get(id) {
                        history.push(json!({
                            "id": change.seq.to_string(),
                            "messagesAdded": [{
                                "message": {
                                    "id": message.id,
                                    "threadId": message.thread_id,
                                    "labelIds": message.label_ids,
                                }
                            }],
                        }));
                    }
                }
                if let Some(id) = &change.deleted {
                    history.push(json!({
                        "id": change.seq.to_string(),
                        "messagesDeleted": [{
                            "message": {"id": id, "threadId": ""}
                        }],
                    }));
                }
            }
            return respond_json(
                stream,
                200,
                &json!({
                    "history": history,
                    "historyId": state.gmail_version.to_string(),
                }),
            );
        }

        // ---- Contacts / Chat / Admin ----
        if path == "/people/v1/people/me/connections" {
            let all: Vec<Value> = state.contacts.values().cloned().collect();
            let (slice, next) = page_slice(&all, request, state.page_size);
            let mut body = json!({"connections": slice, "totalPeople": all.len()});
            if let Some(token) = next {
                body["nextPageToken"] = json!(token);
            }
            return respond_json(stream, 200, &body);
        }
        if path == "/chat/v1/spaces" {
            let all: Vec<Value> = state.chat_spaces.values().cloned().collect();
            let (slice, next) = page_slice(&all, request, state.page_size);
            let mut body = json!({"spaces": slice});
            if let Some(token) = next {
                body["nextPageToken"] = json!(token);
            }
            return respond_json(stream, 200, &body);
        }
        if let Some(rest) = path.strip_prefix("/chat/v1/") {
            if let Some(space_encoded) = rest.strip_suffix("/messages") {
                let space = percent_decode(space_encoded);
                let all: Vec<Value> = state
                    .chat_messages
                    .get(&space)
                    .map(|messages| messages.values().cloned().collect())
                    .unwrap_or_default();
                let (slice, next) = page_slice(&all, request, state.page_size);
                let mut body = json!({"messages": slice});
                if let Some(token) = next {
                    body["nextPageToken"] = json!(token);
                }
                return respond_json(stream, 200, &body);
            }
        }
        if path == "/admin/directory/v1/users" {
            let all: Vec<Value> = state.admin_users.values().cloned().collect();
            let (slice, next) = page_slice(&all, request, state.page_size);
            let mut body = json!({"users": slice});
            if let Some(token) = next {
                body["nextPageToken"] = json!(token);
            }
            return respond_json(stream, 200, &body);
        }
        if path == "/admin/directory/v1/groups" {
            let all: Vec<Value> = state.admin_groups.values().cloned().collect();
            let (slice, next) = page_slice(&all, request, state.page_size);
            let mut body = json!({"groups": slice});
            if let Some(token) = next {
                body["nextPageToken"] = json!(token);
            }
            return respond_json(stream, 200, &body);
        }
        if path == "/admin/directory/v1/customer/my_customer/orgunits" {
            let all: Vec<Value> = state.admin_orgunits.values().cloned().collect();
            return respond_json(stream, 200, &json!({"organizationUnits": all}));
        }

        // ---- Calendar ----
        if let Some(rest) = path.strip_prefix("/calendar/v3/calendars/") {
            let Some((calendar_encoded, tail)) = rest.split_once("/events") else {
                return google_error(stream, 404, "Not found");
            };
            if !tail.is_empty() {
                return google_error(stream, 404, "Not found");
            }
            let calendar = percent_decode(calendar_encoded);
            let Some(state_cal) = state.calendars.get(&calendar) else {
                return google_error(stream, 404, "Calendar not found");
            };
            let token_version = match request.query("syncToken") {
                Some(token) => match token.strip_prefix('v').and_then(|v| v.parse::<u64>().ok()) {
                    Some(version) => Some(version),
                    None => return google_error(stream, 400, "invalid syncToken"),
                },
                None => None,
            };
            let items: Vec<Value> = state_cal
                .events
                .values()
                .filter(|(event, version)| match token_version {
                    Some(token) => *version > token,
                    None => event.get("status").and_then(Value::as_str) != Some("cancelled"),
                })
                .map(|(event, _)| event.clone())
                .collect();
            return respond_json(
                stream,
                200,
                &json!({
                    "items": items,
                    "nextSyncToken": format!("v{}", state_cal.version),
                }),
            );
        }
    }
    google_error(stream, 404, "Not found")
}

// ---------------------------------------------------------------------------
// Mock Microsoft 365 (Graph OneDrive + Outlook delta)
// ---------------------------------------------------------------------------

struct MockMsItem {
    id: String,
    name: String,
    parent: String,
    bytes: Vec<u8>,
    deleted: bool,
    version: u64,
}

struct MockMsOutlookMessage {
    id: String,
    folder: String,
    mime: Vec<u8>,
    subject: String,
    deleted: bool,
    version: u64,
}

struct MockMsEvent {
    id: String,
    subject: String,
    deleted: bool,
    version: u64,
}

struct MockMsContact {
    id: String,
    display_name: String,
    email: String,
    deleted: bool,
    version: u64,
}

struct MockTeamMessage {
    id: String,
    text: String,
    deleted: bool,
    version: u64,
}

struct MockEntraGroup {
    id: String,
    display_name: String,
    deleted: bool,
    version: u64,
}

struct MockMicrosoftState {
    requests: Vec<RecordedRequest>,
    fail_next: VecDeque<u16>,
    token: Option<String>,
    root_url: String,
    od_items: BTreeMap<String, MockMsItem>,
    next_od_id: u64,
    od_version: u64,
    ol_messages: BTreeMap<String, MockMsOutlookMessage>,
    ol_version: u64,
    redirect_download: bool,
    ex_calendars: BTreeMap<String, String>,
    ex_events: BTreeMap<String, BTreeMap<String, MockMsEvent>>,
    ex_version: u64,
    ex_contacts: BTreeMap<String, MockMsContact>,
    ex_contact_version: u64,
    sp_sites: BTreeMap<String, String>,
    sp_drives: BTreeMap<String, Vec<(String, String)>>,
    sp_items: BTreeMap<String, BTreeMap<String, MockMsItem>>,
    sp_version: u64,
    teams: BTreeMap<String, String>,
    channels: BTreeMap<(String, String), String>,
    team_messages: BTreeMap<(String, String), BTreeMap<String, MockTeamMessage>>,
    team_message_versions: BTreeMap<(String, String), u64>,
    channel_folders: BTreeMap<(String, String), (String, String)>,
    entra_groups: BTreeMap<String, MockEntraGroup>,
    entra_version: u64,
}

impl MockHttpState for MockMicrosoftState {
    fn requests_mut(&mut self) -> &mut Vec<RecordedRequest> {
        &mut self.requests
    }

    fn fail_next_mut(&mut self) -> &mut VecDeque<u16> {
        &mut self.fail_next
    }

    fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    fn auth_exempt(&self, path: &str) -> bool {
        path.starts_with("/ms-content/")
    }
}

/// Handle to a local Microsoft Graph mock server (`OneDrive` + Outlook).
#[derive(Clone)]
pub struct MockMicrosoft365 {
    base: String,
    state: Arc<Mutex<MockMicrosoftState>>,
}

impl MockMicrosoft365 {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(MockMicrosoftState {
            requests: Vec::new(),
            fail_next: VecDeque::new(),
            token: None,
            root_url: String::new(),
            od_items: BTreeMap::new(),
            next_od_id: 0,
            od_version: 0,
            ol_messages: BTreeMap::new(),
            ol_version: 0,
            redirect_download: false,
            ex_calendars: BTreeMap::new(),
            ex_events: BTreeMap::new(),
            ex_version: 0,
            ex_contacts: BTreeMap::new(),
            ex_contact_version: 0,
            sp_sites: BTreeMap::new(),
            sp_drives: BTreeMap::new(),
            sp_items: BTreeMap::new(),
            sp_version: 0,
            teams: BTreeMap::new(),
            channels: BTreeMap::new(),
            team_messages: BTreeMap::new(),
            team_message_versions: BTreeMap::new(),
            channel_folders: BTreeMap::new(),
            entra_groups: BTreeMap::new(),
            entra_version: 0,
        }));
        let base = spawn_http_mock(Arc::clone(&state), handle_microsoft);
        state.lock().expect("ms state").root_url = format!("{base}/v1.0");
        Self { base, state }
    }

    pub fn endpoint(&self) -> &str {
        &self.base
    }

    pub fn graph_base(&self) -> String {
        format!("{}/v1.0", self.base)
    }

    pub fn require_token(&self, token: &str) {
        self.state.lock().expect("ms state").token = Some(token.to_string());
    }

    pub fn fail_next(&self, status: u16, count: usize) {
        let mut state = self.state.lock().expect("ms state");
        for _ in 0..count {
            state.fail_next.push_back(status);
        }
    }

    pub fn set_redirect_download(&self, redirect: bool) {
        self.state.lock().expect("ms state").redirect_download = redirect;
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.state.lock().expect("ms state").requests.clone()
    }

    pub fn reset_requests(&self) {
        self.state.lock().expect("ms state").requests.clear();
    }

    fn insert_item(&self, name: &str, parent: &str, bytes: &[u8]) -> String {
        let mut state = self.state.lock().expect("ms state");
        state.next_od_id += 1;
        state.od_version += 1;
        let version = state.od_version;
        let id = format!("od-{}", state.next_od_id);
        state.od_items.insert(
            id.clone(),
            MockMsItem {
                id: id.clone(),
                name: name.to_string(),
                parent: parent.trim_matches('/').to_string(),
                bytes: bytes.to_vec(),
                deleted: false,
                version,
            },
        );
        id
    }

    pub fn put_onedrive_file(&self, name: &str, parent: &str, bytes: &[u8]) -> String {
        self.insert_item(name, parent, bytes)
    }

    pub fn update_onedrive_file(&self, id: &str, bytes: &[u8]) {
        let mut state = self.state.lock().expect("ms state");
        state.od_version += 1;
        let version = state.od_version;
        if let Some(item) = state.od_items.get_mut(id) {
            item.bytes = bytes.to_vec();
            item.version = version;
        }
    }

    pub fn delete_onedrive_file(&self, id: &str) {
        let mut state = self.state.lock().expect("ms state");
        state.od_version += 1;
        let version = state.od_version;
        if let Some(item) = state.od_items.get_mut(id) {
            item.deleted = true;
            item.version = version;
        }
    }

    pub fn put_outlook_message(&self, id: &str, folder: &str, mime: &[u8], subject: &str) {
        let mut state = self.state.lock().expect("ms state");
        state.ol_version += 1;
        let version = state.ol_version;
        state.ol_messages.insert(
            id.to_string(),
            MockMsOutlookMessage {
                id: id.to_string(),
                folder: folder.to_string(),
                mime: mime.to_vec(),
                subject: subject.to_string(),
                deleted: false,
                version,
            },
        );
    }

    pub fn delete_outlook_message(&self, id: &str) {
        let mut state = self.state.lock().expect("ms state");
        state.ol_version += 1;
        let version = state.ol_version;
        if let Some(message) = state.ol_messages.get_mut(id) {
            message.deleted = true;
            message.version = version;
        }
    }

    pub fn put_exchange_calendar(&self, id: &str, name: &str) {
        self.state
            .lock()
            .expect("ms state")
            .ex_calendars
            .insert(id.to_string(), name.to_string());
    }

    pub fn put_exchange_event(&self, calendar: &str, id: &str, subject: &str) {
        let mut state = self.state.lock().expect("ms state");
        state.ex_version += 1;
        let version = state.ex_version;
        state
            .ex_events
            .entry(calendar.to_string())
            .or_default()
            .insert(
                id.to_string(),
                MockMsEvent {
                    id: id.to_string(),
                    subject: subject.to_string(),
                    deleted: false,
                    version,
                },
            );
    }

    pub fn delete_exchange_event(&self, calendar: &str, id: &str) {
        let mut state = self.state.lock().expect("ms state");
        state.ex_version += 1;
        let version = state.ex_version;
        if let Some(event) = state
            .ex_events
            .get_mut(calendar)
            .and_then(|events| events.get_mut(id))
        {
            event.deleted = true;
            event.version = version;
        }
    }

    pub fn put_exchange_contact(&self, id: &str, display_name: &str, email: &str) {
        let mut state = self.state.lock().expect("ms state");
        state.ex_contact_version += 1;
        let version = state.ex_contact_version;
        state.ex_contacts.insert(
            id.to_string(),
            MockMsContact {
                id: id.to_string(),
                display_name: display_name.to_string(),
                email: email.to_string(),
                deleted: false,
                version,
            },
        );
    }

    pub fn delete_exchange_contact(&self, id: &str) {
        let mut state = self.state.lock().expect("ms state");
        state.ex_contact_version += 1;
        let version = state.ex_contact_version;
        if let Some(contact) = state.ex_contacts.get_mut(id) {
            contact.deleted = true;
            contact.version = version;
        }
    }

    pub fn put_sharepoint_site(&self, id: &str, name: &str) {
        self.state
            .lock()
            .expect("ms state")
            .sp_sites
            .insert(id.to_string(), name.to_string());
    }

    pub fn put_sharepoint_drive(&self, site: &str, drive: &str, name: &str) {
        let mut state = self.state.lock().expect("ms state");
        state
            .sp_drives
            .entry(site.to_string())
            .or_default()
            .push((drive.to_string(), name.to_string()));
        state.sp_items.entry(drive.to_string()).or_default();
    }

    pub fn put_sharepoint_file(
        &self,
        drive: &str,
        name: &str,
        parent: &str,
        bytes: &[u8],
    ) -> String {
        let mut state = self.state.lock().expect("ms state");
        state.next_od_id += 1;
        state.sp_version += 1;
        let version = state.sp_version;
        let id = format!("sp-{}", state.next_od_id);
        state.sp_items.entry(drive.to_string()).or_default().insert(
            id.clone(),
            MockMsItem {
                id: id.clone(),
                name: name.to_string(),
                parent: parent.trim_matches('/').to_string(),
                bytes: bytes.to_vec(),
                deleted: false,
                version,
            },
        );
        id
    }

    pub fn delete_sharepoint_file(&self, drive: &str, id: &str) {
        let mut state = self.state.lock().expect("ms state");
        state.sp_version += 1;
        let version = state.sp_version;
        if let Some(item) = state
            .sp_items
            .get_mut(drive)
            .and_then(|items| items.get_mut(id))
        {
            item.deleted = true;
            item.version = version;
        }
    }

    pub fn put_team(&self, id: &str, name: &str) {
        self.state
            .lock()
            .expect("ms state")
            .teams
            .insert(id.to_string(), name.to_string());
    }

    pub fn put_channel(&self, team: &str, id: &str, name: &str) {
        self.state
            .lock()
            .expect("ms state")
            .channels
            .insert((team.to_string(), id.to_string()), name.to_string());
    }

    pub fn put_team_message(&self, team: &str, channel: &str, id: &str, text: &str) {
        let mut state = self.state.lock().expect("ms state");
        let key = (team.to_string(), channel.to_string());
        let version = {
            let entry = state.team_message_versions.entry(key.clone()).or_insert(0);
            *entry += 1;
            *entry
        };
        state.team_messages.entry(key).or_default().insert(
            id.to_string(),
            MockTeamMessage {
                id: id.to_string(),
                text: text.to_string(),
                deleted: false,
                version,
            },
        );
    }

    pub fn delete_team_message(&self, team: &str, channel: &str, id: &str) {
        let mut state = self.state.lock().expect("ms state");
        let key = (team.to_string(), channel.to_string());
        let version = {
            let entry = state.team_message_versions.entry(key.clone()).or_insert(0);
            *entry += 1;
            *entry
        };
        if let Some(message) = state
            .team_messages
            .get_mut(&key)
            .and_then(|messages| messages.get_mut(id))
        {
            message.deleted = true;
            message.version = version;
        }
    }

    pub fn set_channel_files(&self, team: &str, channel: &str, drive: &str, folder: &str) {
        let mut state = self.state.lock().expect("ms state");
        state.channel_folders.insert(
            (team.to_string(), channel.to_string()),
            (drive.to_string(), folder.to_string()),
        );
        state.sp_items.entry(drive.to_string()).or_default();
    }

    pub fn put_entra_group(&self, id: &str, display_name: &str) {
        let mut state = self.state.lock().expect("ms state");
        state.entra_version += 1;
        let version = state.entra_version;
        state.entra_groups.insert(
            id.to_string(),
            MockEntraGroup {
                id: id.to_string(),
                display_name: display_name.to_string(),
                deleted: false,
                version,
            },
        );
    }

    pub fn delete_entra_group(&self, id: &str) {
        let mut state = self.state.lock().expect("ms state");
        state.entra_version += 1;
        let version = state.entra_version;
        if let Some(group) = state.entra_groups.get_mut(id) {
            group.deleted = true;
            group.version = version;
        }
    }
}

fn microsoft_error(
    stream: &mut dyn std::io::Write,
    status: u16,
    message: &str,
) -> std::io::Result<()> {
    respond_json(
        stream,
        status,
        &json!({"error": {"code": status, "message": message}}),
    )
}

fn ms_item_json(item: &MockMsItem) -> Value {
    let parent_path = if item.parent.is_empty() {
        "/drive/root:".to_string()
    } else {
        format!("/drive/root:/{}", item.parent)
    };
    json!({
        "id": item.id,
        "name": item.name,
        "size": item.bytes.len(),
        "lastModifiedDateTime": format!("2024-01-01T00:00:{:02}Z", item.version % 60),
        "file": {"mimeType": "application/octet-stream"},
        "parentReference": {"path": parent_path},
    })
}

fn ms_outlook_json(message: &MockMsOutlookMessage) -> Value {
    json!({
        "id": message.id,
        "subject": message.subject,
        "from": {"emailAddress": {"address": "sender@example.test", "name": "Sender"}},
        "toRecipients": [{"emailAddress": {"address": "user@example.test", "name": "User"}}],
        "ccRecipients": [],
        "receivedDateTime": "2024-01-01T00:00:00Z",
        "sentDateTime": "2024-01-01T00:00:00Z",
        "isRead": false,
        "hasAttachments": false,
        "internetMessageId": format!("<{}@example.test>", message.id),
        "bodyPreview": message.subject,
        "parentFolderId": message.folder,
    })
}

fn ms_event_json(event: &MockMsEvent) -> Value {
    json!({
        "id": event.id,
        "subject": event.subject,
        "bodyPreview": format!("body of {}", event.subject),
        "start": {"dateTime": "2024-05-02T09:00:00", "timeZone": "UTC"},
        "end": {"dateTime": "2024-05-02T09:30:00", "timeZone": "UTC"},
        "location": {"displayName": "Room A"},
        "attendees": [{"emailAddress": {"address": "alice@example.test"}}],
        "lastModifiedDateTime": format!("2024-01-01T00:00:{:02}Z", event.version % 60),
        "isCancelled": false,
    })
}

fn ms_contact_json(contact: &MockMsContact) -> Value {
    json!({
        "id": contact.id,
        "displayName": contact.display_name,
        "givenName": contact.display_name,
        "emailAddresses": [{"address": contact.email}],
        "businessPhones": ["+1 555 0100"],
        "mobilePhone": "+1 555 0101",
        "companyName": "Example",
        "lastModifiedDateTime": format!("2024-01-01T00:00:{:02}Z", contact.version % 60),
    })
}

fn ms_team_message_json(message: &MockTeamMessage) -> Value {
    json!({
        "id": message.id,
        "messageType": "message",
        "from": {"user": {"displayName": "Sender"}},
        "body": {"contentType": "text", "content": message.text},
        "createdDateTime": format!("2024-01-01T00:00:{:02}Z", message.version % 60),
        "lastModifiedDateTime": format!("2024-01-01T00:00:{:02}Z", message.version % 60),
    })
}

fn ms_entra_group_json(group: &MockEntraGroup) -> Value {
    json!({
        "id": group.id,
        "displayName": group.display_name,
        "mail": "group@example.test",
        "lastModifiedDateTime": format!("2024-01-01T00:00:{:02}Z", group.version % 60),
    })
}

#[allow(clippy::too_many_lines)]
fn handle_microsoft(
    stream: &mut dyn std::io::Write,
    state: &mut MockMicrosoftState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    let method = request.method.as_str();
    let path = request.path.as_str();
    if method == "GET" {
        // ---- OneDrive delta ----
        if path == "/v1.0/me/drive/root/delta" {
            let token = request
                .query("token")
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            let mut value = Vec::new();
            for item in state.od_items.values() {
                let include = if token == 0 {
                    !item.deleted
                } else {
                    item.version > token
                };
                if !include {
                    continue;
                }
                if item.deleted {
                    value.push(json!({"id": item.id, "deleted": {"state": "deleted"}}));
                } else {
                    value.push(ms_item_json(item));
                }
            }
            let delta_link = format!(
                "{}/me/drive/root/delta?token={}",
                state.root_url, state.od_version
            );
            return respond_json(
                stream,
                200,
                &json!({"value": value, "@odata.deltaLink": delta_link}),
            );
        }
        if let Some(rest) = path.strip_prefix("/v1.0/me/drive/items/") {
            if let Some(id_encoded) = rest.strip_suffix("/content") {
                let id = percent_decode(id_encoded);
                let Some(item) = state.od_items.get(&id).filter(|item| !item.deleted) else {
                    return microsoft_error(stream, 404, "Item not found");
                };
                if state.redirect_download {
                    return respond(
                        stream,
                        302,
                        vec![(
                            "Location".to_string(),
                            format!("/ms-content/{}", dav_encode_path(&id)),
                        )],
                        b"",
                    );
                }
                return respond(stream, 200, vec![], &item.bytes);
            }
        }
        if let Some(id_encoded) = path.strip_prefix("/ms-content/") {
            let id = percent_decode(id_encoded);
            let Some(item) = state.od_items.get(&id).filter(|item| !item.deleted) else {
                return microsoft_error(stream, 404, "Item not found");
            };
            return respond(stream, 200, vec![], &item.bytes);
        }
        // ---- Exchange calendars/contacts ----
        if path == "/v1.0/me/calendars" {
            let value: Vec<Value> = state
                .ex_calendars
                .iter()
                .map(|(id, name)| json!({"id": id, "name": name}))
                .collect();
            return respond_json(stream, 200, &json!({"value": value}));
        }
        if let Some(rest) = path.strip_prefix("/v1.0/me/calendars/") {
            if let Some(cal_encoded) = rest.strip_suffix("/events/delta") {
                let calendar = percent_decode(cal_encoded);
                let token = request
                    .query("token")
                    .and_then(|value| value.parse::<u64>().ok())
                    .unwrap_or(0);
                let mut value = Vec::new();
                if let Some(events) = state.ex_events.get(&calendar) {
                    for event in events.values() {
                        let include = if token == 0 {
                            !event.deleted
                        } else {
                            event.version > token
                        };
                        if !include {
                            continue;
                        }
                        if event.deleted {
                            value.push(json!({"id": event.id, "@removed": {"reason": "deleted"}}));
                        } else {
                            value.push(ms_event_json(event));
                        }
                    }
                }
                let delta_link = format!(
                    "{}/me/calendars/{}/events/delta?token={}",
                    state.root_url,
                    dav_encode_path(&calendar),
                    state.ex_version
                );
                return respond_json(
                    stream,
                    200,
                    &json!({"value": value, "@odata.deltaLink": delta_link}),
                );
            }
        }
        if path == "/v1.0/me/contacts/delta" {
            let token = request
                .query("token")
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            let mut value = Vec::new();
            for contact in state.ex_contacts.values() {
                let include = if token == 0 {
                    !contact.deleted
                } else {
                    contact.version > token
                };
                if !include {
                    continue;
                }
                if contact.deleted {
                    value.push(json!({"id": contact.id, "@removed": {"reason": "deleted"}}));
                } else {
                    value.push(ms_contact_json(contact));
                }
            }
            let delta_link = format!(
                "{}/me/contacts/delta?token={}",
                state.root_url, state.ex_contact_version
            );
            return respond_json(
                stream,
                200,
                &json!({"value": value, "@odata.deltaLink": delta_link}),
            );
        }
        // ---- SharePoint sites/drives ----
        if path == "/v1.0/sites" {
            let value: Vec<Value> = state
                .sp_sites
                .iter()
                .map(|(id, name)| {
                    json!({
                        "id": id,
                        "name": name,
                        "displayName": name,
                        "webUrl": format!("https://example.test/sites/{name}"),
                    })
                })
                .collect();
            return respond_json(stream, 200, &json!({"value": value}));
        }
        if let Some(rest) = path.strip_prefix("/v1.0/sites/") {
            if let Some(site_encoded) = rest.strip_suffix("/drives") {
                let site = percent_decode(site_encoded);
                let value: Vec<Value> = state
                    .sp_drives
                    .get(&site)
                    .map(|drives| {
                        drives
                            .iter()
                            .map(|(id, name)| json!({"id": id, "name": name}))
                            .collect()
                    })
                    .unwrap_or_default();
                return respond_json(stream, 200, &json!({"value": value}));
            }
        }
        if let Some(rest) = path.strip_prefix("/v1.0/drives/") {
            let (drive_encoded, tail) = rest.split_once('/').unwrap_or((rest, ""));
            let drive = percent_decode(drive_encoded);
            if tail == "root/delta" || tail.ends_with("/delta") && tail.starts_with("items/") {
                let token = request
                    .query("token")
                    .and_then(|value| value.parse::<u64>().ok())
                    .unwrap_or(0);
                let mut value = Vec::new();
                if let Some(items) = state.sp_items.get(&drive) {
                    for item in items.values() {
                        let include = if token == 0 {
                            !item.deleted
                        } else {
                            item.version > token
                        };
                        if !include {
                            continue;
                        }
                        if item.deleted {
                            value.push(json!({"id": item.id, "deleted": {"state": "deleted"}}));
                        } else {
                            value.push(ms_item_json(item));
                        }
                    }
                }
                let delta_link = format!(
                    "{}{}?token={}",
                    state.root_url,
                    path.trim_start_matches("/v1.0"),
                    state.sp_version
                );
                return respond_json(
                    stream,
                    200,
                    &json!({"value": value, "@odata.deltaLink": delta_link}),
                );
            }
            if let Some(item_rest) = tail.strip_prefix("items/") {
                if let Some(id_encoded) = item_rest.strip_suffix("/content") {
                    let id = percent_decode(id_encoded);
                    let Some(item) = state
                        .sp_items
                        .get(&drive)
                        .and_then(|items| items.get(&id))
                        .filter(|item| !item.deleted)
                    else {
                        return microsoft_error(stream, 404, "Item not found");
                    };
                    return respond(stream, 200, vec![], &item.bytes);
                }
            }
        }
        // ---- Teams ----
        if path == "/v1.0/teams" {
            let value: Vec<Value> = state
                .teams
                .iter()
                .map(|(id, name)| json!({"id": id, "displayName": name}))
                .collect();
            return respond_json(stream, 200, &json!({"value": value}));
        }
        if let Some(rest) = path.strip_prefix("/v1.0/teams/") {
            let parts: Vec<&str> = rest.split('/').collect();
            if parts.len() == 2 && parts[1] == "channels" {
                let team = percent_decode(parts[0]);
                let value: Vec<Value> = state
                    .channels
                    .iter()
                    .filter(|((t, _), _)| *t == team)
                    .map(|((_, cid), name)| json!({"id": cid, "displayName": name}))
                    .collect();
                return respond_json(stream, 200, &json!({"value": value}));
            }
            if parts.len() >= 4 && parts[1] == "channels" {
                let team = percent_decode(parts[0]);
                let channel = percent_decode(parts[2]);
                let key = (team, channel);
                if parts.len() == 4 && parts[3] == "filesFolder" {
                    if let Some((drive, folder)) = state.channel_folders.get(&key) {
                        return respond_json(
                            stream,
                            200,
                            &json!({
                                "id": folder,
                                "parentReference": {"driveId": drive},
                            }),
                        );
                    }
                    return microsoft_error(stream, 404, "filesFolder not found");
                }
                if parts.len() == 5 && parts[3] == "messages" && parts[4] == "delta" {
                    let token = request
                        .query("token")
                        .and_then(|value| value.parse::<u64>().ok())
                        .unwrap_or(0);
                    let mut value = Vec::new();
                    if let Some(messages) = state.team_messages.get(&key) {
                        for message in messages.values() {
                            let include = if token == 0 {
                                !message.deleted
                            } else {
                                message.version > token
                            };
                            if !include {
                                continue;
                            }
                            if message.deleted {
                                value.push(
                                    json!({"id": message.id, "@removed": {"reason": "deleted"}}),
                                );
                            } else {
                                value.push(ms_team_message_json(message));
                            }
                        }
                    }
                    let version = state.team_message_versions.get(&key).copied().unwrap_or(0);
                    let delta_link = format!(
                        "{}/teams/{}/channels/{}/messages/delta?token={}",
                        state.root_url,
                        dav_encode_path(&key.0),
                        dav_encode_path(&key.1),
                        version
                    );
                    return respond_json(
                        stream,
                        200,
                        &json!({"value": value, "@odata.deltaLink": delta_link}),
                    );
                }
            }
        }
        // ---- Entra ----
        if path == "/v1.0/groups/delta" {
            let token = request
                .query("token")
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            let mut value = Vec::new();
            for group in state.entra_groups.values() {
                let include = if token == 0 {
                    !group.deleted
                } else {
                    group.version > token
                };
                if !include {
                    continue;
                }
                if group.deleted {
                    value.push(json!({"id": group.id, "@removed": {"reason": "deleted"}}));
                } else {
                    value.push(ms_entra_group_json(group));
                }
            }
            let delta_link = format!(
                "{}/groups/delta?token={}",
                state.root_url, state.entra_version
            );
            return respond_json(
                stream,
                200,
                &json!({"value": value, "@odata.deltaLink": delta_link}),
            );
        }
        if path == "/v1.0/organization" {
            return respond_json(
                stream,
                200,
                &json!({"value": [{"id": "org-1", "displayName": "Contoso"}]}),
            );
        }
        if path == "/v1.0/directoryRoles" {
            return respond_json(
                stream,
                200,
                &json!({"value": [{"id": "role-1", "displayName": "Global Administrator"}]}),
            );
        }
        // ---- Outlook delta ----
        if let Some(rest) = path.strip_prefix("/v1.0/me/mailFolders/") {
            if let Some(folder_encoded) = rest.strip_suffix("/messages/delta") {
                let folder = percent_decode(folder_encoded);
                let token = request
                    .query("token")
                    .and_then(|value| value.parse::<u64>().ok())
                    .unwrap_or(0);
                let mut value = Vec::new();
                for message in state.ol_messages.values() {
                    if message.folder != folder {
                        continue;
                    }
                    let include = if token == 0 {
                        !message.deleted
                    } else {
                        message.version > token
                    };
                    if !include {
                        continue;
                    }
                    if message.deleted {
                        value.push(json!({
                            "id": message.id,
                            "@removed": {"reason": "deleted"},
                        }));
                    } else {
                        value.push(ms_outlook_json(message));
                    }
                }
                let delta_link = format!(
                    "{}/me/mailFolders/{}/messages/delta?token={}",
                    state.root_url,
                    dav_encode_path(&folder),
                    state.ol_version
                );
                return respond_json(
                    stream,
                    200,
                    &json!({"value": value, "@odata.deltaLink": delta_link}),
                );
            }
        }
        if let Some(rest) = path.strip_prefix("/v1.0/me/messages/") {
            if let Some(id_encoded) = rest.strip_suffix("/$value") {
                let id = percent_decode(id_encoded);
                let Some(message) = state
                    .ol_messages
                    .get(&id)
                    .filter(|message| !message.deleted)
                else {
                    return microsoft_error(stream, 404, "Message not found");
                };
                return respond(stream, 200, vec![], &message.mime);
            }
        }
    }
    microsoft_error(stream, 404, "Not found")
}

// ---------------------------------------------------------------------------
// Mock Nextcloud WebDAV (PROPFIND + ranged GET, Basic app-password auth)
// ---------------------------------------------------------------------------

struct MockNcFile {
    bytes: Vec<u8>,
    etag: String,
    modified: String,
}

struct MockNextcloudState {
    requests: Vec<RecordedRequest>,
    fail_next: VecDeque<u16>,
    expected_auth: String,
    username: String,
    files: BTreeMap<String, MockNcFile>,
    next_etag: u64,
}

impl MockHttpState for MockNextcloudState {
    fn requests_mut(&mut self) -> &mut Vec<RecordedRequest> {
        &mut self.requests
    }

    fn fail_next_mut(&mut self) -> &mut VecDeque<u16> {
        &mut self.fail_next
    }

    fn token(&self) -> Option<&str> {
        None
    }

    fn auth_exempt(&self, _path: &str) -> bool {
        true
    }
}

/// Handle to a local Nextcloud `WebDAV` mock server.
#[derive(Clone)]
pub struct MockNextcloud {
    base: String,
    state: Arc<Mutex<MockNextcloudState>>,
}

impl MockNextcloud {
    pub fn start(username: &str, password: &str) -> Self {
        let raw = format!("{username}:{password}");
        let expected_auth = format!("Basic {}", nc_base64(raw.as_bytes()));
        let state = Arc::new(Mutex::new(MockNextcloudState {
            requests: Vec::new(),
            fail_next: VecDeque::new(),
            expected_auth,
            username: username.to_string(),
            files: BTreeMap::new(),
            next_etag: 0,
        }));
        let base = spawn_http_mock(Arc::clone(&state), handle_nextcloud);
        Self { base, state }
    }

    pub fn endpoint(&self) -> &str {
        &self.base
    }

    pub fn fail_next(&self, status: u16, count: usize) {
        let mut state = self.state.lock().expect("nc state");
        for _ in 0..count {
            state.fail_next.push_back(status);
        }
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.state.lock().expect("nc state").requests.clone()
    }

    pub fn reset_requests(&self) {
        self.state.lock().expect("nc state").requests.clear();
    }

    pub fn put_file(&self, path: &str, bytes: &[u8]) {
        let mut state = self.state.lock().expect("nc state");
        state.next_etag += 1;
        let etag = format!("etag-{}", state.next_etag);
        state.files.insert(
            path.trim_matches('/').to_string(),
            MockNcFile {
                bytes: bytes.to_vec(),
                etag,
                modified: "Mon, 01 Jan 2024 00:00:00 GMT".to_string(),
            },
        );
    }

    pub fn update_file(&self, path: &str, bytes: &[u8]) {
        self.put_file(path, bytes);
    }

    pub fn delete_file(&self, path: &str) {
        self.state
            .lock()
            .expect("nc state")
            .files
            .remove(path.trim_matches('/'));
    }
}

fn nc_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(ALPHABET[(b0 >> 2) as usize] as char);
        out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(b2 & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn nextcloud_collection_dirs(state: &MockNextcloudState, dir: &str) -> (Vec<String>, Vec<String>) {
    let mut files = Vec::new();
    let mut dirs = std::collections::BTreeSet::new();
    for path in state.files.keys() {
        let candidate = if dir.is_empty() {
            path.as_str()
        } else {
            let Some(rest) = path.strip_prefix(&format!("{dir}/")) else {
                continue;
            };
            rest
        };
        if candidate.contains('/') {
            let child = candidate.split('/').next().unwrap_or("").to_string();
            if !child.is_empty() {
                dirs.insert(if dir.is_empty() {
                    child
                } else {
                    format!("{dir}/{child}")
                });
            }
        } else if !candidate.is_empty() {
            files.push(path.clone());
        }
    }
    (files, dirs.into_iter().collect())
}

fn nextcloud_multistatus(state: &MockNextcloudState, dir: &str) -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<d:multistatus xmlns:d=\"DAV:\">\n",
    );
    let self_href = if dir.is_empty() {
        format!(
            "/remote.php/dav/files/{}/",
            dav_encode_path(&state.username)
        )
    } else {
        format!(
            "/remote.php/dav/files/{}/{}/",
            dav_encode_path(&state.username),
            dav_encode_path(dir)
        )
    };
    let _ = std::fmt::Write::write_fmt(
        &mut xml,
        format_args!(
            "<d:response><d:href>{}</d:href><d:propstat><d:prop>\
             <d:resourcetype><d:collection/></d:resourcetype>\
             </d:prop></d:propstat></d:response>\n",
            xml_escape(&self_href)
        ),
    );
    let (files, dirs) = nextcloud_collection_dirs(state, dir);
    for child in dirs {
        let href = format!(
            "/remote.php/dav/files/{}/{}/",
            dav_encode_path(&state.username),
            dav_encode_path(&child)
        );
        let _ = std::fmt::Write::write_fmt(
            &mut xml,
            format_args!(
                "<d:response><d:href>{}</d:href><d:propstat><d:prop>\
                 <d:resourcetype><d:collection/></d:resourcetype>\
                 </d:prop></d:propstat></d:response>\n",
                xml_escape(&href)
            ),
        );
    }
    for file in files {
        let Some(entry) = state.files.get(&file) else {
            continue;
        };
        let href = format!(
            "/remote.php/dav/files/{}/{}",
            dav_encode_path(&state.username),
            dav_encode_path(&file)
        );
        let _ = std::fmt::Write::write_fmt(
            &mut xml,
            format_args!(
                "<d:response><d:href>{}</d:href><d:propstat><d:prop>\
                 <d:resourcetype/>\
                 <d:getcontentlength>{}</d:getcontentlength>\
                 <d:getetag>\"{}\"</d:getetag>\
                 <d:getlastmodified>{}</d:getlastmodified>\
                 </d:prop></d:propstat></d:response>\n",
                xml_escape(&href),
                entry.bytes.len(),
                xml_escape(&entry.etag),
                xml_escape(&entry.modified),
            ),
        );
    }
    xml.push_str("</d:multistatus>\n");
    xml
}

fn handle_nextcloud(
    stream: &mut dyn std::io::Write,
    state: &mut MockNextcloudState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    if request.authorization.as_deref() != Some(state.expected_auth.as_str()) {
        return respond(
            stream,
            401,
            vec![(
                "WWW-Authenticate".to_string(),
                "Basic realm=\"mock nextcloud\"".to_string(),
            )],
            b"authentication required",
        );
    }
    let prefix = format!("/remote.php/dav/files/{}/", state.username);
    let Some(relative) = request.path.strip_prefix(&prefix) else {
        if request.path == prefix.trim_end_matches('/') {
            return respond(stream, 301, vec![], b"");
        }
        return respond(stream, 404, vec![], b"not found");
    };
    let relative = relative.trim_matches('/');
    match request.method.as_str() {
        "PROPFIND" => {
            let exists = relative.is_empty()
                || state
                    .files
                    .keys()
                    .any(|path| path == relative || path.starts_with(&format!("{relative}/")));
            if !exists {
                return respond(stream, 404, vec![], b"not found");
            }
            let xml = nextcloud_multistatus(state, relative);
            respond(
                stream,
                207,
                vec![(
                    "Content-Type".to_string(),
                    "application/xml; charset=utf-8".to_string(),
                )],
                xml.as_bytes(),
            )
        }
        "GET" | "HEAD" => {
            let Some(entry) = state.files.get(relative) else {
                return respond(stream, 404, vec![], b"not found");
            };
            if let Some(range) = request.range.as_deref() {
                let Some((start, end)) = parse_range(range, entry.bytes.len() as u64) else {
                    return respond(
                        stream,
                        416,
                        vec![(
                            "Content-Range".to_string(),
                            format!("bytes */{}", entry.bytes.len()),
                        )],
                        b"",
                    );
                };
                let slice = &entry.bytes[start as usize..=end as usize];
                return respond(
                    stream,
                    206,
                    vec![(
                        "Content-Range".to_string(),
                        format!("bytes {start}-{end}/{}", entry.bytes.len()),
                    )],
                    slice,
                );
            }
            serve_mocked_bytes(stream, &entry.bytes, None)
        }
        _ => respond(stream, 405, vec![], b"method not allowed"),
    }
}
