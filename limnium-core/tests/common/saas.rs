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

struct MockGmailMessage {
    id: String,
    thread_id: String,
    label_ids: Vec<String>,
    raw: Vec<u8>,
    internal_date: String,
    snippet: String,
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

fn gmail_message_json(message: &MockGmailMessage, raw: bool) -> Value {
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
            let id = percent_decode(rest);
            let Some(message) = state.gmail_messages.get(&id) else {
                return google_error(stream, 404, "Message not found");
            };
            let raw = request.query("format") == Some("raw");
            return respond_json(stream, 200, &gmail_message_json(message, raw));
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
