//! Local mock servers for the enterprise `SaaS` connectors (#300):
//! Salesforce, `ServiceNow`, Slack, Box, Dropbox, Jira, Confluence,
//! GitHub, and GitLab. Std TCP only, reusing the shared HTTP mock
//! harness. Every server records requests and supports failure
//! injection for retry/backoff tests.

#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use super::{
    percent_decode, respond, respond_json, spawn_http_mock, MockHttpState, RecordedRequest,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Salesforce,
    ServiceNow,
    Slack,
    Box,
    Dropbox,
    Jira,
    Confluence,
    GitHub,
    GitLab,
}

fn iso_stamp(n: u64) -> String {
    let secs = n % 86_400;
    format!(
        "2024-01-01T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    )
}

fn sn_stamp(n: u64) -> String {
    iso_stamp(n).replace('T', " ").replace('Z', "")
}

fn jira_stamp(n: u64) -> String {
    let secs = n % 86_400;
    format!(
        "2024-01-01T{:02}:{:02}:{:02}.000+0000",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    )
}

fn minute_stamp(n: u64) -> String {
    let secs = (n * 60) % 86_400;
    format!("2024-01-01 {:02}:{:02}", secs / 3600, (secs / 60) % 60)
}

fn base64_encode(bytes: &[u8]) -> String {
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

fn sha_hex(bytes: &[u8]) -> String {
    limnium_core::sigv4::sha256_hex(bytes)
}

fn url_encode(value: &str) -> String {
    limnium_core::oauth::url_encode(value)
}

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SfRecord {
    data: Value,
    stamp: String,
    deleted: bool,
}

#[derive(Clone)]
struct SnRecord {
    data: Value,
    stamp: String,
    deleted_stamp: Option<String>,
}

struct SnAttachment {
    id: String,
    file_name: String,
    bytes: Vec<u8>,
}

struct SlackFile {
    name: String,
    bytes: Vec<u8>,
    updated: u64,
}

struct BoxItem {
    name: String,
    kind: String,
    parent: String,
    bytes: Vec<u8>,
    version: u64,
    deleted: bool,
}

struct BoxEvent {
    position: u64,
    event_type: String,
    item_id: String,
    item_type: String,
}

struct DbxFile {
    id: String,
    name: String,
    path_display: String,
    bytes: Vec<u8>,
    rev: u64,
    version: u64,
}

struct JiraIssue {
    key: String,
    project: String,
    summary: String,
    updated: String,
    attachments: BTreeMap<String, (String, Vec<u8>)>,
    deleted: bool,
}

struct ConfPage {
    id: String,
    space: String,
    title: String,
    when: String,
    version: u64,
    body: String,
    attachments: BTreeMap<String, (String, Vec<u8>)>,
}

struct GhRepo {
    full_name: String,
    default_branch: String,
}

struct GhIssue {
    number: u64,
    data: Value,
    updated: String,
}

struct GhFile {
    sha: String,
    bytes: Vec<u8>,
}

struct GlProject {
    id: u64,
    path: String,
    group: Option<String>,
    default_branch: String,
}

struct GlIssue {
    iid: u64,
    data: Value,
    updated: String,
}

struct EnterpriseState {
    kind: Kind,
    base: String,
    requests: Vec<RecordedRequest>,
    fail_next: VecDeque<u16>,
    token: Option<String>,
    page_size: usize,
    version: u64,
    sf_objects: BTreeMap<String, BTreeMap<String, SfRecord>>,
    sf_files: BTreeMap<String, Vec<u8>>,
    sn_tables: BTreeMap<String, BTreeMap<String, SnRecord>>,
    sn_attachments: BTreeMap<String, BTreeMap<String, SnAttachment>>,
    slack_channels: BTreeMap<String, String>,
    slack_users: BTreeMap<String, String>,
    slack_messages: BTreeMap<String, BTreeMap<String, (String, String)>>,
    slack_files: BTreeMap<String, SlackFile>,
    box_items: BTreeMap<String, BoxItem>,
    box_events: Vec<BoxEvent>,
    box_stream: u64,
    dbx_files: BTreeMap<String, DbxFile>,
    dbx_tombstones: BTreeMap<String, (String, String, String, u64)>,
    dbx_version: u64,
    jira_projects: Vec<String>,
    jira_issues: BTreeMap<String, JiraIssue>,
    confluence_spaces: Vec<String>,
    confluence_pages: BTreeMap<String, ConfPage>,
    gh_repos: Vec<GhRepo>,
    gh_issues: BTreeMap<(String, u64), GhIssue>,
    gh_pulls: BTreeMap<(String, u64), GhIssue>,
    gh_releases: BTreeMap<(String, u64), GhIssue>,
    gh_files: BTreeMap<(String, String), GhFile>,
    gh_lfs: BTreeMap<String, Vec<u8>>,
    gl_projects: BTreeMap<u64, GlProject>,
    gl_issues: BTreeMap<(u64, u64), GlIssue>,
    gl_mrs: BTreeMap<(u64, u64), GlIssue>,
    gl_releases: BTreeMap<(u64, String), Value>,
    gl_files: BTreeMap<(u64, String), Vec<u8>>,
    gl_lfs: BTreeMap<String, Vec<u8>>,
}

impl EnterpriseState {
    fn new(kind: Kind) -> Self {
        Self {
            kind,
            base: String::new(),
            requests: Vec::new(),
            fail_next: VecDeque::new(),
            token: None,
            page_size: 2,
            version: 0,
            sf_objects: BTreeMap::new(),
            sf_files: BTreeMap::new(),
            sn_tables: BTreeMap::new(),
            sn_attachments: BTreeMap::new(),
            slack_channels: BTreeMap::new(),
            slack_users: BTreeMap::new(),
            slack_messages: BTreeMap::new(),
            slack_files: BTreeMap::new(),
            box_items: BTreeMap::new(),
            box_events: Vec::new(),
            box_stream: 0,
            dbx_files: BTreeMap::new(),
            dbx_tombstones: BTreeMap::new(),
            dbx_version: 0,
            jira_projects: Vec::new(),
            jira_issues: BTreeMap::new(),
            confluence_spaces: Vec::new(),
            confluence_pages: BTreeMap::new(),
            gh_repos: Vec::new(),
            gh_issues: BTreeMap::new(),
            gh_pulls: BTreeMap::new(),
            gh_releases: BTreeMap::new(),
            gh_files: BTreeMap::new(),
            gh_lfs: BTreeMap::new(),
            gl_projects: BTreeMap::new(),
            gl_issues: BTreeMap::new(),
            gl_mrs: BTreeMap::new(),
            gl_releases: BTreeMap::new(),
            gl_files: BTreeMap::new(),
            gl_lfs: BTreeMap::new(),
        }
    }
}

impl MockHttpState for EnterpriseState {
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

macro_rules! mock_common {
    ($name:ident, $kind:expr) => {
        #[derive(Clone)]
        pub struct $name {
            base: String,
            state: Arc<Mutex<EnterpriseState>>,
        }

        impl $name {
            pub fn start() -> Self {
                let state = Arc::new(Mutex::new(EnterpriseState::new($kind)));
                let base = spawn_http_mock(Arc::clone(&state), handle_enterprise);
                state.lock().expect("mock state").base = base.clone();
                Self { base, state }
            }

            pub fn endpoint(&self) -> &str {
                &self.base
            }

            pub fn require_token(&self, token: &str) {
                self.state.lock().expect("mock state").token = Some(token.to_string());
            }

            pub fn fail_next(&self, status: u16, count: usize) {
                let mut state = self.state.lock().expect("mock state");
                for _ in 0..count {
                    state.fail_next.push_back(status);
                }
            }

            pub fn requests(&self) -> Vec<RecordedRequest> {
                self.state.lock().expect("mock state").requests.clone()
            }

            pub fn reset_requests(&self) {
                self.state.lock().expect("mock state").requests.clear();
            }

            pub fn set_page_size(&self, size: usize) {
                self.state.lock().expect("mock state").page_size = size.max(1);
            }
        }
    };
}

// ---------------------------------------------------------------------------
// Salesforce
// ---------------------------------------------------------------------------

mock_common!(MockSalesforce, Kind::Salesforce);

impl MockSalesforce {
    pub fn api_base(&self) -> String {
        format!("{}/services/data/v60.0", self.base)
    }

    pub fn put_record(&self, object: &str, id: &str, mut data: Value) -> String {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        let stamp = iso_stamp(state.version);
        let object_map = data.as_object_mut().expect("record object");
        object_map.insert("Id".to_string(), json!(id));
        object_map.insert("SystemModstamp".to_string(), json!(stamp));
        state
            .sf_objects
            .entry(object.to_string())
            .or_default()
            .insert(
                id.to_string(),
                SfRecord {
                    data,
                    stamp,
                    deleted: false,
                },
            );
        id.to_string()
    }

    pub fn delete_record(&self, object: &str, id: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        let stamp = iso_stamp(state.version);
        if let Some(record) = state
            .sf_objects
            .get_mut(object)
            .and_then(|records| records.get_mut(id))
        {
            record.deleted = true;
            record.stamp.clone_from(&stamp);
            if let Some(map) = record.data.as_object_mut() {
                map.insert("SystemModstamp".to_string(), json!(stamp));
                map.insert("IsDeleted".to_string(), json!(true));
            }
        }
    }

    pub fn put_content_version(&self, id: &str, title: &str, extension: &str, bytes: &[u8]) {
        self.state
            .lock()
            .expect("mock state")
            .sf_files
            .insert(id.to_string(), bytes.to_vec());
        self.put_record(
            "ContentVersion",
            id,
            json!({"Title": title, "FileExtension": extension, "Checksum": sha_hex(bytes)}),
        );
    }
}

fn handle_salesforce(
    stream: &mut dyn std::io::Write,
    state: &mut EnterpriseState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    let prefix = "/services/data/v60.0/";
    let rest = request
        .path
        .strip_prefix(prefix)
        .unwrap_or(request.path.as_str());
    if rest == "sobjects" {
        let mut names: Vec<String> = state.sf_objects.keys().cloned().collect();
        if !names.iter().any(|name| name == "ContentVersion") {
            names.push("ContentVersion".to_string());
        }
        let sobjects: Vec<Value> = names
            .iter()
            .map(|name| json!({"name": name, "label": name}))
            .collect();
        return respond_json(stream, 200, &json!({"sobjects": sobjects}));
    }
    if let Some(tail) = rest.strip_prefix("sobjects/") {
        if let Some((object_encoded, action)) = tail.split_once('/') {
            let object = percent_decode(object_encoded);
            if action == "describe" {
                return respond_json(
                    stream,
                    200,
                    &json!({
                        "name": object,
                        "fields": [
                            {"name": "Id"},
                            {"name": "SystemModstamp"},
                            {"name": "IsDeleted"}
                        ]
                    }),
                );
            }
            if let Some(id_encoded) = action.strip_suffix("/VersionData") {
                let id = percent_decode(id_encoded);
                if let Some(bytes) = state.sf_files.get(&id) {
                    return respond(stream, 200, vec![], bytes);
                }
                return respond_json(stream, 404, &json!([{"errorCode": "NOT_FOUND"}]));
            }
        }
    }
    if rest == "query" || rest == "queryAll" {
        let soql = request.query("q").unwrap_or("");
        let page: usize = request
            .query("page")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let object = soql
            .split(" FROM ")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .unwrap_or("");
        let deleted_query = soql.contains("IsDeleted = true");
        let cursor = soql.split("SystemModstamp > ").nth(1).map(|rest| {
            rest.split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|ch| ch == '\'' || ch == '"')
        });
        let mut records: Vec<(&String, &SfRecord)> = state
            .sf_objects
            .get(object)
            .map(|records| {
                records
                    .iter()
                    .filter(|(_, record)| record.deleted == deleted_query)
                    .filter(|(_, record)| {
                        cursor.is_none_or(|cursor| record.stamp.as_str() > cursor)
                    })
                    .collect()
            })
            .unwrap_or_default();
        records.sort_by(|a, b| (a.1.stamp.as_str(), a.0).cmp(&(b.1.stamp.as_str(), b.0)));
        let total = records.len();
        let page_size = state.page_size.max(1);
        let start = page * page_size;
        let end = (start + page_size).min(total);
        let items: Vec<Value> = if start >= total {
            Vec::new()
        } else {
            records[start..end]
                .iter()
                .map(|(id, record)| {
                    if deleted_query {
                        json!({"Id": id, "SystemModstamp": record.stamp, "IsDeleted": true})
                    } else {
                        record.data.clone()
                    }
                })
                .collect()
        };
        let done = end >= total;
        let mut body = json!({"totalSize": total, "done": done, "records": items});
        if !done {
            let next_page = page + 1;
            body["nextRecordsUrl"] =
                json!(format!("query?q={}&page={next_page}", url_encode(soql)));
        }
        return respond_json(stream, 200, &body);
    }
    respond_json(stream, 404, &json!([{"errorCode": "NOT_FOUND"}]))
}

// ---------------------------------------------------------------------------
// ServiceNow
// ---------------------------------------------------------------------------

mock_common!(MockServiceNow, Kind::ServiceNow);

impl MockServiceNow {
    pub fn api_base(&self) -> String {
        self.base.clone()
    }

    pub fn put_record(&self, table: &str, id: &str, mut data: Value) -> String {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        let stamp = sn_stamp(state.version);
        let map = data.as_object_mut().expect("record object");
        map.insert("sys_id".to_string(), json!(id));
        map.insert("sys_updated_on".to_string(), json!(stamp));
        state
            .sn_tables
            .entry(table.to_string())
            .or_default()
            .insert(
                id.to_string(),
                SnRecord {
                    data,
                    stamp,
                    deleted_stamp: None,
                },
            );
        id.to_string()
    }

    pub fn delete_record(&self, table: &str, id: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        let stamp = sn_stamp(state.version);
        if let Some(record) = state
            .sn_tables
            .get_mut(table)
            .and_then(|records| records.get_mut(id))
        {
            record.deleted_stamp = Some(stamp);
        }
    }

    pub fn put_attachment(
        &self,
        table: &str,
        record_id: &str,
        attachment_id: &str,
        file_name: &str,
        bytes: &[u8],
    ) {
        let mut state = self.state.lock().expect("mock state");
        state
            .sn_attachments
            .entry(record_id.to_string())
            .or_default()
            .insert(
                attachment_id.to_string(),
                SnAttachment {
                    id: attachment_id.to_string(),
                    file_name: file_name.to_string(),
                    bytes: bytes.to_vec(),
                },
            );
        let _ = table;
    }

    pub fn delete_attachment(&self, record_id: &str, attachment_id: &str) {
        self.state
            .lock()
            .expect("mock state")
            .sn_attachments
            .get_mut(record_id)
            .map(|map| map.remove(attachment_id));
    }
}

fn handle_servicenow(
    stream: &mut dyn std::io::Write,
    state: &mut EnterpriseState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    if let Some(rest) = request.path.strip_prefix("/api/now/table/") {
        let table = percent_decode(rest);
        let query = request.query("sysparm_query").unwrap_or("");
        let offset: usize = request
            .query("sysparm_offset")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let limit: usize = request
            .query("sysparm_limit")
            .and_then(|value| value.parse().ok())
            .unwrap_or(100)
            .min(state.page_size.max(1));
        if table == "sys_audit_delete" {
            let target = query
                .split('^')
                .find_map(|clause| clause.strip_prefix("tablename="))
                .unwrap_or("");
            let cursor = query
                .split('^')
                .find_map(|clause| clause.strip_prefix("sys_updated_on>="))
                .unwrap_or("");
            let mut rows: Vec<(String, Value)> = state
                .sn_tables
                .get(target)
                .map(|records| {
                    records
                        .iter()
                        .filter_map(|(id, record)| {
                            let stamp = record.deleted_stamp.as_ref()?;
                            if !cursor.is_empty() && stamp.as_str() < cursor {
                                return None;
                            }
                            Some((
                                stamp.clone(),
                                json!({
                                    "sys_id": format!("audit-{id}"),
                                    "documentkey": id,
                                    "tablename": target,
                                    "sys_updated_on": stamp,
                                }),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default();
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            let result: Vec<Value> = rows
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(|(_, value)| value)
                .collect();
            return respond_json(stream, 200, &json!({"result": result}));
        }
        let cursor = query
            .split('^')
            .find_map(|clause| clause.strip_prefix("sys_updated_on>="))
            .unwrap_or("");
        let mut rows: Vec<(&String, &SnRecord)> = state
            .sn_tables
            .get(&table)
            .map(|records| {
                records
                    .iter()
                    .filter(|(_, record)| record.deleted_stamp.is_none())
                    .filter(|(_, record)| cursor.is_empty() || record.stamp.as_str() >= cursor)
                    .collect()
            })
            .unwrap_or_default();
        rows.sort_by(|a, b| (a.1.stamp.as_str(), a.0).cmp(&(b.1.stamp.as_str(), b.0)));
        let result: Vec<Value> = rows
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|(_, record)| record.data.clone())
            .collect();
        return respond_json(stream, 200, &json!({"result": result}));
    }
    if request.path == "/api/now/attachment" {
        let query = request.query("sysparm_query").unwrap_or("");
        let record_id = query
            .split('^')
            .find_map(|clause| clause.strip_prefix("table_sys_id="))
            .unwrap_or("");
        let result: Vec<Value> = state
            .sn_attachments
            .get(record_id)
            .map(|attachments| {
                attachments
                    .values()
                    .map(|attachment| {
                        json!({
                            "sys_id": attachment.id,
                            "file_name": attachment.file_name,
                            "size_bytes": attachment.bytes.len().to_string(),
                            "table_sys_id": record_id,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        return respond_json(stream, 200, &json!({"result": result}));
    }
    if let Some(rest) = request.path.strip_prefix("/api/now/attachment/") {
        if let Some(id_encoded) = rest.strip_suffix("/file") {
            let id = percent_decode(id_encoded);
            for attachments in state.sn_attachments.values() {
                if let Some(attachment) = attachments.get(&id) {
                    return respond(stream, 200, vec![], &attachment.bytes);
                }
            }
            return respond_json(
                stream,
                404,
                &json!({"error": {"message": "Attachment not found"}}),
            );
        }
    }
    respond_json(stream, 404, &json!({"error": {"message": "Not found"}}))
}

// ---------------------------------------------------------------------------
// Slack
// ---------------------------------------------------------------------------

mock_common!(MockSlack, Kind::Slack);

impl MockSlack {
    pub fn api_base(&self) -> String {
        format!("{}/api", self.base)
    }

    pub fn put_channel(&self, id: &str, name: &str) {
        self.state
            .lock()
            .expect("mock state")
            .slack_channels
            .insert(id.to_string(), name.to_string());
    }

    pub fn delete_channel(&self, id: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.slack_channels.remove(id);
    }

    pub fn put_user(&self, id: &str, name: &str) {
        self.state
            .lock()
            .expect("mock state")
            .slack_users
            .insert(id.to_string(), name.to_string());
    }

    pub fn put_message(&self, channel: &str, ts: &str, user: &str, text: &str) {
        self.state
            .lock()
            .expect("mock state")
            .slack_messages
            .entry(channel.to_string())
            .or_default()
            .insert(ts.to_string(), (user.to_string(), text.to_string()));
    }

    pub fn put_file(&self, id: &str, name: &str, bytes: &[u8]) {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        let updated = state.version;
        state.slack_files.insert(
            id.to_string(),
            SlackFile {
                name: name.to_string(),
                bytes: bytes.to_vec(),
                updated,
            },
        );
    }

    pub fn delete_file(&self, id: &str) {
        self.state
            .lock()
            .expect("mock state")
            .slack_files
            .remove(id);
    }
}

fn slack_page(all: &[Value], cursor: Option<&str>, page_size: usize) -> (Vec<Value>, String) {
    let offset = cursor
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let end = (offset + page_size.max(1)).min(all.len());
    let slice = if offset >= all.len() {
        Vec::new()
    } else {
        all[offset..end].to_vec()
    };
    let next = if end < all.len() {
        end.to_string()
    } else {
        String::new()
    };
    (slice, next)
}

fn handle_slack(
    stream: &mut dyn std::io::Write,
    state: &mut EnterpriseState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    let method = request
        .path
        .strip_prefix("/api/")
        .unwrap_or(request.path.as_str());
    let cursor = request.query("cursor");
    match method {
        "conversations.list" => {
            let all: Vec<Value> = state
                .slack_channels
                .iter()
                .map(|(id, name)| json!({"id": id, "name": name}))
                .collect();
            let (slice, next) = slack_page(&all, cursor, state.page_size);
            respond_json(
                stream,
                200,
                &json!({
                    "ok": true,
                    "channels": slice,
                    "response_metadata": {"next_cursor": next},
                }),
            )
        }
        "users.list" => {
            let all: Vec<Value> = state
                .slack_users
                .iter()
                .map(|(id, name)| json!({"id": id, "name": name}))
                .collect();
            let (slice, next) = slack_page(&all, cursor, state.page_size);
            respond_json(
                stream,
                200,
                &json!({
                    "ok": true,
                    "members": slice,
                    "response_metadata": {"next_cursor": next},
                }),
            )
        }
        "conversations.history" => {
            let channel = request.query("channel").unwrap_or("");
            let oldest = request.query("oldest").unwrap_or("");
            let all: Vec<Value> = state
                .slack_messages
                .get(channel)
                .map(|messages| {
                    messages
                        .iter()
                        .filter(|(ts, _)| oldest.is_empty() || ts.as_str() > oldest)
                        .map(|(ts, (user, text))| json!({"ts": ts, "user": user, "text": text}))
                        .collect()
                })
                .unwrap_or_default();
            let (slice, next) = slack_page(&all, cursor, state.page_size);
            respond_json(
                stream,
                200,
                &json!({
                    "ok": true,
                    "messages": slice,
                    "has_more": !next.is_empty(),
                    "response_metadata": {"next_cursor": next},
                }),
            )
        }
        "files.list" => {
            let page: usize = request
                .query("page")
                .and_then(|value| value.parse().ok())
                .unwrap_or(1)
                .max(1);
            let all: Vec<Value> = state
                .slack_files
                .iter()
                .map(|(id, file)| {
                    json!({
                        "id": id,
                        "name": file.name,
                        "size": file.bytes.len(),
                        "updated": file.updated,
                        "url_private_download": format!("{}/api/files/{id}/download", state.base),
                    })
                })
                .collect();
            let total = all.len();
            let page_size = state.page_size.max(1);
            let start = (page - 1) * page_size;
            let end = (start + page_size).min(total);
            let slice: Vec<Value> = if start >= total {
                Vec::new()
            } else {
                all[start..end].to_vec()
            };
            let pages = total.div_ceil(page_size).max(1);
            respond_json(
                stream,
                200,
                &json!({
                    "ok": true,
                    "files": slice,
                    "paging": {"page": page, "pages": pages},
                }),
            )
        }
        _ => {
            if let Some(rest) = request.path.strip_prefix("/api/files/") {
                if let Some(id_encoded) = rest.strip_suffix("/download") {
                    let id = percent_decode(id_encoded);
                    if let Some(file) = state.slack_files.get(&id) {
                        return respond(stream, 200, vec![], &file.bytes);
                    }
                    return respond_json(
                        stream,
                        404,
                        &json!({"ok": false, "error": "file_not_found"}),
                    );
                }
            }
            respond_json(
                stream,
                404,
                &json!({"ok": false, "error": "unknown_method"}),
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Box
// ---------------------------------------------------------------------------

mock_common!(MockBox, Kind::Box);

impl MockBox {
    pub fn api_base(&self) -> String {
        format!("{}/2.0", self.base)
    }

    #[allow(clippy::unused_self)]
    fn push_event(&self, state: &mut EnterpriseState, event_type: &str, id: &str, kind: &str) {
        state.box_stream += 1;
        let position = state.box_stream;
        state.box_events.push(BoxEvent {
            position,
            event_type: event_type.to_string(),
            item_id: id.to_string(),
            item_type: kind.to_string(),
        });
    }

    pub fn put_folder(&self, id: &str, name: &str, parent: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        let version = state.version;
        state.box_items.insert(
            id.to_string(),
            BoxItem {
                name: name.to_string(),
                kind: "folder".to_string(),
                parent: parent.to_string(),
                bytes: Vec::new(),
                version,
                deleted: false,
            },
        );
    }

    pub fn put_file(&self, id: &str, name: &str, parent: &str, bytes: &[u8]) {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        let version = state.version;
        state.box_items.insert(
            id.to_string(),
            BoxItem {
                name: name.to_string(),
                kind: "file".to_string(),
                parent: parent.to_string(),
                bytes: bytes.to_vec(),
                version,
                deleted: false,
            },
        );
        drop(state);
        let mut state = self.state.lock().expect("mock state");
        self.push_event(&mut state, "ITEM_UPLOAD", id, "file");
    }

    pub fn update_file(&self, id: &str, bytes: &[u8]) {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        let version = state.version;
        if let Some(item) = state.box_items.get_mut(id) {
            item.bytes = bytes.to_vec();
            item.version = version;
        }
        self.push_event(&mut state, "ITEM_UPLOAD", id, "file");
    }

    pub fn move_file(&self, id: &str, parent: &str, name: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        let version = state.version;
        if let Some(item) = state.box_items.get_mut(id) {
            item.parent = parent.to_string();
            item.name = name.to_string();
            item.version = version;
        }
        self.push_event(&mut state, "ITEM_MOVE", id, "file");
    }

    pub fn delete_file(&self, id: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        let version = state.version;
        if let Some(item) = state.box_items.get_mut(id) {
            item.deleted = true;
            item.version = version;
        }
        self.push_event(&mut state, "ITEM_TRASH", id, "file");
    }
}

fn box_item_json(id: &str, item: &BoxItem) -> Value {
    let mut value = json!({
        "id": id,
        "name": item.name,
        "type": item.kind,
        "modified_at": format!("2024-01-01T00:00:{:02}Z", item.version % 60),
        "parent": {"id": item.parent, "type": "folder"},
    });
    if item.kind == "file" {
        value["size"] = json!(item.bytes.len());
        value["sha1"] = json!(sha_hex(&item.bytes));
    }
    value
}

fn handle_box(
    stream: &mut dyn std::io::Write,
    state: &mut EnterpriseState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    let rest = request
        .path
        .strip_prefix("/2.0/")
        .unwrap_or(request.path.as_str());
    if let Some(tail) = rest.strip_prefix("folders/") {
        if let Some((id_encoded, action)) = tail.split_once('/') {
            let id = percent_decode(id_encoded);
            if action == "items" {
                let offset: usize = request
                    .query("offset")
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(0);
                let mut entries: Vec<(&String, &BoxItem)> = state
                    .box_items
                    .iter()
                    .filter(|(_, item)| item.parent == id && !item.deleted)
                    .collect();
                entries.sort_by(|a, b| {
                    (a.1.kind.as_str(), a.1.name.as_str(), a.0.as_str()).cmp(&(
                        b.1.kind.as_str(),
                        b.1.name.as_str(),
                        b.0.as_str(),
                    ))
                });
                let total = entries.len();
                let page_size = state.page_size.max(1);
                let end = (offset + page_size).min(total);
                let slice: Vec<Value> = if offset >= total {
                    Vec::new()
                } else {
                    entries[offset..end]
                        .iter()
                        .map(|(id, item)| box_item_json(id, item))
                        .collect()
                };
                return respond_json(
                    stream,
                    200,
                    &json!({"entries": slice, "total_count": total}),
                );
            }
        }
        if let Some(id_encoded) = tail.strip_suffix("?fields=id,name,parent") {
            let id = percent_decode(id_encoded);
            if let Some(item) = state.box_items.get(&id).filter(|item| !item.deleted) {
                return respond_json(stream, 200, &box_item_json(&id, item));
            }
            return respond_json(stream, 404, &json!({"message": "Not found"}));
        }
        let id = percent_decode(tail.trim_end_matches("?fields=id,name,parent"));
        if let Some(item) = state.box_items.get(&id).filter(|item| !item.deleted) {
            return respond_json(stream, 200, &box_item_json(&id, item));
        }
        return respond_json(stream, 404, &json!({"message": "Not found"}));
    }
    if let Some(tail) = rest.strip_prefix("files/") {
        if let Some(id_encoded) = tail.strip_suffix("/content") {
            let id = percent_decode(id_encoded);
            if let Some(item) = state.box_items.get(&id).filter(|item| !item.deleted) {
                return respond(stream, 200, vec![], &item.bytes);
            }
            return respond_json(stream, 404, &json!({"message": "Not found"}));
        }
        let id = percent_decode(tail.split('?').next().unwrap_or(tail));
        if let Some(item) = state.box_items.get(&id).filter(|item| !item.deleted) {
            return respond_json(stream, 200, &box_item_json(&id, item));
        }
        return respond_json(stream, 404, &json!({"message": "Not found"}));
    }
    if rest == "events" {
        let position = request.query("stream_position").unwrap_or("now");
        if position == "now" {
            return respond_json(
                stream,
                200,
                &json!({"entries": [], "next_stream_position": state.box_stream.to_string()}),
            );
        }
        let cursor: u64 = position.parse().unwrap_or(0);
        let mut pending: Vec<&BoxEvent> = state
            .box_events
            .iter()
            .filter(|event| event.position > cursor)
            .collect();
        pending.sort_by_key(|event| event.position);
        let page_size = state.page_size.max(1);
        let slice = &pending[..pending.len().min(page_size)];
        let entries: Vec<Value> = slice
            .iter()
            .map(|event| {
                json!({
                    "event_type": event.event_type,
                    "source": {"id": event.item_id, "type": event.item_type},
                })
            })
            .collect();
        let next = slice
            .last()
            .map_or(state.box_stream, |event| event.position);
        return respond_json(
            stream,
            200,
            &json!({"entries": entries, "next_stream_position": next.to_string()}),
        );
    }
    respond_json(stream, 404, &json!({"message": "Not found"}))
}

// ---------------------------------------------------------------------------
// Dropbox
// ---------------------------------------------------------------------------

mock_common!(MockDropboxSource, Kind::Dropbox);

impl MockDropboxSource {
    pub fn api_base(&self) -> String {
        format!("{}/2", self.base)
    }

    pub fn put_file(&self, path: &str, bytes: &[u8]) -> String {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        state.dbx_version += 1;
        let version = state.dbx_version;
        let id = format!("id:dbx-{}", state.version);
        state.dbx_files.insert(
            path.to_lowercase(),
            DbxFile {
                id: id.clone(),
                name: path.rsplit('/').next().unwrap_or(path).to_string(),
                path_display: if path.starts_with('/') {
                    path.to_string()
                } else {
                    format!("/{path}")
                },
                bytes: bytes.to_vec(),
                rev: version,
                version,
            },
        );
        state.dbx_tombstones.remove(&path.to_lowercase());
        id
    }

    pub fn update_file(&self, path: &str, bytes: &[u8]) {
        let mut state = self.state.lock().expect("mock state");
        state.dbx_version += 1;
        let version = state.dbx_version;
        if let Some(file) = state.dbx_files.get_mut(&path.to_lowercase()) {
            file.bytes = bytes.to_vec();
            file.rev = version;
            file.version = version;
        }
    }

    pub fn delete_file(&self, path: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.dbx_version += 1;
        let version = state.dbx_version;
        if let Some(file) = state.dbx_files.remove(&path.to_lowercase()) {
            state.dbx_tombstones.insert(
                path.to_lowercase(),
                (file.id, path.to_lowercase(), path.to_string(), version),
            );
        }
    }
}

fn dbx_file_json(path_lower: &str, file: &DbxFile) -> Value {
    json!({
        ".tag": "file",
        "id": file.id,
        "name": file.name,
        "path_lower": path_lower,
        "path_display": file.path_display,
        "size": file.bytes.len(),
        "rev": file.rev.to_string(),
        "content_hash": sha_hex(&file.bytes),
    })
}

fn handle_dropbox(
    stream: &mut dyn std::io::Write,
    state: &mut EnterpriseState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    let path = request.path.as_str();
    if path == "/2/files/list_folder" {
        let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
        let root = body
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_lowercase();
        let mut entries: Vec<(&String, &DbxFile)> = state
            .dbx_files
            .iter()
            .filter(|(path_lower, _)| {
                root.is_empty()
                    || path_lower.as_str() == root.trim_start_matches('/')
                    || path_lower.starts_with(&format!("{}/", root.trim_start_matches('/')))
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        let page_size = state.page_size.max(1);
        let entries_json: Vec<Value> = entries
            .iter()
            .take(page_size)
            .map(|(path_lower, file)| dbx_file_json(path_lower, file))
            .collect();
        let has_more = entries.len() > page_size;
        let cursor = if has_more {
            format!("page:{}:{}:{}", page_size, state.dbx_version, root)
        } else {
            format!("cursor-{}", state.dbx_version)
        };
        return respond_json(
            stream,
            200,
            &json!({"entries": entries_json, "cursor": cursor, "has_more": has_more}),
        );
    }
    if path == "/2/files/list_folder/continue" {
        let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
        let cursor = body.get("cursor").and_then(Value::as_str).unwrap_or("");
        if let Some(rest) = cursor.strip_prefix("page:") {
            let parts: Vec<&str> = rest.splitn(3, ':').collect();
            let offset: usize = parts
                .first()
                .and_then(|value| value.parse().ok())
                .unwrap_or(0);
            let version: u64 = parts
                .get(1)
                .and_then(|value| value.parse().ok())
                .unwrap_or(0);
            let root = parts.get(2).copied().unwrap_or("");
            let mut entries: Vec<(&String, &DbxFile)> = state
                .dbx_files
                .iter()
                .filter(|(path_lower, _)| {
                    root.is_empty()
                        || path_lower.as_str() == root
                        || path_lower.starts_with(&format!("{root}/"))
                })
                .collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            let page_size = state.page_size.max(1);
            let end = (offset + page_size).min(entries.len());
            let slice: Vec<Value> = if offset >= entries.len() {
                Vec::new()
            } else {
                entries[offset..end]
                    .iter()
                    .map(|(path_lower, file)| dbx_file_json(path_lower, file))
                    .collect()
            };
            let has_more = end < entries.len();
            let cursor = if has_more {
                format!("page:{end}:{version}:{root}")
            } else {
                format!("cursor-{}", state.dbx_version)
            };
            return respond_json(
                stream,
                200,
                &json!({"entries": slice, "cursor": cursor, "has_more": has_more}),
            );
        }
        let since: u64 = cursor
            .strip_prefix("cursor-")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let mut entries: Vec<Value> = Vec::new();
        for (path_lower, file) in &state.dbx_files {
            if file.version > since {
                entries.push(dbx_file_json(path_lower, file));
            }
        }
        for (path_lower, (id, lower, display, version)) in &state.dbx_tombstones {
            if *version > since {
                entries.push(json!({
                    ".tag": "deleted",
                    "id": id,
                    "name": display.rsplit('/').next().unwrap_or(display),
                    "path_lower": lower,
                    "path_display": display,
                }));
                let _ = path_lower;
            }
        }
        return respond_json(
            stream,
            200,
            &json!({
                "entries": entries,
                "cursor": format!("cursor-{}", state.dbx_version),
                "has_more": false,
            }),
        );
    }
    if path == "/2/files/download" {
        let arg = request.header("dropbox-api-arg").unwrap_or("{}");
        let parsed: Value = serde_json::from_str(arg).unwrap_or(Value::Null);
        let target = parsed.get("path").and_then(Value::as_str).unwrap_or("");
        let lower = target.to_lowercase();
        let key = if lower.starts_with('/') {
            lower.clone()
        } else {
            format!("/{lower}")
        };
        if let Some(file) = state
            .dbx_files
            .get(&key)
            .or_else(|| state.dbx_files.get(&lower))
        {
            return respond(stream, 200, vec![], &file.bytes);
        }
        return respond_json(stream, 409, &json!({"error_summary": "path/not_found/.."}));
    }
    respond_json(stream, 404, &json!({"error_summary": "not_found"}))
}

// ---------------------------------------------------------------------------
// Jira
// ---------------------------------------------------------------------------

mock_common!(MockJira, Kind::Jira);

impl MockJira {
    pub fn api_base(&self) -> String {
        format!("{}/rest/api/3", self.base)
    }

    pub fn put_project(&self, key: &str) {
        let mut state = self.state.lock().expect("mock state");
        if !state.jira_projects.iter().any(|existing| existing == key) {
            state.jira_projects.push(key.to_string());
            state.jira_projects.sort();
        }
    }

    pub fn put_issue(&self, project: &str, key: &str, summary: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        let updated = jira_stamp(state.version);
        state.jira_issues.insert(
            key.to_string(),
            JiraIssue {
                key: key.to_string(),
                project: project.to_string(),
                summary: summary.to_string(),
                updated,
                attachments: BTreeMap::new(),
                deleted: false,
            },
        );
    }

    pub fn update_issue(&self, key: &str, summary: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        let updated = jira_stamp(state.version);
        if let Some(issue) = state.jira_issues.get_mut(key) {
            issue.summary = summary.to_string();
            issue.updated = updated;
        }
    }

    pub fn put_attachment(&self, key: &str, attachment_id: &str, filename: &str, bytes: &[u8]) {
        let mut state = self.state.lock().expect("mock state");
        if let Some(issue) = state.jira_issues.get_mut(key) {
            issue.attachments.insert(
                attachment_id.to_string(),
                (filename.to_string(), bytes.to_vec()),
            );
        }
    }

    pub fn delete_attachment(&self, key: &str, attachment_id: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        let updated = jira_stamp(state.version);
        if let Some(issue) = state.jira_issues.get_mut(key) {
            issue.attachments.remove(attachment_id);
            issue.updated = updated;
        }
    }
}

fn jira_issue_json(state: &EnterpriseState, issue: &JiraIssue) -> Value {
    let attachments: Vec<Value> = issue
        .attachments
        .iter()
        .map(|(id, (filename, bytes))| {
            json!({
                "id": id,
                "filename": filename,
                "size": bytes.len(),
                "content": format!("{}/rest/api/3/attachment/content/{id}", state.base),
            })
        })
        .collect();
    json!({
        "id": issue.key,
        "key": issue.key,
        "fields": {
            "project": {"key": issue.project},
            "summary": issue.summary,
            "description": format!("description of {}", issue.summary),
            "updated": issue.updated,
            "attachment": attachments,
        }
    })
}

fn handle_jira(
    stream: &mut dyn std::io::Write,
    state: &mut EnterpriseState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    let rest = request
        .path
        .strip_prefix("/rest/api/3/")
        .unwrap_or(request.path.as_str());
    if rest == "project" {
        let projects: Vec<Value> = state
            .jira_projects
            .iter()
            .map(|key| json!({"key": key}))
            .collect();
        return respond_json(stream, 200, &json!(projects));
    }
    if rest == "search" {
        let jql = request.query("jql").unwrap_or("");
        let project = jql
            .split("project = ")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .unwrap_or("");
        let cursor = jql
            .split("updated >= \"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap_or("");
        let start_at: usize = request
            .query("startAt")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let mut issues: Vec<&JiraIssue> = state
            .jira_issues
            .values()
            .filter(|issue| issue.project == project && !issue.deleted)
            .filter(|issue| cursor.is_empty() || issue.updated.as_str() >= cursor)
            .collect();
        issues.sort_by(|a, b| {
            (a.updated.as_str(), a.key.as_str()).cmp(&(b.updated.as_str(), b.key.as_str()))
        });
        let total = issues.len();
        let page_size = state.page_size.max(1);
        let end = (start_at + page_size).min(total);
        let slice: Vec<Value> = if start_at >= total {
            Vec::new()
        } else {
            issues[start_at..end]
                .iter()
                .map(|issue| jira_issue_json(state, issue))
                .collect()
        };
        return respond_json(
            stream,
            200,
            &json!({
                "startAt": start_at,
                "maxResults": page_size,
                "total": total,
                "issues": slice,
            }),
        );
    }
    if let Some(id_encoded) = rest.strip_prefix("attachment/content/") {
        let id = percent_decode(id_encoded);
        for issue in state.jira_issues.values() {
            if let Some((_, bytes)) = issue.attachments.get(&id) {
                return respond(stream, 200, vec![], bytes);
            }
        }
        return respond_json(stream, 404, &json!({"errorMessages": ["not found"]}));
    }
    respond_json(stream, 404, &json!({"errorMessages": ["not found"]}))
}

// ---------------------------------------------------------------------------
// Confluence
// ---------------------------------------------------------------------------

mock_common!(MockConfluence, Kind::Confluence);

impl MockConfluence {
    pub fn api_base(&self) -> String {
        format!("{}/wiki/rest/api", self.base)
    }

    pub fn put_space(&self, key: &str) {
        let mut state = self.state.lock().expect("mock state");
        if !state
            .confluence_spaces
            .iter()
            .any(|existing| existing == key)
        {
            state.confluence_spaces.push(key.to_string());
            state.confluence_spaces.sort();
        }
    }

    pub fn put_page(&self, space: &str, id: &str, title: &str, body: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        let version = state.version;
        let when = format!("{}:00.000Z", minute_stamp(version)).replace(' ', "T");
        state.confluence_pages.insert(
            id.to_string(),
            ConfPage {
                id: id.to_string(),
                space: space.to_string(),
                title: title.to_string(),
                when,
                version,
                body: body.to_string(),
                attachments: BTreeMap::new(),
            },
        );
    }

    pub fn update_page(&self, id: &str, title: &str, body: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        let version = state.version;
        let when = format!("{}:00.000Z", minute_stamp(version)).replace(' ', "T");
        if let Some(page) = state.confluence_pages.get_mut(id) {
            page.title = title.to_string();
            page.body = body.to_string();
            page.version = version;
            page.when = when;
        }
    }

    pub fn put_attachment(&self, page_id: &str, attachment_id: &str, title: &str, bytes: &[u8]) {
        let mut state = self.state.lock().expect("mock state");
        if let Some(page) = state.confluence_pages.get_mut(page_id) {
            page.attachments.insert(
                attachment_id.to_string(),
                (title.to_string(), bytes.to_vec()),
            );
        }
    }

    pub fn delete_attachment(&self, page_id: &str, attachment_id: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        let version = state.version;
        let when = format!("{}:00.000Z", minute_stamp(version)).replace(' ', "T");
        if let Some(page) = state.confluence_pages.get_mut(page_id) {
            page.attachments.remove(attachment_id);
            page.version = version;
            page.when = when;
        }
    }
}

fn confluence_page_json(page: &ConfPage) -> Value {
    json!({
        "id": page.id,
        "type": "page",
        "status": "current",
        "title": page.title,
        "space": {"key": page.space},
        "version": {"number": page.version, "when": page.when},
        "body": {"storage": {"value": page.body, "representation": "storage"}},
    })
}

fn handle_confluence(
    stream: &mut dyn std::io::Write,
    state: &mut EnterpriseState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    if let Some(rest) = request.path.strip_prefix("/wiki/download/attachments/") {
        let mut parts = rest.splitn(2, '/');
        let page_id = percent_decode(parts.next().unwrap_or(""));
        let title = percent_decode(parts.next().unwrap_or(""));
        if let Some(page) = state.confluence_pages.get(&page_id) {
            for (att_title, bytes) in page.attachments.values() {
                if att_title == &title {
                    return respond(stream, 200, vec![], bytes);
                }
            }
        }
        return respond_json(stream, 404, &json!({"message": "not found"}));
    }
    let rest = request
        .path
        .strip_prefix("/wiki/rest/api/")
        .unwrap_or(request.path.as_str());
    if rest == "space" {
        let start: usize = request
            .query("start")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let total = state.confluence_spaces.len();
        let page_size = state.page_size.max(1);
        let end = (start + page_size).min(total);
        let slice: Vec<Value> = if start >= total {
            Vec::new()
        } else {
            state.confluence_spaces[start..end]
                .iter()
                .map(|key| json!({"key": key, "name": key}))
                .collect()
        };
        return respond_json(
            stream,
            200,
            &json!({"results": slice, "size": slice.len(), "totalSize": total}),
        );
    }
    if rest == "search" {
        let cql = request.query("cql").unwrap_or("");
        let space = cql
            .split("space = \"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap_or("");
        let cursor = cql
            .split("lastmodified >= \"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap_or("");
        let start: usize = request
            .query("start")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let mut pages: Vec<&ConfPage> = state
            .confluence_pages
            .values()
            .filter(|page| page.space == space)
            .filter(|page| {
                if cursor.is_empty() {
                    true
                } else {
                    let minute = page
                        .when
                        .chars()
                        .take(16)
                        .collect::<String>()
                        .replace('T', " ");
                    minute.as_str() >= cursor
                }
            })
            .collect();
        pages.sort_by(|a, b| {
            (a.when.as_str(), a.id.as_str()).cmp(&(b.when.as_str(), b.id.as_str()))
        });
        let total = pages.len();
        let page_size = state.page_size.max(1);
        let end = (start + page_size).min(total);
        let results: Vec<Value> = if start >= total {
            Vec::new()
        } else {
            pages[start..end]
                .iter()
                .map(|page| json!({"content": confluence_page_json(page)}))
                .collect()
        };
        return respond_json(
            stream,
            200,
            &json!({"results": results, "size": results.len(), "totalSize": total}),
        );
    }
    if let Some(rest) = rest.strip_prefix("content/") {
        if let Some((id_encoded, _)) = rest.split_once("/child/attachment") {
            let page_id = percent_decode(id_encoded);
            let start: usize = request
                .query("start")
                .and_then(|value| value.parse().ok())
                .unwrap_or(0);
            let Some(page) = state.confluence_pages.get(&page_id) else {
                return respond_json(stream, 404, &json!({"message": "not found"}));
            };
            let all: Vec<(&String, &(String, Vec<u8>))> = page.attachments.iter().collect();
            let total = all.len();
            let page_size = state.page_size.max(1);
            let end = (start + page_size).min(total);
            let results: Vec<Value> = if start >= total {
                Vec::new()
            } else {
                all[start..end]
                    .iter()
                    .map(|(id, (title, bytes))| {
                        json!({
                            "id": id,
                            "title": title,
                            "extensions": {"fileSize": bytes.len()},
                            "_links": {
                                "download": format!("/wiki/download/attachments/{page_id}/{}", title),
                            }
                        })
                    })
                    .collect()
            };
            return respond_json(
                stream,
                200,
                &json!({"results": results, "size": results.len(), "totalSize": total}),
            );
        }
    }
    respond_json(stream, 404, &json!({"message": "not found"}))
}

// ---------------------------------------------------------------------------
// GitHub
// ---------------------------------------------------------------------------

mock_common!(MockGitHub, Kind::GitHub);

impl MockGitHub {
    #[allow(clippy::unused_self)]
    fn bump(&self, state: &mut EnterpriseState) -> String {
        state.version += 1;
        iso_stamp(state.version)
    }

    pub fn put_repo(&self, full_name: &str) {
        let mut state = self.state.lock().expect("mock state");
        if !state
            .gh_repos
            .iter()
            .any(|repo| repo.full_name == full_name)
        {
            state.gh_repos.push(GhRepo {
                full_name: full_name.to_string(),
                default_branch: "main".to_string(),
            });
            state.gh_repos.sort_by(|a, b| a.full_name.cmp(&b.full_name));
        }
    }

    pub fn put_issue(&self, repo: &str, number: u64, title: &str, body: &str) {
        let mut state = self.state.lock().expect("mock state");
        let updated = self.bump(&mut state);
        let data = json!({
            "id": number,
            "number": number,
            "title": title,
            "body": body,
            "state": "open",
            "updated_at": updated,
            "created_at": updated,
        });
        state.gh_issues.insert(
            (repo.to_string(), number),
            GhIssue {
                number,
                data,
                updated,
            },
        );
    }

    pub fn update_issue(&self, repo: &str, number: u64, title: &str, body: &str) {
        let mut state = self.state.lock().expect("mock state");
        let updated = self.bump(&mut state);
        if let Some(issue) = state.gh_issues.get_mut(&(repo.to_string(), number)) {
            issue.data["title"] = json!(title);
            issue.data["body"] = json!(body);
            issue.data["updated_at"] = json!(updated);
            issue.updated = updated;
        }
    }

    pub fn put_pull(&self, repo: &str, number: u64, title: &str) {
        let mut state = self.state.lock().expect("mock state");
        let updated = self.bump(&mut state);
        let data = json!({
            "id": number,
            "number": number,
            "title": title,
            "state": "open",
            "updated_at": updated,
        });
        state.gh_pulls.insert(
            (repo.to_string(), number),
            GhIssue {
                number,
                data,
                updated,
            },
        );
    }

    pub fn put_release(&self, repo: &str, id: u64, tag: &str) {
        let mut state = self.state.lock().expect("mock state");
        let updated = self.bump(&mut state);
        let data = json!({
            "id": id,
            "tag_name": tag,
            "name": tag,
            "updated_at": updated,
        });
        state.gh_releases.insert(
            (repo.to_string(), id),
            GhIssue {
                number: id,
                data,
                updated,
            },
        );
    }

    pub fn put_file(&self, repo: &str, path: &str, bytes: &[u8]) {
        let mut state = self.state.lock().expect("mock state");
        state.gh_files.insert(
            (repo.to_string(), path.to_string()),
            GhFile {
                sha: sha_hex(bytes),
                bytes: bytes.to_vec(),
            },
        );
    }

    pub fn delete_file(&self, repo: &str, path: &str) {
        self.state
            .lock()
            .expect("mock state")
            .gh_files
            .remove(&(repo.to_string(), path.to_string()));
    }

    pub fn put_lfs_file(&self, repo: &str, path: &str, bytes: &[u8]) -> String {
        let mut state = self.state.lock().expect("mock state");
        let oid = sha_hex(bytes);
        let pointer = format!(
            "version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize {}\n",
            bytes.len()
        );
        state.gh_lfs.insert(oid.clone(), bytes.to_vec());
        state.gh_files.insert(
            (repo.to_string(), path.to_string()),
            GhFile {
                sha: sha_hex(pointer.as_bytes()),
                bytes: pointer.into_bytes(),
            },
        );
        oid
    }
}

fn gh_issue_page(items: &[&GhIssue], request: &RecordedRequest, page_size: usize) -> Vec<Value> {
    let page: usize = request
        .query("page")
        .and_then(|value| value.parse().ok())
        .unwrap_or(1)
        .max(1);
    let start = (page - 1) * page_size;
    if start >= items.len() {
        return Vec::new();
    }
    let end = (start + page_size).min(items.len());
    items[start..end]
        .iter()
        .map(|issue| issue.data.clone())
        .collect()
}

fn handle_github(
    stream: &mut dyn std::io::Write,
    state: &mut EnterpriseState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    let method = request.method.as_str();
    let path = request.path.as_str();
    if path == "/user/repos" || path.starts_with("/orgs/") {
        let page: usize = request
            .query("page")
            .and_then(|value| value.parse().ok())
            .unwrap_or(1)
            .max(1);
        let start = (page - 1) * state.page_size.max(1);
        let repos: Vec<Value> = state
            .gh_repos
            .iter()
            .skip(start)
            .take(state.page_size.max(1))
            .enumerate()
            .map(|(index, repo)| {
                json!({
                    "id": start + index + 1,
                    "full_name": repo.full_name,
                    "name": repo.full_name.split('/').nth(1).unwrap_or(&repo.full_name),
                    "default_branch": repo.default_branch,
                })
            })
            .collect();
        return respond_json(stream, 200, &json!(repos));
    }
    if let Some(rest) = path.strip_prefix("/lfs/") {
        let oid = percent_decode(rest);
        if let Some(bytes) = state.gh_lfs.get(&oid) {
            return respond(stream, 200, vec![], bytes);
        }
        return respond_json(stream, 404, &json!({"message": "Not Found"}));
    }
    if let Some(rest) = path.strip_prefix("/repos/") {
        let mut parts = rest.splitn(3, '/');
        let owner = parts.next().unwrap_or("");
        let mut repo = parts.next().unwrap_or("").to_string();
        let tail = parts.next().unwrap_or("");
        if tail == "info/lfs/objects/batch" {
            if let Some(stripped) = repo.strip_suffix(".git") {
                repo = stripped.to_string();
            }
        }
        let full = format!("{owner}/{repo}");
        if tail.is_empty() {
            let Some(found) = state.gh_repos.iter().find(|r| r.full_name == full) else {
                return respond_json(stream, 404, &json!({"message": "Not Found"}));
            };
            return respond_json(
                stream,
                200,
                &json!({
                    "id": 1,
                    "full_name": full,
                    "name": repo,
                    "default_branch": found.default_branch,
                }),
            );
        }
        if tail == "info/lfs/objects/batch" && method == "POST" {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
            let oid = body
                .get("objects")
                .and_then(Value::as_array)
                .and_then(|objects| objects.first())
                .and_then(|object| object.get("oid"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let size = state.gh_lfs.get(oid).map_or(0, Vec::len);
            return respond_json(
                stream,
                200,
                &json!({
                    "transfer": "basic",
                    "objects": [{
                        "oid": oid,
                        "size": size,
                        "actions": {
                            "download": {"href": format!("{}/lfs/{oid}", state.base)}
                        }
                    }]
                }),
            );
        }
        if tail == "issues" {
            let since = request.query("since").unwrap_or("");
            let mut items: Vec<&GhIssue> = state
                .gh_issues
                .iter()
                .filter(|((repo_key, _), _)| repo_key == &full)
                .map(|(_, issue)| issue)
                .filter(|issue| since.is_empty() || issue.updated.as_str() >= since)
                .collect();
            items.sort_by(|a, b| {
                (a.updated.as_str(), a.number).cmp(&(b.updated.as_str(), b.number))
            });
            let page = gh_issue_page(&items, request, state.page_size.max(1));
            return respond_json(stream, 200, &json!(page));
        }
        if tail == "pulls" {
            let mut items: Vec<&GhIssue> = state
                .gh_pulls
                .iter()
                .filter(|((repo_key, _), _)| repo_key == &full)
                .map(|(_, issue)| issue)
                .collect();
            items.sort_by(|a, b| {
                (a.updated.as_str(), a.number).cmp(&(b.updated.as_str(), b.number))
            });
            let page = gh_issue_page(&items, request, state.page_size.max(1));
            return respond_json(stream, 200, &json!(page));
        }
        if tail == "releases" {
            let mut items: Vec<&GhIssue> = state
                .gh_releases
                .iter()
                .filter(|((repo_key, _), _)| repo_key == &full)
                .map(|(_, issue)| issue)
                .collect();
            items.sort_by(|a, b| {
                (a.updated.as_str(), a.number).cmp(&(b.updated.as_str(), b.number))
            });
            let page = gh_issue_page(&items, request, state.page_size.max(1));
            return respond_json(stream, 200, &json!(page));
        }
        if let Some(branch) = tail.strip_prefix("git/trees/") {
            let _ = branch;
            let mut files: Vec<(&String, &GhFile)> = state
                .gh_files
                .iter()
                .filter(|((repo_key, _), _)| repo_key == &full)
                .map(|((_, path), file)| (path, file))
                .collect();
            files.sort_by(|a, b| a.0.cmp(b.0));
            let tree: Vec<Value> = files
                .iter()
                .map(|(path, file)| {
                    json!({
                        "path": path,
                        "mode": "100644",
                        "type": "blob",
                        "sha": file.sha,
                        "size": file.bytes.len(),
                    })
                })
                .collect();
            return respond_json(
                stream,
                200,
                &json!({"sha": "tree-sha", "truncated": false, "tree": tree}),
            );
        }
        if let Some(sha) = tail.strip_prefix("git/blobs/") {
            let sha = percent_decode(sha);
            for ((repo_key, _), file) in &state.gh_files {
                if repo_key == &full && file.sha == sha {
                    return respond_json(
                        stream,
                        200,
                        &json!({
                            "sha": sha,
                            "encoding": "base64",
                            "content": base64_encode(&file.bytes),
                        }),
                    );
                }
            }
            return respond_json(stream, 404, &json!({"message": "Not Found"}));
        }
    }
    respond_json(stream, 404, &json!({"message": "Not Found"}))
}

// ---------------------------------------------------------------------------
// GitLab
// ---------------------------------------------------------------------------

mock_common!(MockGitLab, Kind::GitLab);

impl MockGitLab {
    pub fn api_base(&self) -> String {
        format!("{}/api/v4", self.base)
    }

    pub fn put_project(&self, id: u64, path: &str, group: Option<&str>) {
        self.state.lock().expect("mock state").gl_projects.insert(
            id,
            GlProject {
                id,
                path: path.to_string(),
                group: group.map(str::to_string),
                default_branch: "main".to_string(),
            },
        );
    }

    pub fn put_issue(&self, project_id: u64, iid: u64, title: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        let updated = iso_stamp(state.version);
        let data = json!({
            "id": iid,
            "iid": iid,
            "project_id": project_id,
            "title": title,
            "state": "opened",
            "updated_at": updated,
        });
        state
            .gl_issues
            .insert((project_id, iid), GlIssue { iid, data, updated });
    }

    pub fn update_issue(&self, project_id: u64, iid: u64, title: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        let updated = iso_stamp(state.version);
        if let Some(issue) = state.gl_issues.get_mut(&(project_id, iid)) {
            issue.data["title"] = json!(title);
            issue.data["updated_at"] = json!(updated);
            issue.updated = updated;
        }
    }

    pub fn put_merge_request(&self, project_id: u64, iid: u64, title: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        let updated = iso_stamp(state.version);
        let data = json!({
            "id": iid,
            "iid": iid,
            "project_id": project_id,
            "title": title,
            "state": "opened",
            "updated_at": updated,
        });
        state
            .gl_mrs
            .insert((project_id, iid), GlIssue { iid, data, updated });
    }

    pub fn put_release(&self, project_id: u64, tag: &str, name: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.version += 1;
        let updated = iso_stamp(state.version);
        state.gl_releases.insert(
            (project_id, tag.to_string()),
            json!({
                "tag_name": tag,
                "name": name,
                "released_at": updated,
                "updated_at": updated,
            }),
        );
    }

    pub fn put_file(&self, project_id: u64, path: &str, bytes: &[u8]) {
        self.state
            .lock()
            .expect("mock state")
            .gl_files
            .insert((project_id, path.to_string()), bytes.to_vec());
    }

    pub fn delete_file(&self, project_id: u64, path: &str) {
        self.state
            .lock()
            .expect("mock state")
            .gl_files
            .remove(&(project_id, path.to_string()));
    }

    pub fn put_lfs_file(&self, project_id: u64, path: &str, bytes: &[u8]) -> String {
        let mut state = self.state.lock().expect("mock state");
        let oid = sha_hex(bytes);
        let pointer = format!(
            "version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize {}\n",
            bytes.len()
        );
        state.gl_lfs.insert(oid.clone(), bytes.to_vec());
        state
            .gl_files
            .insert((project_id, path.to_string()), pointer.into_bytes());
        oid
    }
}

fn gl_project_json(project: &GlProject) -> Value {
    json!({
        "id": project.id,
        "path_with_namespace": project.path,
        "default_branch": project.default_branch,
    })
}

fn gl_page_slice<T: Clone>(items: &[T], page: usize, page_size: usize) -> Vec<T> {
    let start = (page.saturating_sub(1)) * page_size;
    if start >= items.len() {
        return Vec::new();
    }
    let end = (start + page_size).min(items.len());
    items[start..end].to_vec()
}

fn gl_page(request: &RecordedRequest) -> usize {
    request
        .query("page")
        .and_then(|value| value.parse().ok())
        .unwrap_or(1)
        .max(1)
}

fn handle_gitlab(
    stream: &mut dyn std::io::Write,
    state: &mut EnterpriseState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    let raw = request.raw_path.as_str();
    if let Some(rest) = raw.strip_prefix("/gl-lfs/") {
        let oid = percent_decode(rest);
        if let Some(bytes) = state.gl_lfs.get(&oid) {
            return respond(stream, 200, vec![], bytes);
        }
        return respond_json(stream, 404, &json!({"message": "404 Not Found"}));
    }
    if let Some(before) = raw.split(".git/info/lfs/objects/batch").next() {
        if raw.ends_with(".git/info/lfs/objects/batch") {
            let path = percent_decode(before.trim_start_matches('/'));
            let Some(project) = state.gl_projects.values().find(|p| p.path == path) else {
                return respond_json(stream, 404, &json!({"message": "404 Project Not Found"}));
            };
            let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
            let oid = body
                .get("objects")
                .and_then(Value::as_array)
                .and_then(|objects| objects.first())
                .and_then(|object| object.get("oid"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let size = state.gl_lfs.get(oid).map_or(0, Vec::len);
            let _ = project;
            return respond_json(
                stream,
                200,
                &json!({
                    "transfer": "basic",
                    "objects": [{
                        "oid": oid,
                        "size": size,
                        "actions": {
                            "download": {"href": format!("{}/gl-lfs/{oid}", state.base)}
                        }
                    }]
                }),
            );
        }
    }
    if let Some(rest) = raw.strip_prefix("/api/v4/groups/") {
        let group_encoded = rest.split("/projects").next().unwrap_or("");
        let group = percent_decode(group_encoded);
        let mut projects: Vec<&GlProject> = state
            .gl_projects
            .values()
            .filter(|project| project.group.as_deref() == Some(group.as_str()))
            .collect();
        projects.sort_by(|a, b| a.path.cmp(&b.path));
        let page = gl_page(request);
        let values: Vec<Value> = gl_page_slice(&projects, page, state.page_size.max(1))
            .iter()
            .map(|project| gl_project_json(project))
            .collect();
        return respond_json(stream, 200, &json!(values));
    }
    if raw == "/api/v4/projects" || raw.starts_with("/api/v4/projects?") {
        let mut projects: Vec<&GlProject> = state.gl_projects.values().collect();
        projects.sort_by(|a, b| a.path.cmp(&b.path));
        let page = gl_page(request);
        let values: Vec<Value> = gl_page_slice(&projects, page, state.page_size.max(1))
            .iter()
            .map(|project| gl_project_json(project))
            .collect();
        return respond_json(stream, 200, &json!(values));
    }
    if let Some(rest) = raw.strip_prefix("/api/v4/projects/") {
        let (token_raw, tail) = rest.split_once('/').unwrap_or((rest, ""));
        let token = percent_decode(token_raw);
        let project = token
            .parse::<u64>()
            .ok()
            .and_then(|id| state.gl_projects.get(&id))
            .or_else(|| {
                state
                    .gl_projects
                    .values()
                    .find(|project| project.path == token)
            });
        let Some(project) = project else {
            return respond_json(stream, 404, &json!({"message": "404 Project Not Found"}));
        };
        let project_id = project.id;
        if tail.is_empty() {
            return respond_json(stream, 200, &gl_project_json(project));
        }
        if tail.starts_with("issues") {
            let cursor = request.query("updated_after").unwrap_or("");
            let mut items: Vec<&GlIssue> = state
                .gl_issues
                .iter()
                .filter(|((pid, _), _)| *pid == project_id)
                .map(|(_, issue)| issue)
                .filter(|issue| cursor.is_empty() || issue.updated.as_str() >= cursor)
                .collect();
            items.sort_by(|a, b| (a.updated.as_str(), a.iid).cmp(&(b.updated.as_str(), b.iid)));
            let page = gl_page(request);
            let values: Vec<Value> = gl_page_slice(&items, page, state.page_size.max(1))
                .iter()
                .map(|issue| issue.data.clone())
                .collect();
            return respond_json(stream, 200, &json!(values));
        }
        if tail.starts_with("merge_requests") {
            let cursor = request.query("updated_after").unwrap_or("");
            let mut items: Vec<&GlIssue> = state
                .gl_mrs
                .iter()
                .filter(|((pid, _), _)| *pid == project_id)
                .map(|(_, issue)| issue)
                .filter(|issue| cursor.is_empty() || issue.updated.as_str() >= cursor)
                .collect();
            items.sort_by(|a, b| (a.updated.as_str(), a.iid).cmp(&(b.updated.as_str(), b.iid)));
            let page = gl_page(request);
            let values: Vec<Value> = gl_page_slice(&items, page, state.page_size.max(1))
                .iter()
                .map(|issue| issue.data.clone())
                .collect();
            return respond_json(stream, 200, &json!(values));
        }
        if tail.starts_with("releases") {
            let items: Vec<&Value> = state
                .gl_releases
                .iter()
                .filter(|((pid, _), _)| *pid == project_id)
                .map(|(_, release)| release)
                .collect();
            let page = gl_page(request);
            let values: Vec<Value> = gl_page_slice(&items, page, state.page_size.max(1))
                .into_iter()
                .cloned()
                .collect();
            return respond_json(stream, 200, &json!(values));
        }
        if tail.starts_with("repository/tree") {
            let mut files: Vec<(&String, &Vec<u8>)> = state
                .gl_files
                .iter()
                .filter(|((pid, _), _)| *pid == project_id)
                .map(|((_, path), bytes)| (path, bytes))
                .collect();
            files.sort_by(|a, b| a.0.cmp(b.0));
            let page = gl_page(request);
            let entries: Vec<Value> = gl_page_slice(&files, page, state.page_size.max(1))
                .iter()
                .map(|(path, bytes)| {
                    json!({
                        "id": sha_hex(path.as_bytes()),
                        "name": path.rsplit('/').next().unwrap_or(path),
                        "type": "blob",
                        "path": path,
                        "mode": "100644",
                        "size": bytes.len(),
                    })
                })
                .collect();
            return respond_json(stream, 200, &json!(entries));
        }
        if let Some(rest) = tail.strip_prefix("repository/files/") {
            if let Some(path_encoded) = rest.strip_suffix("/raw") {
                let path = percent_decode(path_encoded);
                if let Some(bytes) = state.gl_files.get(&(project_id, path)) {
                    return respond(stream, 200, vec![], bytes);
                }
                return respond_json(stream, 404, &json!({"message": "404 File Not Found"}));
            }
        }
    }
    respond_json(stream, 404, &json!({"message": "404 Not Found"}))
}

fn handle_enterprise(
    stream: &mut dyn std::io::Write,
    state: &mut EnterpriseState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    match state.kind {
        Kind::Salesforce => handle_salesforce(stream, state, request),
        Kind::ServiceNow => handle_servicenow(stream, state, request),
        Kind::Slack => handle_slack(stream, state, request),
        Kind::Box => handle_box(stream, state, request),
        Kind::Dropbox => handle_dropbox(stream, state, request),
        Kind::Jira => handle_jira(stream, state, request),
        Kind::Confluence => handle_confluence(stream, state, request),
        Kind::GitHub => handle_github(stream, state, request),
        Kind::GitLab => handle_gitlab(stream, state, request),
    }
}
