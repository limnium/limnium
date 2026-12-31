//! In-process mock identity providers for #298 tests: Microsoft Graph /
//! Entra ID (with `$delta` + `@removed`), Okta, Google Workspace
//! Directory (paged), and a minimal LDAP v3 server (BER over TCP,
//! simple bind, subtree search, `uSNChanged` incremental filter, and
//! `isDeleted` tombstones). Std TCP only; no external services.

#![allow(
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::field_reassign_with_default,
    clippy::uninlined_format_args,
    clippy::bool_assert_comparison,
    clippy::assert_is_empty
)]
#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

use super::{respond, respond_json, spawn_http_mock, MockHttpState, RecordedRequest};
use limnium_core::identity::ldap::tlv;

// ---------------------------------------------------------------------------
// Microsoft Graph / Entra ID mock
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct DeltaObject {
    id: String,
    value: Value,
    version: u64,
    deleted: bool,
}

#[derive(Default)]
struct MockGraphState {
    requests: Vec<RecordedRequest>,
    fail_next: VecDeque<u16>,
    token: Option<String>,
    users: BTreeMap<String, DeltaObject>,
    groups: BTreeMap<String, DeltaObject>,
    user_version: u64,
    group_version: u64,
    collections: BTreeMap<String, BTreeMap<String, Value>>,
}

impl MockHttpState for MockGraphState {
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
        path == "/token"
    }
}

#[derive(Clone)]
pub struct MockGraph {
    base: String,
    state: Arc<Mutex<MockGraphState>>,
}

impl MockGraph {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(MockGraphState::default()));
        let base = spawn_http_mock(Arc::clone(&state), handle_graph);
        Self { base, state }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn token_url(&self) -> String {
        format!("{}/token", self.base)
    }

    pub fn require_token(&self, token: &str) {
        self.state.lock().expect("graph state").token = Some(token.to_string());
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.state.lock().expect("graph state").requests.clone()
    }

    pub fn reset_requests(&self) {
        self.state.lock().expect("graph state").requests.clear();
    }

    fn next_user_version(state: &mut MockGraphState) -> u64 {
        state.user_version += 1;
        state.user_version
    }

    fn next_group_version(state: &mut MockGraphState) -> u64 {
        state.group_version += 1;
        state.group_version
    }

    pub fn put_user(&self, id: &str, display_name: &str) {
        let mut state = self.state.lock().expect("graph state");
        let version = Self::next_user_version(&mut state);
        let value = json!({
            "id": id,
            "displayName": display_name,
            "userPrincipalName": format!("{id}@example.test"),
            "accountEnabled": true,
            "@odata.etag": format!("W/\"{version}\""),
            "passwordProfile": {"password": "Graph-Password-Not-Leaked", "forceChangePasswordNextSignIn": true},
        });
        state.users.insert(
            id.to_string(),
            DeltaObject {
                id: id.to_string(),
                value,
                version,
                deleted: false,
            },
        );
    }

    pub fn update_user(&self, id: &str, display_name: &str) {
        let mut state = self.state.lock().expect("graph state");
        let version = Self::next_user_version(&mut state);
        if let Some(user) = state.users.get_mut(id) {
            user.version = version;
            user.value["displayName"] = Value::String(display_name.to_string());
            user.value["@odata.etag"] = Value::String(format!("W/\"{version}\""));
        }
    }

    pub fn delete_user(&self, id: &str) {
        let mut state = self.state.lock().expect("graph state");
        let version = Self::next_user_version(&mut state);
        if let Some(user) = state.users.get_mut(id) {
            user.version = version;
            user.deleted = true;
        }
    }

    pub fn put_group(&self, id: &str, display_name: &str) {
        let mut state = self.state.lock().expect("graph state");
        let version = Self::next_group_version(&mut state);
        let value = json!({
            "id": id,
            "displayName": display_name,
            "mailNickname": id,
            "securityEnabled": true,
        });
        state.groups.insert(
            id.to_string(),
            DeltaObject {
                id: id.to_string(),
                value,
                version,
                deleted: false,
            },
        );
    }

    pub fn delete_group(&self, id: &str) {
        let mut state = self.state.lock().expect("graph state");
        let version = Self::next_group_version(&mut state);
        if let Some(group) = state.groups.get_mut(id) {
            group.version = version;
            group.deleted = true;
        }
    }

    fn put_full(&self, collection: &str, id: &str, value: Value) {
        let mut state = self.state.lock().expect("graph state");
        state
            .collections
            .entry(collection.to_string())
            .or_default()
            .insert(id.to_string(), value);
    }

    pub fn remove_full(&self, collection: &str, id: &str) {
        let mut state = self.state.lock().expect("graph state");
        if let Some(map) = state.collections.get_mut(collection) {
            map.remove(id);
        }
    }

    pub fn put_application(&self, id: &str, display_name: &str) {
        self.put_full(
            "applications",
            id,
            json!({
                "id": id,
                "displayName": display_name,
                "passwordCredentials": [{"keyId": format!("{id}-key"), "secretText": "Graph-App-Secret-Not-Leaked"}],
            }),
        );
    }

    pub fn put_service_principal(&self, id: &str, display_name: &str) {
        self.put_full(
            "servicePrincipals",
            id,
            json!({"id": id, "displayName": display_name, "appId": format!("app-{id}")}),
        );
    }

    pub fn put_role(&self, id: &str, display_name: &str) {
        self.put_full(
            "directoryRoles",
            id,
            json!({"id": id, "displayName": display_name, "roleTemplateId": format!("tpl-{id}")}),
        );
    }

    pub fn put_policy(&self, id: &str, display_name: &str) {
        self.put_full(
            "policies",
            id,
            json!({"id": id, "displayName": display_name, "policyType": "custom"}),
        );
    }

    pub fn put_role_assignment(&self, id: &str, role_id: &str, principal_id: &str) {
        self.put_full(
            "roleManagement/directory/roleAssignments",
            id,
            json!({
                "id": id,
                "roleDefinitionId": role_id,
                "principalId": principal_id,
                "directoryScopeId": "/",
            }),
        );
    }

    pub fn put_app_assignment(&self, id: &str, principal_id: &str, app_id: &str) {
        self.put_full(
            "appRoleAssignments",
            id,
            json!({"id": id, "principalId": principal_id, "resourceId": app_id, "appRoleId": "role-1"}),
        );
    }
}

fn delta_page(
    objects: &BTreeMap<String, DeltaObject>,
    version: u64,
    token: u64,
    collection: &str,
) -> Value {
    let mut items = Vec::new();
    for object in objects.values() {
        let include = if token == 0 {
            !object.deleted
        } else {
            object.version > token
        };
        if !include {
            continue;
        }
        if object.deleted {
            if token > 0 {
                items.push(json!({"id": object.id, "@removed": {"reason": "deleted"}}));
            }
        } else {
            items.push(object.value.clone());
        }
    }
    json!({
        "value": items,
        "@odata.deltaLink": format!("/v1.0/{collection}/delta?token={version}"),
    })
}

fn handle_graph(
    stream: &mut dyn Write,
    state: &mut MockGraphState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    let method = request.method.as_str();
    let path = request.path.as_str();
    if path == "/token" && method == "POST" {
        return respond_json(
            stream,
            200,
            &json!({"access_token": "graph-client-token", "expires_in": 3600}),
        );
    }
    if method == "GET" {
        if path == "/v1.0/users/delta" {
            let token = request
                .query("token")
                .and_then(|t| t.parse::<u64>().ok())
                .unwrap_or(0);
            return respond_json(
                stream,
                200,
                &delta_page(&state.users, state.user_version, token, "users"),
            );
        }
        if path == "/v1.0/groups/delta" {
            let token = request
                .query("token")
                .and_then(|t| t.parse::<u64>().ok())
                .unwrap_or(0);
            return respond_json(
                stream,
                200,
                &delta_page(&state.groups, state.group_version, token, "groups"),
            );
        }
        let collection = path.strip_prefix("/v1.0/").unwrap_or("");
        if state.collections.contains_key(collection) {
            let values: Vec<Value> = state
                .collections
                .get(collection)
                .map(|map| map.values().cloned().collect())
                .unwrap_or_default();
            return respond_json(stream, 200, &json!({"value": values}));
        }
        if matches!(
            collection,
            "applications"
                | "servicePrincipals"
                | "directoryRoles"
                | "roleManagement/directory/roleAssignments"
                | "appRoleAssignments"
                | "policies"
        ) {
            return respond_json(stream, 200, &json!({"value": []}));
        }
        return respond_json(
            stream,
            404,
            &json!({"error": {"code": "NotFound", "message": path}}),
        );
    }
    // Graph apply: record and echo.
    if matches!(method, "POST" | "PATCH" | "DELETE") {
        let status = match method {
            "POST" => 201,
            "DELETE" => 204,
            _ => 200,
        };
        let body = if method == "DELETE" {
            b"".to_vec()
        } else {
            json!({"id": "applied"}).to_string().into_bytes()
        };
        return respond(
            stream,
            status,
            vec![("Content-Type".to_string(), "application/json".to_string())],
            &body,
        );
    }
    respond_json(stream, 405, &json!({"error": {"code": "MethodNotAllowed"}}))
}

// ---------------------------------------------------------------------------
// Okta mock
// ---------------------------------------------------------------------------

struct MockOktaState {
    requests: Vec<RecordedRequest>,
    fail_next: VecDeque<u16>,
    token: Option<String>,
    users: BTreeMap<String, Value>,
    groups: BTreeMap<String, Value>,
    apps: BTreeMap<String, Value>,
    policies: BTreeMap<String, Value>,
    roles: BTreeMap<String, Value>,
}

impl MockHttpState for MockOktaState {
    fn requests_mut(&mut self) -> &mut Vec<RecordedRequest> {
        &mut self.requests
    }
    fn fail_next_mut(&mut self) -> &mut VecDeque<u16> {
        &mut self.fail_next
    }
    fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }
    fn authorization_value(&self, token: &str) -> String {
        format!("SSWS {token}")
    }
}

#[derive(Clone)]
pub struct MockOkta {
    base: String,
    state: Arc<Mutex<MockOktaState>>,
}

impl MockOkta {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(MockOktaState {
            requests: Vec::new(),
            fail_next: VecDeque::new(),
            token: None,
            users: BTreeMap::new(),
            groups: BTreeMap::new(),
            apps: BTreeMap::new(),
            policies: BTreeMap::new(),
            roles: BTreeMap::new(),
        }));
        let base = spawn_http_mock(Arc::clone(&state), handle_okta);
        Self { base, state }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn require_token(&self, token: &str) {
        self.state.lock().expect("okta state").token = Some(token.to_string());
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.state.lock().expect("okta state").requests.clone()
    }

    pub fn put_user(&self, id: &str, login: &str, password: &str) {
        self.state.lock().expect("okta state").users.insert(
            id.to_string(),
            json!({
                "id": id,
                "status": "ACTIVE",
                "profile": {"login": login, "firstName": "Test", "lastName": "User", "email": login},
                "credentials": {"password": {"value": password}, "recovery_question": {"question": "q"}},
            }),
        );
    }

    pub fn delete_user(&self, id: &str) {
        self.state.lock().expect("okta state").users.remove(id);
    }

    pub fn update_user_for_test(&self, id: &str, login: &str) {
        if let Some(user) = self.state.lock().expect("okta state").users.get_mut(id) {
            user["profile"]["login"] = Value::String(login.to_string());
        }
    }

    pub fn put_group(&self, id: &str, name: &str) {
        self.state.lock().expect("okta state").groups.insert(
            id.to_string(),
            json!({"id": id, "profile": {"name": name, "description": "test group"}, "type": "OKTA_GROUP"}),
        );
    }

    pub fn delete_group(&self, id: &str) {
        self.state.lock().expect("okta state").groups.remove(id);
    }

    pub fn put_app(&self, id: &str, label: &str, secret: &str) {
        self.state.lock().expect("okta state").apps.insert(
            id.to_string(),
            json!({
                "id": id,
                "label": label,
                "status": "ACTIVE",
                "signOnMode": "OPENID_CONNECT",
                "credentials": {"oauthClient": {"client_id": format!("cid-{id}"), "client_secret": secret}},
            }),
        );
    }

    pub fn put_policy(&self, id: &str, name: &str) {
        self.state.lock().expect("okta state").policies.insert(
            id.to_string(),
            json!({"id": id, "name": name, "type": "ACCESS_POLICY", "status": "ACTIVE"}),
        );
    }

    pub fn put_role(&self, id: &str, label: &str) {
        self.state.lock().expect("okta state").roles.insert(
            id.to_string(),
            json!({"id": id, "label": label, "description": "custom role"}),
        );
    }
}

fn sorted_values(map: &BTreeMap<String, Value>) -> Vec<Value> {
    map.values().cloned().collect()
}

fn handle_okta(
    stream: &mut dyn Write,
    state: &mut MockOktaState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    if request.method != "GET" {
        return respond_json(stream, 405, &json!({"error": "method not allowed"}));
    }
    let values: Vec<Value> = match request.path.as_str() {
        "/api/v1/users" => sorted_values(&state.users),
        "/api/v1/groups" => sorted_values(&state.groups),
        "/api/v1/apps" => sorted_values(&state.apps),
        "/api/v1/policies" => sorted_values(&state.policies),
        "/api/v1/iam/roles" => sorted_values(&state.roles),
        other => {
            return respond_json(
                stream,
                404,
                &json!({"errorSummary": format!("not found: {other}")}),
            );
        }
    };
    respond_json(stream, 200, &Value::Array(values))
}

// ---------------------------------------------------------------------------
// Google Workspace Directory mock
// ---------------------------------------------------------------------------

struct MockGoogleState {
    requests: Vec<RecordedRequest>,
    fail_next: VecDeque<u16>,
    token: Option<String>,
    users: BTreeMap<String, Value>,
    groups: BTreeMap<String, Value>,
    members: BTreeMap<String, BTreeMap<String, Value>>,
    orgunits: BTreeMap<String, Value>,
    roles: BTreeMap<String, Value>,
    role_assignments: BTreeMap<String, Value>,
    domains: BTreeMap<String, Value>,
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

#[derive(Clone)]
pub struct MockGoogleDirectory {
    base: String,
    state: Arc<Mutex<MockGoogleState>>,
}

impl MockGoogleDirectory {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(MockGoogleState {
            requests: Vec::new(),
            fail_next: VecDeque::new(),
            token: None,
            users: BTreeMap::new(),
            groups: BTreeMap::new(),
            members: BTreeMap::new(),
            orgunits: BTreeMap::new(),
            roles: BTreeMap::new(),
            role_assignments: BTreeMap::new(),
            domains: BTreeMap::new(),
        }));
        let base = spawn_http_mock(Arc::clone(&state), handle_google_directory);
        Self { base, state }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn require_token(&self, token: &str) {
        self.state.lock().expect("google dir state").token = Some(token.to_string());
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.state
            .lock()
            .expect("google dir state")
            .requests
            .clone()
    }

    pub fn put_user(&self, id: &str, email: &str) {
        self.state.lock().expect("google dir state").users.insert(
            id.to_string(),
            json!({
                "id": id,
                "primaryEmail": email,
                "name": {"givenName": "Test", "familyName": "User", "fullName": "Test User"},
                "orgUnitPath": "/Engineering",
                "suspended": false,
                "password": "Google-Password-Not-Leaked",
                "etag": format!("\"etag-{id}\""),
                "kind": "admin#directory#user",
            }),
        );
    }

    pub fn delete_user(&self, id: &str) {
        self.state
            .lock()
            .expect("google dir state")
            .users
            .remove(id);
    }

    pub fn put_group(&self, id: &str, email: &str) {
        self.state.lock().expect("google dir state").groups.insert(
            id.to_string(),
            json!({"id": id, "email": email, "name": email, "directMembersCount": "1"}),
        );
    }

    pub fn put_member(&self, group_email: &str, member_id: &str, member_email: &str) {
        self.state
            .lock()
            .expect("google dir state")
            .members
            .entry(group_email.to_string())
            .or_default()
            .insert(
                member_id.to_string(),
                json!({"id": member_id, "email": member_email, "role": "MEMBER", "type": "USER", "status": "ACTIVE"}),
            );
    }

    pub fn put_role(&self, id: &str, name: &str) {
        self.state.lock().expect("google dir state").roles.insert(
            id.to_string(),
            json!({"roleId": id, "roleName": name, "roleDescription": "test role", "isSystemRole": false}),
        );
    }

    pub fn put_role_assignment(&self, id: &str, role_id: &str, user_id: &str) {
        self.state
            .lock()
            .expect("google dir state")
            .role_assignments
            .insert(
                id.to_string(),
                json!({"roleAssignmentId": id, "roleId": role_id, "assignedTo": user_id, "scopeType": "CUSTOMER"}),
            );
    }

    pub fn put_domain(&self, name: &str) {
        self.state.lock().expect("google dir state").domains.insert(
            name.to_string(),
            json!({"domainName": name, "isPrimary": true, "verified": true}),
        );
    }
}

fn keyed_list(values: BTreeMap<String, Value>) -> Vec<Value> {
    values.into_values().collect()
}

fn handle_google_directory(
    stream: &mut dyn Write,
    state: &mut MockGoogleState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    if request.method != "GET" {
        return respond_json(stream, 405, &json!({"error": "method not allowed"}));
    }
    let path = request.path.as_str();
    if path == "/admin/directory/v1/users" {
        let all: Vec<Value> = state.users.values().cloned().collect();
        if request.query("pageToken").is_none() && all.len() > 1 {
            return respond_json(
                stream,
                200,
                &json!({"users": [all[0]], "nextPageToken": "page-2"}),
            );
        }
        let start = usize::from(request.query("pageToken") == Some("page-2"));
        return respond_json(stream, 200, &json!({"users": all[start..].to_vec()}));
    }
    if path == "/admin/directory/v1/groups" {
        return respond_json(
            stream,
            200,
            &json!({"groups": keyed_list(state.groups.clone())}),
        );
    }
    if let Some(rest) = path.strip_prefix("/admin/directory/v1/groups/") {
        if let Some(group_key) = rest.strip_suffix("/members") {
            let members = state
                .members
                .get(group_key)
                .map(|map| map.values().cloned().collect::<Vec<_>>())
                .unwrap_or_default();
            return respond_json(stream, 200, &json!({"members": members}));
        }
    }
    if path.ends_with("/orgunits") {
        return respond_json(
            stream,
            200,
            &json!({"organizationUnits": keyed_list(state.orgunits.clone())}),
        );
    }
    if path.ends_with("/roles") {
        return respond_json(
            stream,
            200,
            &json!({"items": keyed_list(state.roles.clone())}),
        );
    }
    if path.ends_with("/roleassignments") {
        return respond_json(
            stream,
            200,
            &json!({"items": keyed_list(state.role_assignments.clone())}),
        );
    }
    if path.ends_with("/domains") {
        return respond_json(
            stream,
            200,
            &json!({"domains": keyed_list(state.domains.clone())}),
        );
    }
    respond_json(
        stream,
        404,
        &json!({"error": {"message": format!("not found: {path}")}}),
    )
}

// ---------------------------------------------------------------------------
// Minimal LDAP v3 mock server
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockLdapEntry {
    dn: String,
    attributes: BTreeMap<String, Vec<Vec<u8>>>,
    usn: u64,
    deleted: bool,
}

struct MockLdapState {
    entries: BTreeMap<String, MockLdapEntry>,
    next_usn: u64,
    require_bind: Option<(String, Vec<u8>)>,
    bind_count: usize,
    search_count: usize,
    search_sinces: Vec<Option<u64>>,
    base_dn: String,
    fail_next_search: Option<u16>,
}

#[derive(Clone)]
pub struct MockLdap {
    addr: String,
    state: Arc<Mutex<MockLdapState>>,
}

impl MockLdap {
    pub fn start(base_dn: &str) -> Self {
        let state = Arc::new(Mutex::new(MockLdapState {
            entries: BTreeMap::new(),
            next_usn: 100,
            require_bind: None,
            bind_count: 0,
            search_count: 0,
            search_sinces: Vec::new(),
            base_dn: base_dn.to_string(),
            fail_next_search: None,
        }));
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock ldap");
        let addr = listener.local_addr().expect("mock ldap addr");
        let shared = Arc::clone(&state);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let shared = Arc::clone(&shared);
                thread::spawn(move || {
                    let _ = handle_ldap_connection(stream, &shared);
                });
            }
        });
        Self {
            addr: format!("ldap://{addr}"),
            state,
        }
    }

    pub fn base_url(&self) -> &str {
        &self.addr
    }

    pub fn require_bind(&self, dn: &str, password: &str) {
        self.state.lock().expect("ldap state").require_bind =
            Some((dn.to_string(), password.as_bytes().to_vec()));
    }

    pub fn bind_count(&self) -> usize {
        self.state.lock().expect("ldap state").bind_count
    }

    pub fn search_count(&self) -> usize {
        self.state.lock().expect("ldap state").search_count
    }

    pub fn search_sinces(&self) -> Vec<Option<u64>> {
        self.state.lock().expect("ldap state").search_sinces.clone()
    }

    fn insert_entry(
        &self,
        dn: &str,
        object_class: &str,
        cn: &str,
        extra: BTreeMap<String, Vec<Vec<u8>>>,
    ) {
        let mut state = self.state.lock().expect("ldap state");
        state.next_usn += 1;
        let usn = state.next_usn;
        let mut attributes = BTreeMap::new();
        attributes.insert(
            "objectclass".to_string(),
            vec![b"top".to_vec(), object_class.as_bytes().to_vec()],
        );
        attributes.insert("cn".to_string(), vec![cn.as_bytes().to_vec()]);
        attributes.insert("usnchanged".to_string(), vec![usn.to_string().into_bytes()]);
        attributes.insert(
            "whenchanged".to_string(),
            vec![b"20260101000000.0Z".to_vec()],
        );
        for (key, values) in extra {
            attributes.insert(key, values);
        }
        state.entries.insert(
            dn.to_string(),
            MockLdapEntry {
                dn: dn.to_string(),
                attributes,
                usn,
                deleted: false,
            },
        );
    }

    pub fn put_user(&self, cn: &str, sam: &str, display: &str, guid: Option<&[u8]>) {
        let mut extra = BTreeMap::new();
        extra.insert("samaccountname".to_string(), vec![sam.as_bytes().to_vec()]);
        extra.insert("displayname".to_string(), vec![display.as_bytes().to_vec()]);
        extra.insert(
            "userpassword".to_string(),
            vec![b"Ldap-Password-Not-Leaked".to_vec()],
        );
        extra.insert(
            "distinguishedname".to_string(),
            vec![cn.as_bytes().to_vec()],
        );
        if let Some(guid) = guid {
            extra.insert("objectguid".to_string(), vec![guid.to_vec()]);
        }
        let dn = format!(
            "CN={cn},OU=People,{}",
            self.state.lock().expect("ldap").base_dn
        );
        self.insert_entry(&dn, "user", cn, extra);
    }

    pub fn put_group(&self, cn: &str, member_cn: &str) {
        let mut extra = BTreeMap::new();
        extra.insert(
            "member".to_string(),
            vec![format!("CN={member_cn},OU=People,").into_bytes()],
        );
        let dn = format!(
            "CN={cn},OU=Groups,{}",
            self.state.lock().expect("ldap").base_dn
        );
        self.insert_entry(&dn, "group", cn, extra);
    }

    pub fn update_user_display(&self, cn: &str, display: &str) {
        let mut state = self.state.lock().expect("ldap state");
        state.next_usn += 1;
        let usn = state.next_usn;
        let key_prefix = format!("CN={cn},");
        if let Some(entry) = state
            .entries
            .values_mut()
            .find(|entry| entry.dn.starts_with(&key_prefix))
        {
            entry.usn = usn;
            entry
                .attributes
                .insert("displayname".to_string(), vec![display.as_bytes().to_vec()]);
            entry
                .attributes
                .insert("usnchanged".to_string(), vec![usn.to_string().into_bytes()]);
        }
    }

    pub fn delete_user(&self, cn: &str) {
        let mut state = self.state.lock().expect("ldap state");
        state.next_usn += 1;
        let usn = state.next_usn;
        let key_prefix = format!("CN={cn},");
        if let Some(entry) = state
            .entries
            .values_mut()
            .find(|entry| entry.dn.starts_with(&key_prefix))
        {
            entry.usn = usn;
            entry.deleted = true;
            entry
                .attributes
                .insert("isdeleted".to_string(), vec![b"TRUE".to_vec()]);
            entry
                .attributes
                .insert("usnchanged".to_string(), vec![usn.to_string().into_bytes()]);
        }
    }
}

fn ber_parse<'a>(bytes: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
    let tag = *bytes.get(*pos)?;
    *pos += 1;
    let first = *bytes.get(*pos)?;
    *pos += 1;
    let len = if first & 0x80 == 0 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7f);
        let mut value = 0usize;
        for _ in 0..count {
            let byte = *bytes.get(*pos)?;
            *pos += 1;
            value = (value << 8) | usize::from(byte);
        }
        value
    };
    let end = (*pos).checked_add(len)?;
    let value = bytes.get(*pos..end)?;
    *pos = end;
    Some((tag, value))
}

fn read_full_message(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).ok()?;
    let mut out = header.to_vec();
    let len = if header[1] & 0x80 == 0 {
        usize::from(header[1])
    } else {
        let count = usize::from(header[1] & 0x7f);
        let mut len_bytes = vec![0u8; count];
        stream.read_exact(&mut len_bytes).ok()?;
        out.extend_from_slice(&len_bytes);
        len_bytes
            .iter()
            .fold(0usize, |acc, byte| (acc << 8) | usize::from(*byte))
    };
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).ok()?;
    out.extend_from_slice(&body);
    Some(out)
}

fn ber_integer(bytes: &[u8]) -> i64 {
    let mut value: i64 = if bytes.first().is_some_and(|byte| byte & 0x80 != 0) {
        -1
    } else {
        0
    };
    for byte in bytes {
        value = (value << 8) | i64::from(*byte);
    }
    value
}

fn bits_to_usn(bytes: &[u8]) -> Option<u64> {
    let needle = b"uSNChanged";
    let pos = bytes
        .windows(needle.len())
        .position(|window| window == needle)?;
    let rest = &bytes[pos + needle.len()..];
    let digits: Vec<u8> = rest
        .iter()
        .skip_while(|byte| !byte.is_ascii_digit())
        .take_while(|byte| byte.is_ascii_digit())
        .copied()
        .collect();
    std::str::from_utf8(&digits).ok()?.parse().ok()
}

fn handle_ldap_connection(
    mut stream: TcpStream,
    state: &Arc<Mutex<MockLdapState>>,
) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    while let Some(message) = read_full_message(&mut stream) {
        let mut pos = 0usize;
        let Some((tag, content)) = ber_parse(&message, &mut pos) else {
            break;
        };
        if tag != 0x30 {
            break;
        }
        let mut inner = 0usize;
        let Some((_, id_bytes)) = ber_parse(content, &mut inner) else {
            break;
        };
        let message_id = ber_integer(id_bytes);
        let Some((op_tag, op_content)) = ber_parse(content, &mut inner) else {
            break;
        };
        match op_tag {
            // BindRequest
            0x60 => {
                let mut p = 0usize;
                let _version = ber_parse(op_content, &mut p);
                let bind_dn = ber_parse(op_content, &mut p)
                    .map(|(_, value)| String::from_utf8_lossy(value).to_string())
                    .unwrap_or_default();
                let password = ber_parse(op_content, &mut p)
                    .map(|(_, value)| value.to_vec())
                    .unwrap_or_default();
                let ok = {
                    let mut guard = state.lock().expect("ldap state");
                    guard.bind_count += 1;
                    match &guard.require_bind {
                        Some((dn, expected)) => dn == &bind_dn && expected == &password,
                        None => true,
                    }
                };
                let code: i64 = if ok { 0 } else { 49 };
                let bind_response = tlv(
                    0x61,
                    &[
                        tlv(0x0a, &[code as u8]),
                        tlv(0x04, b""),
                        tlv(0x04, if ok { b"" } else { b"invalid credentials" }),
                    ]
                    .concat(),
                );
                let reply = tlv(
                    0x30,
                    &[tlv(0x02, &[message_id as u8]), bind_response].concat(),
                );
                stream.write_all(&reply)?;
                stream.flush()?;
            }
            // SearchRequest
            0x63 => {
                let mut p = 0usize;
                let base = ber_parse(op_content, &mut p)
                    .map(|(_, value)| String::from_utf8_lossy(value).to_string())
                    .unwrap_or_default();
                let _scope = ber_parse(op_content, &mut p);
                let _deref = ber_parse(op_content, &mut p);
                let _size = ber_parse(op_content, &mut p);
                let _time = ber_parse(op_content, &mut p);
                let _types = ber_parse(op_content, &mut p);
                let filter = ber_parse(op_content, &mut p)
                    .map(|(_, value)| value.to_vec())
                    .unwrap_or_default();
                let since = bits_to_usn(&filter);
                let (entries, fail) = {
                    let mut guard = state.lock().expect("ldap state");
                    guard.search_count += 1;
                    guard.search_sinces.push(since);
                    let fail = guard.fail_next_search.take();
                    let base_dn = guard.base_dn.clone();
                    let mut entries: Vec<MockLdapEntry> = guard
                        .entries
                        .values()
                        .filter(|entry| entry.dn.ends_with(&base_dn))
                        .filter(|entry| {
                            base.trim().is_empty()
                                || base_dn.ends_with(base.trim())
                                || entry.dn.ends_with(&base)
                        })
                        .filter(|entry| match since {
                            Some(usn) => entry.usn >= usn,
                            None => !entry.deleted,
                        })
                        .cloned()
                        .collect();
                    entries.sort_by(|a, b| a.dn.cmp(&b.dn));
                    (entries, fail)
                };
                if let Some(code) = fail {
                    let done = tlv(
                        0x65,
                        &[
                            tlv(0x0a, &[code as u8]),
                            tlv(0x04, b""),
                            tlv(0x04, b"injected failure"),
                        ]
                        .concat(),
                    );
                    let reply = tlv(0x30, &[tlv(0x02, &[message_id as u8]), done].concat());
                    stream.write_all(&reply)?;
                    stream.flush()?;
                    continue;
                }
                for entry in entries {
                    let mut attrs_content = Vec::new();
                    for (name, values) in &entry.attributes {
                        let mut set_content = Vec::new();
                        for value in values {
                            set_content.extend_from_slice(&tlv(0x04, value));
                        }
                        let partial = tlv(
                            0x30,
                            &[tlv(0x04, name.as_bytes()), tlv(0x31, &set_content)].concat(),
                        );
                        attrs_content.extend_from_slice(&partial);
                    }
                    let entry_op = tlv(
                        0x64,
                        &[tlv(0x04, entry.dn.as_bytes()), tlv(0x30, &attrs_content)].concat(),
                    );
                    let reply = tlv(0x30, &[tlv(0x02, &[message_id as u8]), entry_op].concat());
                    stream.write_all(&reply)?;
                }
                let done = tlv(
                    0x65,
                    &[tlv(0x0a, &[0u8]), tlv(0x04, b""), tlv(0x04, b"")].concat(),
                );
                let reply = tlv(0x30, &[tlv(0x02, &[message_id as u8]), done].concat());
                stream.write_all(&reply)?;
                stream.flush()?;
            }
            // UnbindRequest
            0x42 => break,
            _ => {
                let done = tlv(
                    0x65,
                    &[tlv(0x0a, &[2u8]), tlv(0x04, b""), tlv(0x04, b"unsupported")].concat(),
                );
                let reply = tlv(0x30, &[tlv(0x02, &[message_id as u8]), done].concat());
                stream.write_all(&reply)?;
                stream.flush()?;
            }
        }
    }
    Ok(())
}
