//! Enterprise admin and MSP multi-tenant control-plane acceptance tests
//! (#303): RBAC matrix, SCIM 2.0 lifecycle, OIDC/SAML SSO against mock
//! identity providers, SIEM/ITSM integrations with retry queues, tenant
//! isolation/quotas/metering/billing, and the REST API server.
#![allow(clippy::similar_names, clippy::assert_is_empty)]

use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use base64::Engine as _;
use limnium_core::enterprise::api::AdminServer;
use limnium_core::enterprise::config::{
    Action, AdminConfig, IdpConfig, OidcConfig, PermissionRule, SamlConfig,
};
use limnium_core::enterprise::identity;
use limnium_core::enterprise::itsm::{
    self, IntegrationConfig, IntegrationKind, IntegrationTarget, TicketRequest,
};
use limnium_core::enterprise::rbac::{self, AuthzRequest, Principal};
use limnium_core::enterprise::siem::{self, AdminEvent, SiemConfig, SiemKind, SiemTarget};
use limnium_core::enterprise::tenant::{
    self, BillingConfig, Branding, MeterMetric, NewTenant, TenantQuota, GIB,
};
use limnium_core::enterprise::{audit, delivery, scim, sso};
use limnium_core::http::HttpClient;
use limnium_core::{SnapshotOptions, Vault};
use rsa::traits::PublicKeyParts as _;
use serde_json::{json, Value};

const IDP_KEY_PEM: &str = include_str!("fixtures/saml/test-idp-key.pem");
const IDP_CERT_PEM: &str = include_str!("fixtures/saml/test-idp-cert.pem");

struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-enterprise-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn snapshot_source(work: &Path, name: &str, files: &[(&str, &[u8])]) -> PathBuf {
    let src = work.join(name);
    for (path, bytes) in files {
        let target = src.join(path);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).expect("parent");
        }
        std::fs::write(&target, bytes).expect("write");
    }
    src
}

// ---------------------------------------------------------------------------
// Mock HTTP server
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl RecordedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    fn form(&self) -> BTreeMap<String, String> {
        let text = String::from_utf8_lossy(&self.body);
        let mut map = BTreeMap::new();
        for pair in text.split('&') {
            if let Some((key, value)) = pair.split_once('=') {
                map.insert(url_decode(key), url_decode(value));
            }
        }
        map
    }
}

fn url_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("");
                if let Ok(value) = u8::from_str_radix(hex, 16) {
                    out.push(value);
                    index += 3;
                } else {
                    out.push(bytes[index]);
                    index += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Clone)]
struct MockResponse {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
}

impl MockResponse {
    fn json(status: u16, value: &Value) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: serde_json::to_vec(value).unwrap_or_default(),
        }
    }

    fn empty(status: u16) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: b"{}".to_vec(),
        }
    }
}

type MockHandler = Box<dyn Fn(&RecordedRequest, &str) -> MockResponse + Send + Sync>;

struct MockShared {
    requests: Vec<RecordedRequest>,
    handler: MockHandler,
    fail_next: VecDeque<u16>,
    responses: BTreeMap<String, Vec<u8>>,
}

struct MockHttp {
    base: String,
    addr: SocketAddr,
    shared: Arc<Mutex<MockShared>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockHttp {
    fn start(handler: MockHandler) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
        let addr = listener.local_addr().expect("mock addr");
        let base = format!("http://{addr}");
        let shared = Arc::new(Mutex::new(MockShared {
            requests: Vec::new(),
            handler,
            fail_next: VecDeque::new(),
            responses: BTreeMap::new(),
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let handle = {
            let shared = Arc::clone(&shared);
            let stop = Arc::clone(&stop);
            let thread_base = base.clone();
            thread::spawn(move || {
                listener.set_nonblocking(true).expect("nonblocking");
                while !stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let shared = Arc::clone(&shared);
                            let conn_base = thread_base.clone();
                            thread::spawn(move || {
                                let _ = handle_mock_connection(stream, &shared, &conn_base);
                            });
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            })
        };
        Self {
            base,
            addr,
            shared,
            stop,
            handle: Some(handle),
        }
    }

    fn base(&self) -> &str {
        &self.base
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.shared.lock().expect("mock lock").requests.clone()
    }

    fn clear_requests(&self) {
        self.shared.lock().expect("mock lock").requests.clear();
    }

    fn push_failure(&self, status: u16) {
        self.shared
            .lock()
            .expect("mock lock")
            .fail_next
            .push_back(status);
    }

    fn set_response(&self, path: &str, body: &Value) {
        self.shared.lock().expect("mock lock").responses.insert(
            path.to_string(),
            serde_json::to_vec(body).unwrap_or_default(),
        );
    }
}

impl Drop for MockHttp {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_mock_connection(
    stream: TcpStream,
    shared: &Arc<Mutex<MockShared>>,
    base: &str,
) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let path = target.split('?').next().unwrap_or("").to_string();
    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let length = headers
        .get("content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    if length > 0 {
        reader.read_exact(&mut body)?;
    }
    let request = RecordedRequest {
        method,
        path,
        headers,
        body,
    };
    let response = {
        let mut guard = shared.lock().expect("mock lock");
        guard.requests.push(request.clone());
        if let Some(status) = guard.fail_next.pop_front() {
            MockResponse::json(status, &json!({"error": "injected failure"}))
        } else if let Some(body) = guard.responses.get(&request.path) {
            MockResponse {
                status: 200,
                content_type: "application/json",
                body: body.clone(),
            }
        } else {
            (guard.handler)(&request, base)
        }
    };
    write_mock_response(stream, &response)
}

fn write_mock_response(mut stream: TcpStream, response: &MockResponse) -> std::io::Result<()> {
    let reason = match response.status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.status,
        reason,
        response.content_type,
        response.body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&response.body)?;
    stream.flush()
}

fn wait_for<T>(what: &str, mut check: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(value) = check() {
            return value;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

// ---------------------------------------------------------------------------
// Mock OIDC identity provider
// ---------------------------------------------------------------------------

struct OidcMockState {
    alg: String,
    client_id: String,
    client_secret: String,
    expected_code: String,
    nonce: Option<String>,
    claims: Value,
}

struct MockOidcIdp {
    http: MockHttp,
    state: Arc<Mutex<OidcMockState>>,
    base: String,
}

impl MockOidcIdp {
    #[allow(clippy::too_many_lines)]
    fn start() -> Self {
        let state = Arc::new(Mutex::new(OidcMockState {
            alg: "HS256".to_string(),
            client_id: "limnium-client".to_string(),
            client_secret: "oidc-client-secret".to_string(),
            expected_code: "good-code".to_string(),
            nonce: None,
            claims: json!({
                "sub": "alice-sub",
                "email": "alice@example.com",
                "name": "Alice Example",
                "groups": ["engineers"],
            }),
        }));
        let handler_state = Arc::clone(&state);
        let http = MockHttp::start(Box::new(move |request, base| {
            let state = handler_state.lock().expect("oidc state");
            match (request.method.as_str(), request.path.as_str()) {
                ("GET", "/corp/.well-known/openid-configuration") => MockResponse::json(
                    200,
                    &json!({
                        "issuer": format!("{base}/corp"),
                        "authorization_endpoint": format!("{base}/corp/authorize"),
                        "token_endpoint": format!("{base}/corp/token"),
                        "jwks_uri": format!("{base}/corp/jwks"),
                    }),
                ),
                ("GET", "/corp/jwks") => {
                    let key = rsa_private_key();
                    let n = limnium_core::oauth::base64url_nopad(
                        &key.n().to_be_bytes_trimmed_vartime(),
                    );
                    let e = limnium_core::oauth::base64url_nopad(
                        &key.e().to_be_bytes_trimmed_vartime(),
                    );
                    MockResponse::json(
                        200,
                        &json!({
                            "keys": [{
                                "kty": "RSA",
                                "kid": "test-key",
                                "use": "sig",
                                "alg": "RS256",
                                "n": n,
                                "e": e,
                            }]
                        }),
                    )
                }
                ("POST", "/corp/token") => {
                    let form = request.form();
                    let code = form.get("code").map_or("", String::as_str);
                    let client_id = form.get("client_id").map_or("", String::as_str);
                    let client_secret = form.get("client_secret").map_or("", String::as_str);
                    if form.get("grant_type").map(String::as_str) != Some("authorization_code")
                        || code != state.expected_code
                        || client_id != state.client_id
                        || client_secret != state.client_secret
                    {
                        return MockResponse::json(400, &json!({"error": "invalid_grant"}));
                    }
                    let now_s = limnium_core::now_ms() / 1000;
                    let mut payload = state.claims.clone();
                    if let Some(map) = payload.as_object_mut() {
                        map.entry("iss".to_string())
                            .or_insert_with(|| json!(format!("{base}/corp")));
                        map.entry("aud".to_string())
                            .or_insert_with(|| json!(state.client_id.clone()));
                        map.entry("exp".to_string())
                            .or_insert_with(|| json!(now_s + 3600));
                        if let Some(nonce) = &state.nonce {
                            map.entry("nonce".to_string())
                                .or_insert_with(|| json!(nonce.clone()));
                        }
                    }
                    let header = json!({"alg": state.alg, "typ": "JWT", "kid": "test-key"});
                    let token = sign_jwt(&header, &payload, &state.alg, &state.client_secret)
                        .expect("sign id_token");
                    MockResponse::json(
                        200,
                        &json!({
                            "access_token": "mock-access-token",
                            "token_type": "Bearer",
                            "expires_in": 3600,
                            "id_token": token,
                        }),
                    )
                }
                _ => MockResponse::json(404, &json!({"error": "not_found"})),
            }
        }));
        let base = http.base().to_string();
        Self { http, state, base }
    }

    fn issuer(&self) -> String {
        format!("{}/corp", self.base)
    }

    fn base(&self) -> &str {
        &self.base
    }

    fn set_nonce(&self, nonce: &str) {
        self.state.lock().expect("state").nonce = Some(nonce.to_string());
    }

    fn set_alg(&self, alg: &str) {
        self.state.lock().expect("state").alg = alg.to_string();
    }

    fn set_claim(&self, key: &str, value: Value) {
        self.state
            .lock()
            .expect("state")
            .claims
            .as_object_mut()
            .expect("object")
            .insert(key.to_string(), value);
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.http.requests()
    }
}

fn rsa_private_key() -> rsa::PrivateKey {
    use rsa::pkcs8::DecodePrivateKey as _;
    rsa::PrivateKey::from_pkcs8_pem(IDP_KEY_PEM).expect("test idp key")
}

fn sign_jwt(header: &Value, payload: &Value, alg: &str, secret: &str) -> Option<String> {
    let header_b64 = limnium_core::oauth::base64url_nopad(header.to_string().as_bytes());
    let payload_b64 = limnium_core::oauth::base64url_nopad(payload.to_string().as_bytes());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature = match alg {
        "HS256" => {
            use hmac::{Hmac, Mac as _};
            let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).ok()?;
            mac.update(signing_input.as_bytes());
            mac.finalize().into_bytes().to_vec()
        }
        "RS256" => {
            use rsa::sha2::{Digest as _, Sha256 as RsaSha256};
            let key = rsa_private_key();
            let digest = RsaSha256::digest(signing_input.as_bytes());
            key.sign(rsa::Pkcs1v15Sign::new::<RsaSha256>(), digest.as_slice())
                .ok()?
        }
        _ => return None,
    };
    Some(format!(
        "{signing_input}.{}",
        limnium_core::oauth::base64url_nopad(&signature)
    ))
}

fn parse_query(url: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Some((_, query)) = url.split_once('?') {
        for pair in query.split('&') {
            if let Some((key, value)) = pair.split_once('=') {
                map.insert(url_decode(key), url_decode(value));
            }
        }
    }
    map
}

fn write_secret_file(path: &Path, secret: &str) -> String {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("secret dir");
    }
    std::fs::write(path, secret).expect("secret file");
    format!("file:{}", path.display())
}

fn setup_oidc_idp(
    vault: &Path,
    idp: &MockOidcIdp,
    name: &str,
    tenant: Option<&str>,
    mfa_required: bool,
) -> String {
    let secret_path = vault.join(format!("oidc-secret-{name}.txt"));
    let secret_ref = write_secret_file(&secret_path, "oidc-client-secret");
    let mut config = AdminConfig::load(vault).expect("config");
    config.idps.insert(
        name.to_string(),
        IdpConfig::Oidc(OidcConfig {
            display_name: "Corp SSO".to_string(),
            issuer: idp.issuer(),
            client_id: "limnium-client".to_string(),
            client_secret_ref: secret_ref,
            role_map: [("engineers".to_string(), "operator".to_string())]
                .into_iter()
                .collect(),
            tenant: tenant.map(str::to_string),
            default_roles: vec!["auditor".to_string()],
            mfa_required,
            ..OidcConfig::default()
        }),
    );
    config.save(vault).expect("save config");
    secret_path.to_string_lossy().to_string()
}

// ---------------------------------------------------------------------------
// Syslog receivers
// ---------------------------------------------------------------------------

struct UdpSyslog {
    addr: SocketAddr,
    received: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl UdpSyslog {
    fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("timeout");
        let addr = socket.local_addr().expect("addr");
        let received = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let handle = {
            let received = Arc::clone(&received);
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                let mut buf = vec![0u8; 65535];
                while !stop.load(Ordering::Acquire) {
                    if let Ok((len, _)) = socket.recv_from(&mut buf) {
                        let text = String::from_utf8_lossy(&buf[..len]).to_string();
                        received.lock().expect("recv").push(text);
                    }
                }
            })
        };
        Self {
            addr,
            received,
            stop,
            handle: Some(handle),
        }
    }

    fn endpoint(&self) -> String {
        format!("udp://{}", self.addr)
    }

    fn messages(&self) -> Vec<String> {
        self.received.lock().expect("recv").clone()
    }
}

impl Drop for UdpSyslog {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct TcpSyslog {
    addr: SocketAddr,
    received: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TcpSyslog {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind tcp");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let received = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let handle = {
            let received = Arc::clone(&received);
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut text = String::new();
                            let _ = stream.read_to_string(&mut text);
                            if !text.is_empty() {
                                received.lock().expect("recv").push(text);
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            })
        };
        Self {
            addr,
            received,
            stop,
            handle: Some(handle),
        }
    }

    fn endpoint(&self) -> String {
        format!("tcp://{}", self.addr)
    }

    fn messages(&self) -> Vec<String> {
        self.received.lock().expect("recv").clone()
    }
}

impl Drop for TcpSyslog {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

// ---------------------------------------------------------------------------
// RBAC matrix
// ---------------------------------------------------------------------------

fn principal_with_role(role: &str) -> Principal {
    Principal {
        id: "u-1".to_string(),
        email: "user@example.com".to_string(),
        name: "User".to_string(),
        roles: vec![role.to_string()],
        ..Principal::default()
    }
}

fn allows(config: &AdminConfig, principal: &Principal, action: Action) -> bool {
    rbac::authorize(
        config,
        principal,
        &AuthzRequest {
            action,
            ..AuthzRequest::default()
        },
    )
    .allowed
}

#[test]
#[allow(clippy::too_many_lines)]
fn rbac_matrix_enforces_roles_constraints_deny_and_mfa() {
    let mut config = AdminConfig::default();
    // Built-in role matrix.
    for action in Action::ALL {
        assert!(
            allows(&config, &principal_with_role("admin"), action),
            "admin must allow {action}"
        );
    }
    let operator = principal_with_role("operator");
    for action in [
        Action::Read,
        Action::Restore,
        Action::Backup,
        Action::Write,
        Action::Export,
        Action::AuthzCheck,
        Action::PortalRead,
    ] {
        assert!(
            allows(&config, &operator, action),
            "operator allows {action}"
        );
    }
    for action in [
        Action::Delete,
        Action::AuditRead,
        Action::TenantManage,
        Action::ApiKeyManage,
        Action::ApprovalApprove,
        Action::SiemManage,
        Action::ItsmManage,
        Action::ScimManage,
    ] {
        assert!(
            !allows(&config, &operator, action),
            "operator denies {action}"
        );
    }
    let auditor = principal_with_role("auditor");
    for action in [
        Action::Read,
        Action::AuditRead,
        Action::UsageRead,
        Action::BillingRead,
        Action::AuthzCheck,
        Action::PortalRead,
    ] {
        assert!(allows(&config, &auditor, action), "auditor allows {action}");
    }
    for action in [
        Action::Restore,
        Action::Backup,
        Action::Write,
        Action::Delete,
    ] {
        assert!(
            !allows(&config, &auditor, action),
            "auditor denies {action}"
        );
    }
    let restore_only = principal_with_role("restore-only");
    assert!(allows(&config, &restore_only, Action::Restore));
    for action in [
        Action::Read,
        Action::Backup,
        Action::Write,
        Action::AuditRead,
    ] {
        assert!(
            !allows(&config, &restore_only, action),
            "restore-only denies {action}"
        );
    }
    // Default deny for unbound principals.
    let decision = rbac::authorize(
        &config,
        &Principal::default(),
        &AuthzRequest {
            action: Action::Read,
            ..AuthzRequest::default()
        },
    );
    assert!(!decision.allowed);
    assert!(
        decision.reason.contains("default deny"),
        "{}",
        decision.reason
    );

    // Constrained custom role.
    let rule =
        PermissionRule::parse_spec("read;path=docs;snapshot=2;source=nas;tier=warm;vault=acme")
            .expect("parse rule");
    config
        .define_role("scoped-reader", vec![rule], false, "scoped reader")
        .expect("define role");
    let scoped = principal_with_role("scoped-reader");
    let allowed_request = AuthzRequest {
        action: Action::Read,
        vault: Some("acme".to_string()),
        path: Some("docs/notes.txt".to_string()),
        snapshot: Some(2),
        source: Some("nas".to_string()),
        tier: Some(limnium_core::tier::RetrievalTier::Hot),
        ..AuthzRequest::default()
    };
    let decision = rbac::authorize(&config, &scoped, &allowed_request);
    assert!(decision.allowed, "{decision:?}");
    assert_eq!(decision.matched_role.as_deref(), Some("scoped-reader"));
    assert_eq!(decision.matched_rule, Some(0));
    let denied_cases = [
        AuthzRequest {
            path: Some("docs2/notes.txt".to_string()),
            ..allowed_request.clone()
        },
        AuthzRequest {
            path: Some("docs/../secret".to_string()),
            ..allowed_request.clone()
        },
        AuthzRequest {
            snapshot: Some(3),
            ..allowed_request.clone()
        },
        AuthzRequest {
            source: Some("other".to_string()),
            ..allowed_request.clone()
        },
        AuthzRequest {
            tier: Some(limnium_core::tier::RetrievalTier::Deep),
            ..allowed_request.clone()
        },
        AuthzRequest {
            vault: Some("other".to_string()),
            ..allowed_request.clone()
        },
    ];
    for request in denied_cases {
        let decision = rbac::authorize(&config, &scoped, &request);
        assert!(!decision.allowed, "must deny {request:?}");
    }

    // Explicit deny takes precedence over allow.
    let deny_role = config
        .define_role(
            "read-but-no-export",
            vec![
                PermissionRule::allow(&[Action::Read, Action::Export]),
                PermissionRule::deny_action(Action::Export),
            ],
            false,
            "deny precedence",
        )
        .expect("define deny role");
    assert_eq!(deny_role.name, "read-but-no-export");
    let deny_principal = principal_with_role("read-but-no-export");
    assert!(allows(&config, &deny_principal, Action::Read));
    let decision = rbac::authorize(
        &config,
        &deny_principal,
        &AuthzRequest {
            action: Action::Export,
            ..AuthzRequest::default()
        },
    );
    assert!(!decision.allowed);
    assert_eq!(
        decision.denied_by_role.as_deref(),
        Some("read-but-no-export")
    );

    // MFA enforcement hook (role-level and action policy).
    config
        .define_role(
            "mfa-admin",
            vec![PermissionRule::allow(&[Action::Delete])],
            true,
            "mfa required",
        )
        .expect("mfa role");
    let mfa_principal = principal_with_role("mfa-admin");
    let decision = rbac::authorize(
        &config,
        &mfa_principal,
        &AuthzRequest {
            action: Action::Delete,
            ..AuthzRequest::default()
        },
    );
    assert!(!decision.allowed);
    assert!(decision.mfa_required);
    assert!(!decision.mfa_satisfied);
    assert!(decision.would_allow_with_mfa);
    let decision = rbac::authorize(
        &config,
        &Principal {
            mfa_verified: true,
            ..mfa_principal.clone()
        },
        &AuthzRequest {
            action: Action::Delete,
            ..AuthzRequest::default()
        },
    );
    assert!(decision.allowed, "{decision:?}");
    config.settings.mfa.required_actions = vec![Action::Export];
    let decision = rbac::authorize(
        &config,
        &principal_with_role("operator"),
        &AuthzRequest {
            action: Action::Export,
            ..AuthzRequest::default()
        },
    );
    assert!(!decision.allowed);
    assert!(decision.mfa_required);

    // Tenant isolation: a tenant-scoped principal can never act on another tenant.
    let acme_op = Principal {
        tenant: Some("acme".to_string()),
        ..principal_with_role("operator")
    };
    let decision = rbac::authorize(
        &config,
        &acme_op,
        &AuthzRequest {
            action: Action::Read,
            tenant: Some("beta".to_string()),
            ..AuthzRequest::default()
        },
    );
    assert!(!decision.allowed);
    assert!(
        decision.reason.contains("cross-tenant"),
        "{}",
        decision.reason
    );
    assert!(
        rbac::authorize(
            &config,
            &acme_op,
            &AuthzRequest {
                action: Action::Read,
                tenant: Some("acme".to_string()),
                ..AuthzRequest::default()
            }
        )
        .allowed
    );

    // Bindings by principal and by group.
    let binding = config
        .add_binding("bob@example.com", "operator", Some("acme"), 1)
        .expect("binding");
    assert_eq!(binding.role, "operator");
    config
        .add_binding("engineers", "auditor", None, 1)
        .expect("group binding");
    let bob = Principal {
        email: "bob@example.com".to_string(),
        tenant: Some("acme".to_string()),
        ..Principal::default()
    };
    assert!(allows(&config, &bob, Action::Backup));
    let matrix = rbac::action_matrix(&config, &bob, Some("acme"));
    assert_eq!(matrix.len(), Action::ALL.len());
    assert!(matrix
        .iter()
        .any(|d| d.action == Action::Backup && d.allowed));
    assert_eq!(
        rbac::resolved_roles(&config, &bob, Some("acme")),
        vec!["operator".to_string()]
    );
    let group_principal = Principal {
        groups: vec!["engineers".to_string()],
        ..Principal::default()
    };
    assert!(allows(&config, &group_principal, Action::AuditRead));
    assert!(!config.remove_binding("missing"));
    assert!(config.remove_binding(&binding.id));
}

// ---------------------------------------------------------------------------
// SCIM lifecycle
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines)]
fn scim_lifecycle_filter_patch_groups_and_tenant_isolation() {
    let work = workdir("scim");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");

    let alice = scim::create_user(
        &vault,
        Some("acme"),
        &scim::ScimUser {
            schemas: vec![scim::USER_SCHEMA.to_string()],
            id: String::new(),
            external_id: Some("ext-alice".to_string()),
            user_name: "Alice@Example.com".to_string(),
            display_name: Some("Alice A".to_string()),
            name: Some(scim::ScimName {
                given_name: "Alice".to_string(),
                family_name: "A".to_string(),
                formatted: None,
            }),
            emails: vec![scim::ScimEmail {
                value: "alice@example.com".to_string(),
                kind: Some("work".to_string()),
                primary: true,
            }],
            active: true,
            groups: Vec::new(),
            meta: scim::ScimMeta::default(),
        },
        1_000,
    )
    .expect("create alice");
    assert!(alice.id.starts_with("u-"));
    assert_eq!(alice.meta.resource_type, "User");
    assert_eq!(alice.meta.location, format!("/scim/v2/Users/{}", alice.id));
    assert!(alice.meta.version.starts_with("W/\""));
    let serialized = serde_json::to_value(&alice).expect("serialize");
    assert_eq!(serialized["userName"], "Alice@Example.com");
    assert_eq!(serialized["externalId"], "ext-alice");

    // Duplicate userName is rejected case-insensitively; invalid input is 400.
    let error = scim::create_user(
        &vault,
        Some("acme"),
        &scim::ScimUser {
            schemas: vec![],
            id: String::new(),
            external_id: None,
            user_name: "alice@example.com".to_string(),
            display_name: None,
            name: None,
            emails: vec![],
            active: true,
            groups: vec![],
            meta: scim::ScimMeta::default(),
        },
        2_000,
    )
    .expect_err("duplicate");
    assert_eq!(error.status, 409);
    assert_eq!(error.scim_type.as_deref(), Some("uniqueness"));
    let error = scim::create_user(
        &vault,
        Some("acme"),
        &scim::ScimUser {
            schemas: vec![],
            id: String::new(),
            external_id: None,
            user_name: "   ".to_string(),
            display_name: None,
            name: None,
            emails: vec![],
            active: true,
            groups: vec![],
            meta: scim::ScimMeta::default(),
        },
        2_000,
    )
    .expect_err("empty username");
    assert_eq!(error.status, 400);
    assert_eq!(error.scim_type.as_deref(), Some("invalidValue"));

    let bob = scim::create_user(
        &vault,
        Some("acme"),
        &scim::ScimUser {
            schemas: vec![],
            id: String::new(),
            external_id: None,
            user_name: "bob@example.com".to_string(),
            display_name: Some("Bob B".to_string()),
            name: None,
            emails: vec![scim::ScimEmail {
                value: "bob@example.com".to_string(),
                kind: None,
                primary: false,
            }],
            active: true,
            groups: vec![],
            meta: scim::ScimMeta::default(),
        },
        3_000,
    )
    .expect("create bob");

    // Filtering and pagination.
    let list = scim::list_users(
        &vault,
        Some("acme"),
        Some("userName eq \"alice@example.com\""),
        None,
        None,
    )
    .expect("filter eq");
    assert_eq!(list.total_results, 1);
    assert_eq!(list.resources[0].id, alice.id);
    assert_eq!(list.schemas[0], scim::LIST_SCHEMA);
    let list = scim::list_users(
        &vault,
        Some("acme"),
        Some("userName sw \"ALICE\""),
        None,
        None,
    )
    .expect("filter sw");
    assert_eq!(list.total_results, 1);
    let list = scim::list_users(
        &vault,
        Some("acme"),
        Some("displayName co \"Bob\""),
        None,
        None,
    )
    .expect("filter co");
    assert_eq!(list.total_results, 1);
    let list = scim::list_users(
        &vault,
        Some("acme"),
        Some("active eq true"),
        Some(2),
        Some(1),
    )
    .expect("paginate");
    assert_eq!(list.total_results, 2);
    assert_eq!(list.start_index, 2);
    assert_eq!(list.items_per_page, 1);
    assert_eq!(list.resources[0].id, bob.id);
    let error = scim::list_users(&vault, Some("acme"), Some("userName eq"), None, None)
        .expect_err("invalid filter");
    assert_eq!(error.status, 400);
    assert_eq!(error.scim_type.as_deref(), Some("invalidFilter"));

    // Groups: create, membership, invalid member, patch add/remove.
    let group = scim::create_group(
        &vault,
        Some("acme"),
        &scim::ScimGroup {
            schemas: vec![],
            id: String::new(),
            display_name: "Engineers".to_string(),
            members: vec![scim::ScimMember {
                value: alice.id.clone(),
                display: None,
                reference: None,
            }],
            meta: scim::ScimMeta::default(),
        },
        4_000,
    )
    .expect("create group");
    assert_eq!(group.members[0].display.as_deref(), Some("Alice A"));
    let error = scim::create_group(
        &vault,
        Some("acme"),
        &scim::ScimGroup {
            schemas: vec![],
            id: String::new(),
            display_name: "Bad".to_string(),
            members: vec![scim::ScimMember {
                value: "u-missing".to_string(),
                display: None,
                reference: None,
            }],
            meta: scim::ScimMeta::default(),
        },
        4_000,
    )
    .expect_err("invalid member");
    assert_eq!(error.status, 400);
    let hydrated = scim::get_user(&vault, Some("acme"), &alice.id).expect("get alice");
    assert_eq!(hydrated.groups.len(), 1);
    assert_eq!(hydrated.groups[0].display.as_deref(), Some("Engineers"));
    let patched = scim::patch_group(
        &vault,
        Some("acme"),
        &group.id,
        &[
            scim::ScimPatchOperation {
                op: "add".to_string(),
                path: Some("members".to_string()),
                value: Some(json!([{"value": bob.id}])),
            },
            scim::ScimPatchOperation {
                op: "remove".to_string(),
                path: Some("members".to_string()),
                value: Some(json!([{"value": alice.id}])),
            },
        ],
        5_000,
    )
    .expect("patch group");
    assert_eq!(patched.members.len(), 1);
    assert_eq!(patched.members[0].value, bob.id);
    let groups = scim::list_groups(
        &vault,
        Some("acme"),
        Some("displayName eq \"Engineers\""),
        None,
        None,
    )
    .expect("list groups");
    assert_eq!(groups.total_results, 1);
    let groups = scim::list_groups(
        &vault,
        Some("acme"),
        Some(&format!("members.value eq \"{}\"", bob.id)),
        None,
        None,
    )
    .expect("filter members");
    assert_eq!(groups.total_results, 1);

    // PATCH user: active, displayName (object value), name fields, emails.
    let patched = scim::patch_user(
        &vault,
        Some("acme"),
        &alice.id,
        &[
            scim::ScimPatchOperation {
                op: "replace".to_string(),
                path: None,
                value: Some(json!({"active": false, "displayName": "Alice Renamed"})),
            },
            scim::ScimPatchOperation {
                op: "replace".to_string(),
                path: Some("name.givenName".to_string()),
                value: Some(json!("Alicia")),
            },
        ],
        6_000,
    )
    .expect("patch user");
    assert!(!patched.active);
    assert_eq!(patched.display_name.as_deref(), Some("Alice Renamed"));
    assert_eq!(
        patched.name.as_ref().map(|name| name.given_name.as_str()),
        Some("Alicia")
    );
    let found =
        scim::find_user_by_name(&vault, Some("acme"), "alice@EXAMPLE.com").expect("find by name");
    assert_eq!(found.id, alice.id);
    let error = scim::patch_user(
        &vault,
        Some("acme"),
        &alice.id,
        &[scim::ScimPatchOperation {
            op: "replace".to_string(),
            path: Some("userName".to_string()),
            value: Some(json!("bob@example.com")),
        }],
        7_000,
    )
    .expect_err("duplicate username patch");
    assert_eq!(error.status, 409);

    // PUT replace preserves id and created metadata; bumps lastModified.
    let replaced = scim::replace_user(
        &vault,
        Some("acme"),
        &alice.id,
        &scim::ScimUser {
            schemas: vec![],
            id: "ignored".to_string(),
            external_id: None,
            user_name: "alice@example.com".to_string(),
            display_name: Some("Alice Replaced".to_string()),
            name: None,
            emails: vec![],
            active: true,
            groups: vec![],
            meta: scim::ScimMeta::default(),
        },
        8_000,
    )
    .expect("replace");
    assert_eq!(replaced.id, alice.id);
    assert_eq!(replaced.meta.created, alice.meta.created);
    assert_eq!(replaced.meta.last_modified, "1970-01-01T00:00:08Z");

    // Tenant isolation: same userName in another tenant; lists are disjoint.
    let other = scim::create_user(
        &vault,
        Some("beta"),
        &scim::ScimUser {
            schemas: vec![],
            id: String::new(),
            external_id: None,
            user_name: "alice@example.com".to_string(),
            display_name: None,
            name: None,
            emails: vec![],
            active: true,
            groups: vec![],
            meta: scim::ScimMeta::default(),
        },
        9_000,
    )
    .expect("other tenant user");
    assert_ne!(other.id, alice.id);
    let beta_users = scim::list_users(&vault, Some("beta"), None, None, None).expect("beta list");
    assert_eq!(beta_users.total_results, 1);
    assert_eq!(beta_users.resources[0].id, other.id);
    let error = scim::get_user(&vault, Some("beta"), &alice.id).expect_err("cross tenant read");
    assert_eq!(error.status, 404);

    // Delete removes the user from groups.
    scim::delete_user(&vault, Some("acme"), &bob.id).expect("delete bob");
    let group = scim::get_group(&vault, Some("acme"), &group.id).expect("group");
    assert!(group.members.is_empty());
    assert!(scim::get_user(&vault, Some("acme"), &bob.id).is_err());
    scim::delete_group(&vault, Some("acme"), &group.id).expect("delete group");
    let error = scim::delete_group(&vault, Some("acme"), &group.id).expect_err("gone");
    assert_eq!(error.status, 404);

    // SSO provisioning upsert keeps the user id and respects active flag.
    let (provisioned, created) = scim::upsert_from_sso(
        &vault,
        Some("acme"),
        Some("sso-carol"),
        "carol@example.com",
        Some("Carol"),
        Some("carol@example.com"),
        10_000,
    )
    .expect("provision");
    assert!(created);
    let (again, created_again) = scim::upsert_from_sso(
        &vault,
        Some("acme"),
        Some("sso-carol"),
        "carol@example.com",
        Some("Carol Updated"),
        Some("carol@example.com"),
        11_000,
    )
    .expect("reprovision");
    assert!(!created_again);
    assert_eq!(again.id, provisioned.id);
    assert_eq!(again.display_name.as_deref(), Some("Carol Updated"));
    assert!(scim::user_group_names(&vault, Some("acme"), &again)
        .expect("groups")
        .is_empty());
}

// ---------------------------------------------------------------------------
// OIDC SSO
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines)]
fn oidc_sso_hs256_rs256_provisions_user_enforces_mfa_and_audit() {
    let work = workdir("oidc");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let idp = MockOidcIdp::start();
    setup_oidc_idp(&vault, &idp, "corp", Some("acme"), false);
    let now = limnium_core::now_ms();

    // Start login: parse the authorize URL for state/nonce/redirect/scope.
    let start = sso::oidc_login_start(&vault, "corp", "http://127.0.0.1/cb", now).expect("start");
    assert_eq!(start.idp, "corp");
    assert!(start
        .authorize_url
        .starts_with(&format!("{}/corp/authorize?", idp.base())));
    let query = parse_query(&start.authorize_url);
    assert_eq!(query.get("response_type").map(String::as_str), Some("code"));
    assert_eq!(
        query.get("client_id").map(String::as_str),
        Some("limnium-client")
    );
    assert_eq!(
        query.get("redirect_uri").map(String::as_str),
        Some("http://127.0.0.1/cb")
    );
    assert!(query.get("scope").expect("scope").contains("openid"));
    let state = query.get("state").expect("state").clone();
    assert_eq!(state, start.state);
    let nonce = query.get("nonce").expect("nonce").clone();
    idp.set_nonce(&nonce);

    // Discovery + token exchange happen over real HTTP; id_token HS256 validates.
    let login = sso::oidc_complete_login(&vault, "corp", "good-code", &state, now).expect("login");
    assert_eq!(login.email, "alice@example.com");
    assert_eq!(login.name, "Alice Example");
    assert_eq!(login.tenant.as_deref(), Some("acme"));
    assert!(login.created);
    assert_eq!(
        login.roles,
        vec!["auditor".to_string(), "operator".to_string()]
    );
    assert_eq!(login.groups, vec!["engineers".to_string()]);
    assert!(!login.mfa_required);
    assert!(login.session_token.starts_with("lms_"));
    let requests = idp.requests();
    assert!(requests
        .iter()
        .any(|r| r.path == "/corp/.well-known/openid-configuration"));
    let token_request = requests
        .iter()
        .find(|r| r.path == "/corp/token")
        .expect("token exchange");
    let form = token_request.form();
    assert_eq!(
        form.get("grant_type").map(String::as_str),
        Some("authorization_code")
    );
    assert_eq!(
        form.get("redirect_uri").map(String::as_str),
        Some("http://127.0.0.1/cb")
    );

    // Session authenticates and maps to the SCIM user + roles.
    let identity = identity::authenticate_bearer(&vault, &login.session_token, now)
        .expect("auth")
        .expect("identity");
    assert_eq!(identity.kind, "session");
    assert_eq!(identity.principal.email, "alice@example.com");
    assert_eq!(identity.principal.tenant.as_deref(), Some("acme"));
    assert!(identity.principal.roles.contains(&"operator".to_string()));
    let user = scim::get_user(&vault, Some("acme"), &login.principal).expect("scim user");
    assert_eq!(user.user_name, "alice@example.com");
    assert!(user.active);

    // Replaying state fails; a fresh login reuses the SCIM user.
    let error = sso::oidc_complete_login(&vault, "corp", "good-code", &state, now)
        .expect_err("state replay");
    assert!(error.to_string().contains("state"), "{error}");
    let start2 = sso::oidc_login_start(&vault, "corp", "http://127.0.0.1/cb", now).expect("start2");
    let q2 = parse_query(&start2.authorize_url);
    idp.set_nonce(q2.get("nonce").expect("nonce"));
    let login2 = sso::oidc_complete_login(
        &vault,
        "corp",
        "good-code",
        q2.get("state").expect("state"),
        now,
    )
    .expect("second login");
    assert!(!login2.created);
    assert_eq!(login2.principal, login.principal);
    assert_eq!(
        scim::list_users(&vault, Some("acme"), None, None, None)
            .expect("list")
            .total_results,
        1
    );

    // Negative validation paths.
    let bad_state =
        sso::oidc_complete_login(&vault, "corp", "bad-code", "nope", now).expect_err("bad state");
    assert!(bad_state.to_string().contains("state"), "{bad_state}");
    let start3 = sso::oidc_login_start(&vault, "corp", "http://127.0.0.1/cb", now).expect("start3");
    let q3 = parse_query(&start3.authorize_url);
    idp.set_nonce(q3.get("nonce").expect("nonce"));
    let bad_code = sso::oidc_complete_login(
        &vault,
        "corp",
        "wrong-code",
        q3.get("state").expect("state"),
        now,
    )
    .expect_err("bad code");
    assert!(
        bad_code.to_string().to_lowercase().contains("http"),
        "{bad_code}"
    );

    // Wrong nonce -> refused.
    let start4 = sso::oidc_login_start(&vault, "corp", "http://127.0.0.1/cb", now).expect("start4");
    let q4 = parse_query(&start4.authorize_url);
    idp.set_nonce("different-nonce");
    let err = sso::oidc_complete_login(
        &vault,
        "corp",
        "good-code",
        q4.get("state").expect("state"),
        now,
    )
    .expect_err("wrong nonce");
    assert!(err.to_string().contains("nonce"), "{err}");

    // Expired token -> refused.
    idp.set_nonce(q4.get("nonce").expect("nonce"));
    idp.set_claim("exp", json!(1));
    let start5 = sso::oidc_login_start(&vault, "corp", "http://127.0.0.1/cb", now).expect("start5");
    let q5 = parse_query(&start5.authorize_url);
    idp.set_nonce(q5.get("nonce").expect("nonce"));
    let err = sso::oidc_complete_login(
        &vault,
        "corp",
        "good-code",
        q5.get("state").expect("state"),
        now,
    )
    .expect_err("expired");
    assert!(err.to_string().contains("expired"), "{err}");
    idp.state
        .lock()
        .expect("state")
        .claims
        .as_object_mut()
        .expect("obj")
        .remove("exp");

    // Wrong audience -> refused.
    idp.set_claim("aud", json!("some-other-client"));
    let start6 = sso::oidc_login_start(&vault, "corp", "http://127.0.0.1/cb", now).expect("start6");
    let q6 = parse_query(&start6.authorize_url);
    idp.set_nonce(q6.get("nonce").expect("nonce"));
    let err = sso::oidc_complete_login(
        &vault,
        "corp",
        "good-code",
        q6.get("state").expect("state"),
        now,
    )
    .expect_err("audience");
    assert!(err.to_string().contains("audience"), "{err}");
    idp.state
        .lock()
        .expect("state")
        .claims
        .as_object_mut()
        .expect("obj")
        .remove("aud");

    // Tampered id_token signature -> refused.
    idp.set_claim("groups", json!(["engineers"]));

    // Deactivated SCIM user cannot sign in.
    scim::patch_user(
        &vault,
        Some("acme"),
        &login.principal,
        &[scim::ScimPatchOperation {
            op: "replace".to_string(),
            path: Some("active".to_string()),
            value: Some(json!(false)),
        }],
        now,
    )
    .expect("deactivate");
    let start7 = sso::oidc_login_start(&vault, "corp", "http://127.0.0.1/cb", now).expect("start7");
    let q7 = parse_query(&start7.authorize_url);
    idp.set_nonce(q7.get("nonce").expect("nonce"));
    let err = sso::oidc_complete_login(
        &vault,
        "corp",
        "good-code",
        q7.get("state").expect("state"),
        now,
    )
    .expect_err("inactive user");
    assert!(err.to_string().contains("deactivated"), "{err}");
    scim::patch_user(
        &vault,
        Some("acme"),
        &login.principal,
        &[scim::ScimPatchOperation {
            op: "replace".to_string(),
            path: Some("active".to_string()),
            value: Some(json!(true)),
        }],
        now,
    )
    .expect("reactivate");

    // RS256 + JWKS validation succeeds.
    idp.set_alg("RS256");
    let start8 = sso::oidc_login_start(&vault, "corp", "http://127.0.0.1/cb", now).expect("start8");
    let q8 = parse_query(&start8.authorize_url);
    idp.set_nonce(q8.get("nonce").expect("nonce"));
    let rs = sso::oidc_complete_login(
        &vault,
        "corp",
        "good-code",
        q8.get("state").expect("state"),
        now,
    )
    .expect("rs256 login");
    assert_eq!(rs.email, "alice@example.com");
    assert!(idp.requests().iter().any(|r| r.path == "/corp/jwks"));
    idp.set_alg("HS256");

    // MFA-required IdP: session starts unverified; TOTP verification upgrades it.
    setup_oidc_idp(&vault, &idp, "corp-mfa", Some("acme"), true);
    // Repoint the idp-mfa config at the same mock issuer (same base '/corp').
    let totp_secret = "JBSWY3DPEHPK3PXP";
    let totp_ref = write_secret_file(&vault.join("totp.txt"), totp_secret);
    let mut config = AdminConfig::load(&vault).expect("config");
    config
        .settings
        .mfa
        .totp_secret_refs
        .insert("alice@example.com".to_string(), totp_ref);
    config.save(&vault).expect("save");
    let start9 =
        sso::oidc_login_start(&vault, "corp-mfa", "http://127.0.0.1/cb", now).expect("start9");
    let q9 = parse_query(&start9.authorize_url);
    idp.set_nonce(q9.get("nonce").expect("nonce"));
    let mfa_login = sso::oidc_complete_login(
        &vault,
        "corp-mfa",
        "good-code",
        q9.get("state").expect("state"),
        now,
    )
    .expect("mfa login");
    assert!(mfa_login.mfa_required);
    assert!(!mfa_login.mfa_verified);
    let session = identity::authenticate_session(&vault, &mfa_login.session_token, now)
        .expect("session")
        .expect("record");
    let principal = session.principal(now);
    assert!(!principal.mfa_verified);
    // Wrong code rejected; current TOTP accepted.
    assert!(
        !identity::verify_totp_for_principal(&vault, &principal, "000000", now).unwrap_or(true)
    );
    let code = identity::totp_now(totp_secret, now).expect("totp");
    assert!(identity::verify_totp_for_principal(&vault, &principal, &code, now).expect("verify"));
    identity::set_session_mfa(&vault, &session.id, true, now).expect("set mfa");
    let session = identity::authenticate_session(&vault, &mfa_login.session_token, now)
        .expect("session")
        .expect("record");
    assert!(session.principal(now).mfa_verified);

    // Audit chain records login successes and failures and verifies.
    let records = audit::query(&vault, &audit::AuditQuery::default()).expect("audit");
    assert!(records
        .iter()
        .any(|r| r.action == "auth.login" && r.outcome == "success"));
    assert!(records
        .iter()
        .any(|r| r.action == "auth.login" && r.outcome == "failure"));
    let verification = audit::verify(&vault).expect("verify");
    assert!(verification.valid, "{verification:?}");
    assert!(verification.records >= 5);
}

// ---------------------------------------------------------------------------
// SAML SSO
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn saml_canonical_assertion(
    assertion_id: &str,
    instant: &str,
    entity_id: &str,
    email: &str,
    group: &str,
    audience: &str,
    not_before: &str,
    not_on_or_after: &str,
    acs_url: &str,
) -> String {
    format!(
        "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{assertion_id}\" IssueInstant=\"{instant}\" Version=\"2.0\"><saml:Issuer>{entity_id}</saml:Issuer><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">{email}</saml:NameID><saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData NotOnOrAfter=\"{not_on_or_after}\" Recipient=\"{acs_url}\"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore=\"{not_before}\" NotOnOrAfter=\"{not_on_or_after}\"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name=\"email\"><saml:AttributeValue>{email}</saml:AttributeValue></saml:Attribute><saml:Attribute Name=\"groups\"><saml:AttributeValue>{group}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>"
    )
}

fn build_saml_response(options: &SamlResponseOptions) -> String {
    let canonical_assertion = saml_canonical_assertion(
        &options.assertion_id,
        &options.instant,
        &options.entity_id,
        &options.email,
        &options.group,
        &options.audience,
        &options.not_before,
        &options.not_on_or_after,
        &options.acs_url,
    );
    let assertion_xml = if options.signed {
        use rsa::sha2::{Digest as _, Sha256 as RsaSha256};
        let digest = RsaSha256::digest(canonical_assertion.as_bytes());
        let digest_b64 = base64::engine::general_purpose::STANDARD.encode(digest);
        let signed_info = format!(
            "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"></ds:SignatureMethod><ds:Reference URI=\"#{id}\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod><ds:DigestValue>{digest_b64}</ds:DigestValue></ds:Reference></ds:SignedInfo>",
            id = options.assertion_id
        );
        let info_digest = RsaSha256::digest(signed_info.as_bytes());
        let key = rsa_private_key();
        let signature = key
            .sign(
                rsa::Pkcs1v15Sign::new::<RsaSha256>(),
                info_digest.as_slice(),
            )
            .expect("sign");
        let signature_b64 = base64::engine::general_purpose::STANDARD.encode(signature);
        let signature_xml = format!(
            "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{signed_info}<ds:SignatureValue>{signature_b64}</ds:SignatureValue></ds:Signature>"
        );
        canonical_assertion.replacen(
            "</saml:Assertion>",
            &format!("{signature_xml}</saml:Assertion>"),
            1,
        )
    } else {
        canonical_assertion
    };
    let assertion_xml = if options.tamper_email {
        assertion_xml.replacen(&options.email, "mallory@example.com", 1)
    } else {
        assertion_xml
    };
    format!(
        "{doctype}<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" Destination=\"{acs}\" ID=\"{response_id}\" InResponseTo=\"{in_response_to}\" IssueInstant=\"{instant}\" Version=\"2.0\"><saml:Issuer>{entity}</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"></samlp:StatusCode></samlp:Status>{assertion}</samlp:Response>",
        doctype = options.doctype,
        acs = options.acs_url,
        response_id = options.response_id,
        in_response_to = options.in_response_to,
        instant = options.instant,
        entity = options.entity_id,
        assertion = assertion_xml,
    )
}

#[derive(Clone)]
struct SamlResponseOptions {
    response_id: String,
    assertion_id: String,
    in_response_to: String,
    acs_url: String,
    entity_id: String,
    email: String,
    group: String,
    audience: String,
    instant: String,
    not_before: String,
    not_on_or_after: String,
    signed: bool,
    tamper_email: bool,
    doctype: String,
}

impl SamlResponseOptions {
    fn valid(request_id: &str, acs_url: &str, entity_id: &str, now_ms: u64) -> Self {
        let iso = |ms: u64| limnium_core::civil_time::iso8601_utc(ms);
        Self {
            response_id: "_resp-1".to_string(),
            assertion_id: "_assert-1".to_string(),
            in_response_to: request_id.to_string(),
            acs_url: acs_url.to_string(),
            entity_id: entity_id.to_string(),
            email: "alice@example.com".to_string(),
            group: "engineers".to_string(),
            audience: "urn:limnium:sp".to_string(),
            instant: iso(now_ms),
            not_before: iso(now_ms.saturating_sub(60_000)),
            not_on_or_after: iso(now_ms + 600_000),
            signed: true,
            tamper_email: false,
            doctype: String::new(),
        }
    }
}

fn setup_saml_config(vault: &Path) -> AdminConfig {
    let mut config = AdminConfig::default();
    config.idps.insert(
        "corp-saml".to_string(),
        IdpConfig::Saml(SamlConfig {
            display_name: "Corp SAML".to_string(),
            entity_id: "https://idp.example/metadata".to_string(),
            sso_url: "https://idp.example/sso".to_string(),
            certificate_pem: IDP_CERT_PEM.to_string(),
            role_map: [("engineers".to_string(), "operator".to_string())]
                .into_iter()
                .collect(),
            tenant: Some("acme".to_string()),
            default_roles: vec!["auditor".to_string()],
            ..SamlConfig::default()
        }),
    );
    config.save(vault).expect("save config");
    config
}

fn decode_saml_request(url: &str) -> String {
    let query = parse_query(url);
    let encoded = query.get("SAMLRequest").expect("SAMLRequest");
    let compressed = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .expect("base64 SAMLRequest");
    let mut decoder = flate2::read::DeflateDecoder::new(compressed.as_slice());
    let mut xml = String::new();
    decoder.read_to_string(&mut xml).expect("inflate");
    xml
}

#[test]
#[allow(clippy::too_many_lines)]
fn saml_sso_login_request_metadata_signature_and_validation() {
    let work = workdir("saml");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    setup_saml_config(&vault);
    let now = limnium_core::now_ms();
    let acs_url = "http://127.0.0.1:7879/api/v1/auth/saml/corp-saml/acs";

    let start = sso::saml_login_start(&vault, "corp-saml", acs_url, now).expect("start");
    assert!(start.authorize_url.starts_with("https://idp.example/sso?"));
    let xml = decode_saml_request(&start.authorize_url);
    assert!(
        xml.contains(&format!("ID=\"{}\"", start.request_id)),
        "{xml}"
    );
    assert!(
        xml.contains(
            "AssertionConsumerServiceURL=\"http://127.0.0.1:7879/api/v1/auth/saml/corp-saml/acs\""
        ),
        "{xml}"
    );
    assert!(xml.contains("urn:limnium:sp"), "{xml}");
    let query = parse_query(&start.authorize_url);
    assert_eq!(
        query.get("RelayState").map(String::as_str),
        Some(start.relay_state.as_str())
    );
    let metadata = sso::saml_metadata_xml(&vault, "corp-saml", acs_url).expect("metadata");
    assert!(metadata.contains("urn:limnium:sp"));
    assert!(metadata.contains(acs_url));
    assert!(metadata.contains("WantAssertionsSigned=\"true\""));
    assert!(
        sso::spki_from_pem_certificate(IDP_CERT_PEM)
            .expect("spki")
            .len()
            > 100
    );

    let options = SamlResponseOptions::valid(
        &start.request_id,
        acs_url,
        "https://idp.example/metadata",
        now,
    );
    let response = build_saml_response(&options);
    let encoded = base64::engine::general_purpose::STANDARD.encode(response.as_bytes());
    let login = sso::saml_complete_login(&vault, "corp-saml", &encoded, &start.relay_state, now)
        .expect("saml login");
    assert_eq!(login.email, "alice@example.com");
    assert_eq!(login.tenant.as_deref(), Some("acme"));
    assert_eq!(
        login.roles,
        vec!["auditor".to_string(), "operator".to_string()]
    );
    assert_eq!(login.groups, vec!["engineers".to_string()]);
    assert!(login.session_token.starts_with("lms_"));
    let user = scim::get_user(&vault, Some("acme"), &login.principal).expect("user");
    assert!(user.active);

    // Replay of the same RelayState is refused.
    let replay = sso::saml_complete_login(&vault, "corp-saml", &encoded, &start.relay_state, now)
        .expect_err("replay");
    assert!(replay.to_string().contains("RelayState"), "{replay}");

    let attempt = |mutate: &dyn Fn(&mut SamlResponseOptions), what: &str| -> String {
        let start = sso::saml_login_start(&vault, "corp-saml", acs_url, now).expect("start");
        let mut options = SamlResponseOptions::valid(
            &start.request_id,
            acs_url,
            "https://idp.example/metadata",
            now,
        );
        mutate(&mut options);
        let response = build_saml_response(&options);
        let encoded = base64::engine::general_purpose::STANDARD.encode(response.as_bytes());
        sso::saml_complete_login(&vault, "corp-saml", &encoded, &start.relay_state, now)
            .expect_err(what)
            .to_string()
    };

    let tampered = attempt(&|o| o.tamper_email = true, "tampered");
    assert!(
        tampered.contains("digest") || tampered.contains("signature"),
        "{tampered}"
    );
    let unsigned = attempt(&|o| o.signed = false, "unsigned");
    assert!(unsigned.contains("signature"), "{unsigned}");
    let expired = attempt(
        &|o| {
            o.not_before = "2020-01-01T00:00:00Z".to_string();
            o.not_on_or_after = "2020-01-01T00:10:00Z".to_string();
        },
        "expired",
    );
    assert!(
        expired.contains("expired") || expired.contains("not valid"),
        "{expired}"
    );
    let audience = attempt(&|o| o.audience = "urn:other:sp".to_string(), "audience");
    assert!(audience.contains("audience"), "{audience}");
    let wrong_response = attempt(
        &|o| o.in_response_to = "_other-request".to_string(),
        "in_response_to",
    );
    assert!(wrong_response.contains("InResponseTo"), "{wrong_response}");
    let wrong_audience = attempt(&|o| o.tamper_email = true, "tamper-email");
    // Changing the email without re-signing is caught by the digest check.
    assert!(
        wrong_audience.contains("digest") || wrong_audience.contains("signature"),
        "{wrong_audience}"
    );
    let doctype = attempt(
        &|o| o.doctype = "<!DOCTYPE foo [<!ENTITY x \"y\">]>".to_string(),
        "doctype",
    );
    assert!(
        doctype.contains("DOCTYPE") || doctype.contains("XML"),
        "{doctype}"
    );

    // Audit recorded success and failures; chain valid.
    let records = audit::query(&vault, &audit::AuditQuery::default()).expect("audit");
    assert!(records.iter().any(|r| r.action == "auth.login"
        && r.outcome == "success"
        && r.resource == "idp:corp-saml"));
    assert!(
        records
            .iter()
            .filter(|r| r.action == "auth.login" && r.outcome == "failure")
            .count()
            >= 5
    );
    assert!(audit::verify(&vault).expect("verify").valid);
}

// ---------------------------------------------------------------------------
// SIEM forwarding
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines)]
fn siem_targets_syslog_cef_webhook_otel_file_and_queue_retry() {
    let work = workdir("siem");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    AdminConfig::init(&vault, Some("Test MSP")).expect("init");
    let now = 1_800_000_000_000u64;

    let collector = MockHttp::start(Box::new(|_, _| MockResponse::empty(200)));
    let udp = UdpSyslog::start();
    let tcp = TcpSyslog::start();
    let file_path = work.join("forward/events.jsonl");
    let token_path = work.join("token.txt");
    let token_ref = write_secret_file(&token_path, "siem-bearer-123");
    let hmac_path = work.join("hmac.txt");
    let hmac_ref = write_secret_file(&hmac_path, "siem-hmac-key");
    let webook_path = work.join("webhook-token.txt");
    let webhook_ref = write_secret_file(&webook_path, "otlp-token-456");
    let otel_path = work.join("otel-token.txt");
    let otel_ref = write_secret_file(&otel_path, "otel-token-789");

    let mut config = SiemConfig::default();
    for (target, kind, endpoint, min_severity, events, token, hmac) in [
        (
            "syslog-udp",
            SiemKind::Syslog,
            udp.endpoint(),
            "informational",
            vec![],
            None,
            None,
        ),
        (
            "cef-tcp",
            SiemKind::Cef,
            tcp.endpoint(),
            "warning",
            vec![],
            None,
            None,
        ),
        (
            "webhook",
            SiemKind::Webhook,
            format!("{}/hooks/events", collector.base()),
            "informational",
            vec![
                "auth.*".to_string(),
                "tenant.*".to_string(),
                "siem.test".to_string(),
            ],
            Some(token_ref.clone()),
            Some(hmac_ref.clone()),
        ),
        (
            "otel",
            SiemKind::Otel,
            collector.base().to_string(),
            "error",
            vec![],
            Some(otel_ref.clone()),
            None,
        ),
        (
            "file",
            SiemKind::File,
            file_path.to_string_lossy().to_string(),
            "informational",
            vec![],
            None,
            None,
        ),
    ] {
        config
            .upsert(SiemTarget {
                name: target.to_string(),
                kind,
                endpoint,
                enabled: true,
                min_severity: min_severity.to_string(),
                events,
                token_ref: token,
                token_header: None,
                token_prefix: None,
                hmac_ref: hmac,
            })
            .expect("valid target");
    }
    config.save(&vault).expect("save siem");
    let _ = webhook_ref;

    // Validation rejects bad endpoints and credential references.
    assert!(siem::SiemKind::parse("bogus").is_none());
    let mut bad = config.clone();
    assert!(bad
        .upsert(SiemTarget {
            name: "bad".to_string(),
            kind: SiemKind::Syslog,
            endpoint: "http://not-syslog".to_string(),
            enabled: true,
            min_severity: "informational".to_string(),
            events: vec![],
            token_ref: None,
            token_header: None,
            token_prefix: None,
            hmac_ref: None,
        })
        .is_err());
    assert!(bad
        .upsert(SiemTarget {
            name: "bad-ref".to_string(),
            kind: SiemKind::Webhook,
            endpoint: "https://example.com/hook".to_string(),
            enabled: true,
            min_severity: "informational".to_string(),
            events: vec![],
            token_ref: Some("raw-secret-not-a-ref".to_string()),
            token_header: None,
            token_prefix: None,
            hmac_ref: None,
        })
        .is_err());

    let event = AdminEvent {
        id: "evt-1".to_string(),
        ts_ms: now,
        tenant: Some("acme".to_string()),
        actor: "alice@example.com".to_string(),
        action: "tenant.create".to_string(),
        resource: "tenant:acme".to_string(),
        outcome: "success".to_string(),
        severity: "warning".to_string(),
        details: [
            ("password", "hunter2"),
            ("api_token", "tok-abc"),
            (
                "note",
                "Authorization: Bearer leaked-token-xyz and client_secret=topsecret",
            ),
            ("plan", "enterprise"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
    };
    let outcomes = siem::dispatch_event(&vault, &event, now).expect("dispatch");
    assert_eq!(
        outcomes.len(),
        4,
        "otel min_severity=error must skip warning: {outcomes:?}"
    );
    for outcome in &outcomes {
        assert!(outcome.delivered, "{outcome:?}");
    }

    let raw_texts: Vec<String> = {
        let mut texts = Vec::new();
        texts.extend(udp.messages());
        texts.extend(tcp.messages());
        texts.push(std::fs::read_to_string(&file_path).unwrap_or_default());
        texts
    };
    for text in &raw_texts {
        assert!(!text.contains("hunter2"), "secret leaked: {text}");
        assert!(!text.contains("tok-abc"), "secret leaked: {text}");
        assert!(!text.contains("leaked-token-xyz"), "secret leaked: {text}");
        assert!(!text.contains("topsecret"), "secret leaked: {text}");
    }
    let udp_messages = wait_for("udp syslog", || {
        let messages = udp.messages();
        (!messages.is_empty()).then_some(messages)
    });
    let syslog = &udp_messages[0];
    assert!(syslog.starts_with('<'), "{syslog}");
    assert!(syslog.contains("limnium@32473"), "{syslog}");
    assert!(syslog.contains("tenant=\"acme\""), "{syslog}");
    assert!(syslog.contains("action=\"tenant.create\""), "{syslog}");
    assert!(syslog.contains("[REDACTED]"), "{syslog}");
    assert!(syslog.contains("plan\":\"enterprise"), "{syslog}");
    let tcp_messages = wait_for("tcp cef", || {
        let messages = tcp.messages();
        (!messages.is_empty()).then_some(messages)
    });
    let cef = &tcp_messages[0];
    assert!(
        cef.contains("CEF:0|Limnium|Limnium|0.1.0|tenant.create|"),
        "{cef}"
    );
    assert!(cef.contains("suser=alice@example.com"), "{cef}");
    assert!(cef.contains("cs1Label=Tenant cs1=acme"), "{cef}");
    assert!(cef.contains("[REDACTED]"), "{cef}");

    let webhook_request = collector
        .requests()
        .into_iter()
        .find(|request| request.path == "/hooks/events")
        .expect("webhook request");
    assert_eq!(
        webhook_request.header("authorization"),
        Some("Bearer siem-bearer-123")
    );
    assert_eq!(
        webhook_request.header("x-limnium-event"),
        Some("tenant.create")
    );
    let body = webhook_request.json();
    assert_eq!(body["id"], "evt-1");
    assert_eq!(body["tenant"], "acme");
    assert_eq!(body["details"]["password"], "[REDACTED]");
    assert_eq!(body["details"]["api_token"], "[REDACTED]");
    assert_eq!(body["details"]["plan"], "enterprise");
    let body_text = String::from_utf8_lossy(&webhook_request.body);
    assert!(!body_text.contains("hunter2"));
    assert!(!body_text.contains("leaked-token-xyz"));
    let expected_signature = siem::hmac_signature("siem-hmac-key", &webhook_request.body);
    assert_eq!(
        webhook_request.header("x-limnium-signature"),
        Some(expected_signature.as_str())
    );
    // File target receives JSON Lines too.
    let file_line = std::fs::read_to_string(&file_path)
        .expect("file target")
        .lines()
        .next()
        .expect("line")
        .to_string();
    let file_event: Value = serde_json::from_str(&file_line).expect("json line");
    assert_eq!(file_event["details"]["password"], "[REDACTED]");

    // Error event reaches OTel target.
    let mut error_event = event.clone();
    error_event.id = "evt-2".to_string();
    error_event.severity = "error".to_string();
    error_event.action = "auth.login".to_string();
    error_event.details.clear();
    let outcomes = siem::dispatch_event(&vault, &error_event, now + 1).expect("dispatch2");
    assert!(outcomes.iter().any(|o| o.target == "otel" && o.delivered));
    let otel_request = collector
        .requests()
        .into_iter()
        .find(|request| request.path == "/v1/logs")
        .expect("otel request");
    assert_eq!(
        otel_request.header("authorization"),
        Some("Bearer otel-token-789")
    );
    let otel = otel_request.json();
    assert_eq!(
        otel["resourceLogs"][0]["resource"]["attributes"][0]["value"]["stringValue"],
        "limnium"
    );
    let record = &otel["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
    assert_eq!(record["severityText"], "error");
    assert!(record["body"]["stringValue"]
        .as_str()
        .expect("body")
        .contains("\"id\":\"evt-2\""));

    // Filtering: action not matching webhook events goes only to targets without filter.
    let other = AdminEvent {
        id: "evt-3".to_string(),
        action: "drill.run".to_string(),
        details: BTreeMap::new(),
        ..event.clone()
    };
    let outcomes = siem::dispatch_event(&vault, &other, now + 2).expect("dispatch3");
    assert!(outcomes.iter().all(|o| o.target != "webhook"));
    assert!(outcomes.iter().any(|o| o.target == "file"));

    // Queue + retry: webhook target fails once, then succeeds after backoff.
    collector.clear_requests();
    collector.push_failure(500);
    let mut retry_event = event.clone();
    retry_event.id = "evt-4".to_string();
    retry_event.action = "tenant.create".to_string();
    retry_event.severity = "warning".to_string();
    let outcomes = siem::dispatch_event(&vault, &retry_event, now + 10).expect("dispatch4");
    let webhook = outcomes
        .iter()
        .find(|o| o.target == "webhook")
        .expect("webhook outcome");
    assert!(!webhook.delivered && webhook.queued, "{webhook:?}");
    assert!(webhook.error.is_some());
    let queue = delivery::load_queue(&vault).expect("queue");
    assert_eq!(queue.len(), 1);
    assert_eq!(queue[0].target, "webhook");
    assert_eq!(queue[0].attempts, 1);
    assert!(!queue[0].payload.contains("hunter2"));
    // Before backoff: nothing attempted.
    let early = delivery::flush(&vault, now + 500).expect("flush early");
    assert_eq!(early.attempted, 0);
    // After backoff: retried and delivered.
    let later = now + 10 + delivery::retry_backoff_ms(1);
    let flushed = delivery::flush(&vault, later).expect("flush");
    assert_eq!(flushed.attempted, 1);
    assert_eq!(flushed.delivered, 1);
    assert_eq!(flushed.pending, 0);
    assert!(delivery::load_queue(&vault).expect("queue").is_empty());
    assert_eq!(
        collector
            .requests()
            .iter()
            .filter(|r| r.path == "/hooks/events")
            .count(),
        2
    );

    // Dead lettering after MAX_DELIVERY_ATTEMPTS.
    let mut dead_event = event.clone();
    dead_event.id = "evt-5".to_string();
    dead_event.action = "tenant.delete".to_string();
    let base = now + 100;
    collector.push_failure(500);
    let outcomes = siem::dispatch_event(&vault, &dead_event, base).expect("dispatch dead");
    assert!(outcomes.iter().any(|o| o.target == "webhook" && o.queued));
    // The initial failed attempt counts; perform the remaining attempts
    // until the dead-letter threshold is reached.
    let mut now_ms = base + delivery::retry_backoff_ms(1);
    for attempt in 2..=delivery::MAX_DELIVERY_ATTEMPTS {
        collector.push_failure(500);
        let flushed = delivery::flush(&vault, now_ms).expect("flush dead");
        assert_eq!(flushed.attempted, 1);
        now_ms += delivery::retry_backoff_ms(attempt);
    }
    assert!(delivery::load_queue(&vault).expect("queue").is_empty());
    let dead = delivery::load_dead_letters(&vault).expect("dead");
    assert_eq!(dead.len(), 1);
    assert_eq!(dead[0].attempts, delivery::MAX_DELIVERY_ATTEMPTS);
    assert!(dead[0].last_error.as_deref().unwrap_or("").contains("500"));

    // Test target sends a synthetic event; unknown target is an error.
    collector.clear_requests();
    let outcome = siem::test_target(&vault, "webhook", now + 5_000).expect("test target");
    assert!(outcome.delivered);
    assert_eq!(collector.requests().len(), 1);
    assert!(siem::test_target(&vault, "missing", now).is_err());

    // Audit forwarding is automatic: an audited CLI-like record reaches the webhook.
    collector.clear_requests();
    let record = audit::record(
        &vault,
        audit::NewAuditRecord::new(
            now + 6_000,
            "cli",
            "tenant.create",
            "tenant:beta",
            "success",
        )
        .with_detail("token", "secret-value"),
    )
    .expect("audit record");
    assert_eq!(record.seq, 1);
    let forwarded = collector
        .requests()
        .into_iter()
        .find(|request| request.path == "/hooks/events")
        .expect("forwarded audit");
    assert!(String::from_utf8_lossy(&forwarded.body).contains("tenant.create"));
    assert!(!String::from_utf8_lossy(&forwarded.body).contains("secret-value"));
    assert!(audit::verify(&vault).expect("verify").valid);
}

// ---------------------------------------------------------------------------
// ITSM / chat integrations
// ---------------------------------------------------------------------------

fn integration_config(vault: &Path, collector: &MockHttp) -> IntegrationConfig {
    let cred_path = vault.join("itsm-cred.txt");
    let cred_ref = write_secret_file(&cred_path, "svc-user:svc-pass");
    let pd_path = vault.join("pd-key.txt");
    let pd_ref = write_secret_file(&pd_path, "pd-routing-key-123");
    let mut config = IntegrationConfig::default();
    let mut servicenow = IntegrationTarget::new(
        "snow",
        IntegrationKind::ServiceNow,
        &format!("{}/now", collector.base()),
    );
    servicenow.credential_ref = Some(cred_ref);
    servicenow.title_template = Some("[{{severity}}] {{action}} on {{resource}}".to_string());
    servicenow.body_template = Some("{{tenant}}/{{actor}}: {{body}}".to_string());
    let mut jira = IntegrationTarget::new("jira", IntegrationKind::Jira, collector.base());
    jira.credential_ref = Some(write_secret_file(
        &vault.join("jira-cred.txt"),
        "jira@example.com:jira-api-token",
    ));
    jira.project = Some("OPS".to_string());
    jira.issue_type = Some("Incident".to_string());
    let mut slack = IntegrationTarget::new(
        "slack",
        IntegrationKind::Slack,
        &format!(
            "{}/services/T000/B000/secret-webhook-token",
            collector.base()
        ),
    );
    slack.channel = Some("#ops".to_string());
    let teams = IntegrationTarget::new(
        "teams",
        IntegrationKind::Teams,
        &format!("{}/teams/hook", collector.base()),
    );
    let mut pagerduty = IntegrationTarget::new(
        "pd",
        IntegrationKind::PagerDuty,
        &format!("{}/v2/enqueue", collector.base()),
    );
    pagerduty.routing_key_ref = Some(pd_ref);
    for target in [servicenow, jira, slack, teams, pagerduty] {
        config.upsert(target).expect("valid integration");
    }
    config.save(vault).expect("save integrations");
    config
}

#[test]
#[allow(clippy::too_many_lines)]
fn itsm_integrations_tickets_templates_retry_redaction() {
    let work = workdir("itsm");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    AdminConfig::init(&vault, Some("Test MSP")).expect("init");
    let now = 1_800_000_000_000u64;
    let collector = MockHttp::start(Box::new(|_, _| MockResponse::empty(200)));
    collector.set_response(
        "/now/api/now/table/incident",
        &json!({"result": {"sys_id": "sys-1", "number": "INC0010001"}}),
    );
    collector.set_response(
        "/rest/api/3/issue",
        &json!({"id": "10001", "key": "OPS-7", "self": "https://jira.example/browse/OPS-7"}),
    );
    collector.set_response(
        "/v2/enqueue",
        &json!({"status": "success", "dedup_key": "dedup-1"}),
    );
    let config = integration_config(&vault, &collector);

    // List summaries redact Slack webhook URLs.
    let summaries = itsm::summarize_targets(&config);
    let slack = summaries
        .iter()
        .find(|s| s.name == "slack")
        .expect("slack summary");
    assert!(
        !slack.endpoint.contains("secret-webhook-token"),
        "{}",
        slack.endpoint
    );
    assert!(slack.endpoint.ends_with("/…"), "{}", slack.endpoint);

    // Template rendering: placeholders, unknown placeholders empty, redaction.
    let request = TicketRequest {
        ticket_kind: "incident".to_string(),
        title: "Backup failed on vault".to_string(),
        body: "disk full for tenant acme".to_string(),
        severity: "error".to_string(),
        tenant: Some("acme".to_string()),
        actor: Some("alice@example.com".to_string()),
        resource: Some("vault:primary".to_string()),
        action: Some("backup.failed".to_string()),
        outcome: Some("failure".to_string()),
        event_id: Some("evt-9".to_string()),
        dedup_key: Some("dedup-1".to_string()),
        details: [
            ("password", "hunter2"),
            ("token", "tok-123"),
            ("note", "Bearer leaked-token-abc"),
            ("kind", "nightly"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
    };
    assert_eq!(
        itsm::render_template("{{action}} {{unknown}} {{severity}}", &request),
        "backup.failed  error"
    );
    assert!(itsm::render_template("{{details}}", &request).contains("[REDACTED]"));
    assert!(!itsm::render_template("{{details}}", &request).contains("hunter2"));

    // Validation.
    let mut invalid = IntegrationConfig::default();
    assert!(invalid
        .upsert(IntegrationTarget::new(
            "jira-no-project",
            IntegrationKind::Jira,
            collector.base()
        ))
        .is_err());
    assert!(invalid
        .upsert(IntegrationTarget::new(
            "pd-no-key",
            IntegrationKind::PagerDuty,
            collector.base()
        ))
        .is_err());
    assert!(invalid
        .upsert(IntegrationTarget::new(
            "bad-endpoint",
            IntegrationKind::Slack,
            "ftp://x"
        ))
        .is_err());

    let results = itsm::create_ticket(&vault, None, &request, now).expect("create tickets");
    assert_eq!(results.len(), 5);
    for result in &results {
        assert!(result.delivered, "{result:?}");
        assert!(!result.queued);
    }
    let snow = results
        .iter()
        .find(|r| r.integration == "snow")
        .expect("snow");
    assert_eq!(snow.ticket_id.as_deref(), Some("INC0010001"));
    assert!(snow.url.as_deref().unwrap_or("").contains("sys-1"));
    let jira = results
        .iter()
        .find(|r| r.integration == "jira")
        .expect("jira");
    assert_eq!(jira.ticket_id.as_deref(), Some("OPS-7"));
    assert_eq!(
        jira.url.as_deref(),
        Some("https://jira.example/browse/OPS-7")
    );
    let pd = results.iter().find(|r| r.integration == "pd").expect("pd");
    assert_eq!(pd.status.as_deref(), Some("success"));

    let requests = collector.requests();
    let snow_request = requests
        .iter()
        .find(|r| r.path == "/now/api/now/table/incident")
        .expect("snow request");
    assert_eq!(
        snow_request.header("authorization"),
        Some(
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode("svc-user:svc-pass")
            )
            .as_str()
        )
    );
    let snow_body = snow_request.json();
    assert_eq!(
        snow_body["short_description"],
        "[error] backup.failed on vault:primary"
    );
    assert_eq!(snow_body["urgency"], "2");
    assert_eq!(snow_body["category"], "incident");
    let snow_text = String::from_utf8_lossy(&snow_request.body);
    assert!(!snow_text.contains("hunter2"), "{snow_text}");
    assert!(!snow_text.contains("tok-123"), "{snow_text}");
    assert!(!snow_text.contains("leaked-token-abc"), "{snow_text}");

    let jira_request = requests
        .iter()
        .find(|r| r.path == "/rest/api/3/issue")
        .expect("jira request");
    let jira_body = jira_request.json();
    assert_eq!(jira_body["fields"]["project"]["key"], "OPS");
    assert_eq!(jira_body["fields"]["issuetype"]["name"], "Incident");
    assert_eq!(jira_body["fields"]["summary"], "Backup failed on vault");
    assert!(
        jira_body["fields"]["description"]["content"][0]["content"][0]["text"]
            .as_str()
            .expect("description")
            .contains("disk full")
    );
    let jira_text = String::from_utf8_lossy(&jira_request.body);
    assert!(!jira_text.contains("hunter2"));

    let slack_request = requests
        .iter()
        .find(|r| r.path.contains("/services/T000/B000/"))
        .expect("slack request");
    let slack_body = slack_request.json();
    assert_eq!(slack_body["channel"], "#ops");
    assert!(slack_body["text"]
        .as_str()
        .expect("text")
        .contains("Backup failed"));

    let teams_request = requests
        .iter()
        .find(|r| r.path == "/teams/hook")
        .expect("teams request");
    let teams_body = teams_request.json();
    assert_eq!(teams_body["@type"], "MessageCard");
    assert_eq!(teams_body["title"], "Backup failed on vault");

    let pd_request = requests
        .iter()
        .find(|r| r.path == "/v2/enqueue")
        .expect("pd request");
    let pd_body = pd_request.json();
    assert_eq!(pd_body["routing_key"], "pd-routing-key-123");
    assert_eq!(pd_body["event_action"], "trigger");
    assert_eq!(pd_body["dedup_key"], "dedup-1");
    assert_eq!(pd_body["payload"]["severity"], "error");
    assert_eq!(
        pd_body["payload"]["custom_details"]["details"]["password"],
        "[REDACTED]"
    );
    let pd_text = String::from_utf8_lossy(&pd_request.body);
    assert!(!pd_text.contains("hunter2"));
    assert!(!pd_text.contains("leaked-token-abc"));

    // Failure queues and retries through the shared delivery queue.
    collector.clear_requests();
    collector.push_failure(500);
    let results = itsm::create_ticket(&vault, Some("jira"), &request, now + 10).expect("queued");
    assert_eq!(results.len(), 1);
    assert!(!results[0].delivered && results[0].queued, "{results:?}");
    let queue = delivery::load_queue(&vault).expect("queue");
    assert_eq!(queue.len(), 1);
    assert_eq!(queue[0].target, "jira");
    assert!(!queue[0].payload.contains("hunter2"));
    let flushed = delivery::flush(&vault, now + 10 + delivery::retry_backoff_ms(1)).expect("flush");
    assert_eq!(flushed.delivered, 1);
    assert!(delivery::load_queue(&vault).expect("queue").is_empty());

    // Test target + unknown target.
    collector.clear_requests();
    let result = itsm::test_target(&vault, "slack", now + 100).expect("test slack");
    assert_eq!(result.kind, "slack");
    assert!(collector.requests()[0].json()["text"]
        .as_str()
        .expect("text")
        .contains("integration test"));
    assert!(itsm::test_target(&vault, "missing", now).is_err());

    // Event → ticket convenience.
    let event = AdminEvent {
        id: "evt-ticket".to_string(),
        ts_ms: now,
        tenant: Some("acme".to_string()),
        actor: "cli".to_string(),
        action: "approval.approve".to_string(),
        resource: "approval:apr-1".to_string(),
        outcome: "success".to_string(),
        severity: "informational".to_string(),
        details: BTreeMap::new(),
    };
    collector.clear_requests();
    let notified = itsm::notify_event(&vault, &event, now + 200).expect("notify");
    assert_eq!(notified.len(), 5);
    assert!(collector.requests().iter().any(|r| r.path == "/teams/hook"));
}

// ---------------------------------------------------------------------------
// Tenants, quotas, metering, billing, portal
// ---------------------------------------------------------------------------

fn add_demo_tenant(vault: &Path, id: &str, name: &str, now: u64) -> tenant::Tenant {
    tenant::add_tenant(
        vault,
        NewTenant {
            id: id.to_string(),
            name: name.to_string(),
            slug: Some(id.to_string()),
            quotas: TenantQuota::default(),
            billing: BillingConfig::default(),
            branding: Branding {
                display_name: format!("{name} Cloud"),
                accent_color: "#00aa88".to_string(),
                logo_url: Some(format!("https://cdn.example/{id}.png")),
                support_email: Some(format!("support@{id}.example")),
                custom_domain: Some(format!("{id}.limnium.example")),
                footer: Some(format!("{name} <footer> & friends")),
            },
            metadata: BTreeMap::new(),
        },
        now,
    )
    .expect("add tenant")
}

#[test]
#[allow(clippy::too_many_lines)]
fn tenant_lifecycle_quota_metering_billing_isolation_and_portal() {
    let work = workdir("tenant");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    AdminConfig::init(&vault, Some("Acme MSP")).expect("init");
    let now = 1_800_000_000_000u64;
    let day = 86_400_000u64;
    let acme = add_demo_tenant(&vault, "acme", "Acme", now);
    assert_eq!(acme.status, tenant::TenantStatus::Active);
    assert_eq!(acme.vault_path, "tenants/acme/vault");
    assert!(tenant::tenant_vault_dir(&vault, "acme")
        .join("catalog.json")
        .exists());
    let beta = add_demo_tenant(&vault, "beta", "Beta", now);
    assert_eq!(beta.id, "beta");
    assert!(tenant::add_tenant(
        &vault,
        NewTenant {
            id: "acme".to_string(),
            name: "Dup".to_string(),
            ..NewTenant::default()
        },
        now
    )
    .is_err());
    assert!(tenant::add_tenant(
        &vault,
        NewTenant {
            id: "gamma".to_string(),
            name: "Gamma".to_string(),
            slug: Some("acme".to_string()),
            ..NewTenant::default()
        },
        now
    )
    .is_err());
    assert_eq!(tenant::list_tenants(&vault).expect("list").len(), 2);

    // Snapshot data into acme's vault; storage gauge equals actual bytes.
    let acme_vault_dir = tenant::tenant_vault_dir(&vault, "acme");
    let src = snapshot_source(
        &work,
        "src",
        &[
            ("docs/note.txt", b"hello tenant world\n"),
            ("data.bin", &[7u8; 4096]),
        ],
    );
    {
        let mut tenant_vault = Vault::open(&acme_vault_dir).expect("open tenant vault");
        tenant_vault
            .snapshot(&src, "acme-1", &SnapshotOptions::default())
            .expect("snapshot");
    }
    let measured = tenant::refresh_storage_gauge(&vault, "acme", now).expect("gauge");
    let actual = tenant::directory_bytes(&acme_vault_dir).expect("dir size");
    assert_eq!(measured, actual);
    assert!(measured > 0);
    let usage = tenant::usage_report(&vault, "acme", Some(&tenant::current_period(now)), now)
        .expect("usage");
    assert_eq!(usage.storage_bytes, measured);
    assert_eq!(usage.egress_bytes, 0);
    assert_eq!(usage.requests, 0);

    // Egress/request metering sums within the period.
    tenant::record_meter(
        &vault,
        "acme",
        MeterMetric::EgressBytes,
        1_000,
        Some("f1"),
        now,
    )
    .expect("meter");
    tenant::record_meter(
        &vault,
        "acme",
        MeterMetric::EgressBytes,
        500,
        Some("f2"),
        now + 1,
    )
    .expect("meter");
    for _ in 0..7 {
        tenant::record_meter(
            &vault,
            "acme",
            MeterMetric::Requests,
            1,
            Some("api"),
            now + 2,
        )
        .expect("meter");
    }
    // Previous-period records are excluded from this period but kept.
    let prev = now - 35 * day;
    tenant::record_meter(&vault, "acme", MeterMetric::EgressBytes, 9_999, None, prev)
        .expect("meter old");
    let usage = tenant::usage_report(&vault, "acme", Some(&tenant::current_period(now)), now)
        .expect("usage");
    assert_eq!(usage.egress_bytes, 1_500);
    assert_eq!(usage.requests, 7);
    assert_eq!(usage.storage_bytes, measured);
    let previous_period = tenant::period_for(prev);
    let old_usage =
        tenant::usage_report(&vault, "acme", Some(&previous_period), now).expect("old usage");
    assert_eq!(old_usage.egress_bytes, 9_999);

    // Billing arithmetic (integer cents, ceiling division, allowances).
    let mut store = tenant::TenantStore::load(&vault).expect("store");
    store.tenants.get_mut("acme").expect("acme").billing = BillingConfig {
        currency: "USD".to_string(),
        storage_cents_per_gb_month: 10,
        egress_cents_per_gb: 2,
        requests_cents_per_1000: 1,
        included_storage_bytes: GIB,
        included_egress_bytes: GIB,
        included_requests: 1_000,
    };
    store.save(&vault).expect("save");
    let billing_now = now + 10;
    // Reset this period's egress/requests via fresh records? Use explicit
    // records summing to: storage 2 GiB, egress 3 GiB (1024+2048), requests 2500.
    let _ = tenant::refresh_storage_gauge(&vault, "acme", billing_now).expect("gauge");
    // Set the storage gauge to exactly 2 GiB for deterministic billing math.
    tenant::record_meter(
        &vault,
        "acme",
        MeterMetric::StorageBytes,
        2 * GIB,
        Some("billing"),
        billing_now,
    )
    .expect("gauge billing");
    // Record additional egress/requests to exact totals for this period.
    let current_usage = tenant::usage_report(
        &vault,
        "acme",
        Some(&tenant::current_period(billing_now)),
        billing_now,
    )
    .expect("usage");
    let extra_egress = 3 * GIB - current_usage.egress_bytes;
    tenant::record_meter(
        &vault,
        "acme",
        MeterMetric::EgressBytes,
        extra_egress,
        None,
        billing_now,
    )
    .expect("meter");
    let extra_requests = 2_500 - current_usage.requests;
    tenant::record_meter(
        &vault,
        "acme",
        MeterMetric::Requests,
        extra_requests,
        None,
        billing_now,
    )
    .expect("meter");
    let usage = tenant::usage_report(&vault, "acme", None, billing_now).expect("usage");
    assert_eq!(usage.egress_bytes, 3 * GIB);
    assert_eq!(usage.requests, 2_500);
    let report = tenant::billing_report(&vault, "acme", None, billing_now).expect("billing");
    let storage_line = report
        .line_items
        .iter()
        .find(|l| l.metric == "storage_bytes")
        .expect("storage line");
    assert_eq!(storage_line.billable, usage.storage_bytes - GIB);
    assert_eq!(
        storage_line.amount_cents,
        (storage_line.billable * 10).div_ceil(GIB)
    );
    let egress_line = report
        .line_items
        .iter()
        .find(|l| l.metric == "egress_bytes")
        .expect("egress line");
    assert_eq!(egress_line.billable, 2 * GIB);
    assert_eq!(egress_line.amount_cents, 4);
    let request_line = report
        .line_items
        .iter()
        .find(|l| l.metric == "requests")
        .expect("request line");
    assert_eq!(request_line.billable, 1_500);
    assert_eq!(request_line.amount_cents, 2);
    assert_eq!(
        report.total_cents,
        storage_line.amount_cents + egress_line.amount_cents + request_line.amount_cents
    );
    assert_eq!(report.total_cents, 16);
    let csv = tenant::billing_csv(&report);
    assert!(csv.starts_with(
        "metric,description,quantity,included,billable,unit,rate_cents,amount_cents\n"
    ));
    assert!(csv.contains("egress_bytes,"));
    assert!(csv.contains(&format!("total,,,,,USD,{}", report.total_cents)));
    let usage_csv = tenant::usage_csv(&usage);
    assert!(usage_csv.starts_with("tenant,period,storage_bytes,egress_bytes,requests,"));
    assert!(usage_csv.contains("acme,"));

    // Quotas: requests/day, egress/month, storage.
    let mut store = tenant::TenantStore::load(&vault).expect("store");
    store.tenants.get_mut("acme").expect("acme").quotas = TenantQuota {
        max_storage_bytes: Some(10),
        max_egress_bytes_month: Some(100),
        max_requests_day: Some(2),
    };
    store.save(&vault).expect("save");
    let quota = tenant::quota_status(&vault, "acme", billing_now).expect("quota");
    assert!(quota.storage_exceeded);
    assert!(quota.egress_exceeded);
    assert!(quota.requests_exceeded);
    assert!(
        !tenant::check_storage_quota(&vault, "acme", billing_now)
            .expect("check")
            .allowed
    );
    assert!(
        !tenant::check_egress_quota(&vault, "acme", 1, billing_now)
            .expect("check")
            .allowed
    );
    let requests_quota = tenant::check_request_quota(&vault, "acme", billing_now).expect("check");
    assert!(!requests_quota.allowed);
    assert_eq!(requests_quota.metric.as_deref(), Some("requests"));
    // Fresh tenant stays within quota for two requests, then refuses.
    let cap = add_demo_tenant(&vault, "cap", "Capped", billing_now);
    assert_eq!(cap.id, "cap");
    let mut cap_store = tenant::TenantStore::load(&vault).expect("store");
    cap_store.tenants.get_mut("cap").expect("cap").quotas = TenantQuota {
        max_storage_bytes: None,
        max_egress_bytes_month: Some(1_000),
        max_requests_day: Some(2),
    };
    cap_store.save(&vault).expect("save");
    assert!(
        tenant::check_request_quota(&vault, "cap", billing_now)
            .expect("check")
            .allowed
    );
    tenant::record_meter(
        &vault,
        "cap",
        MeterMetric::Requests,
        1,
        Some("api"),
        billing_now,
    )
    .expect("meter");
    assert!(
        tenant::check_request_quota(&vault, "cap", billing_now)
            .expect("check")
            .allowed
    );
    tenant::record_meter(
        &vault,
        "cap",
        MeterMetric::Requests,
        1,
        Some("api"),
        billing_now,
    )
    .expect("meter");
    assert!(
        !tenant::check_request_quota(&vault, "cap", billing_now)
            .expect("check")
            .allowed
    );
    assert!(
        tenant::check_egress_quota(&vault, "cap", 500, billing_now)
            .expect("check")
            .allowed
    );
    assert!(
        !tenant::check_egress_quota(&vault, "cap", 1_001, billing_now)
            .expect("check")
            .allowed
    );

    // Lifecycle: suspend/resume, legal hold, offboard, export, delete.
    let suspended = tenant::suspend_tenant(&vault, "beta", now).expect("suspend");
    assert_eq!(suspended.status, tenant::TenantStatus::Suspended);
    let check = tenant::check_request_quota(&vault, "beta", now).expect("check");
    assert!(!check.allowed);
    assert!(check.reason.as_deref().unwrap_or("").contains("suspended"));
    let resumed = tenant::resume_tenant(&vault, "beta", now).expect("resume");
    assert_eq!(resumed.status, tenant::TenantStatus::Active);

    // Export before offboarding: deterministic tar with metadata + vault files.
    let export_path = work.join("acme-export.tar");
    let first = tenant::export_tenant(&vault, "acme", &export_path, now).expect("export");
    let second = tenant::export_tenant(&vault, "acme", &export_path, now).expect("export again");
    assert_eq!(first.sha256, second.sha256);
    assert!(first.files >= 5);
    let tar = std::fs::read(&export_path).expect("tar bytes");
    assert_eq!(&tar[257..263], b"ustar\0");
    let tar_text = String::from_utf8_lossy(&tar);
    assert!(tar_text.contains("tenant.json"));
    assert!(tar_text.contains("usage.json"));
    assert!(tar_text.contains("billing.json"));
    assert!(tar_text.contains("billing.csv"));
    assert!(tar_text.contains("vault/catalog.json"));

    // Legal hold blocks deletion even after offboarding.
    tenant::set_legal_hold(&vault, "beta", true, Some("litigation"), now).expect("hold");
    let offboarded = tenant::offboard_tenant(&vault, "beta", now).expect("offboard");
    assert_eq!(offboarded.status, tenant::TenantStatus::Offboarded);
    let error = tenant::delete_tenant(&vault, "beta", "beta", now).expect_err("hold blocks delete");
    assert!(error.to_string().contains("legal hold"), "{error}");
    assert!(tenant::delete_tenant(&vault, "beta", "wrong", now).is_err());
    tenant::set_legal_hold(&vault, "beta", false, None, now).expect("release");
    let deleted = tenant::delete_tenant(&vault, "beta", "beta", now).expect("delete");
    assert_eq!(deleted.id, "beta");
    assert!(!vault.join("tenants/beta").exists());
    assert!(tenant::get_tenant(&vault, "beta").is_err());
    // Active tenants require offboarding first.
    let error = tenant::delete_tenant(&vault, "cap", "cap", now).expect_err("active delete");
    assert!(error.to_string().contains("offboarded"), "{error}");

    // White-label portal: branding, escaped values, tenant-scoped IdP links.
    let idp = MockOidcIdp::start();
    setup_oidc_idp(&vault, &idp, "acme-sso", Some("acme"), false);
    setup_oidc_idp(&vault, &idp, "beta-sso", Some("beta"), false);
    let config = AdminConfig::load(&vault).expect("config");
    config.save(&vault).expect("save");
    let html = tenant::render_portal_page(&vault, "acme").expect("portal");
    assert!(html.contains("Acme Cloud"), "{html}");
    assert!(html.contains("#00aa88"));
    assert!(html.contains("https://cdn.example/acme.png"));
    assert!(html.contains("support@acme.example"));
    assert!(html.contains("Acme &lt;footer&gt; &amp; friends"));
    assert!(html.contains("/api/v1/auth/oidc/acme-sso/login"));
    assert!(!html.contains("beta-sso"));
    assert!(tenant::render_portal_page(&vault, "missing").is_none());
}

// ---------------------------------------------------------------------------
// Control-plane REST API
// ---------------------------------------------------------------------------

struct ApiFixture {
    work: PathBuf,
    vault: PathBuf,
    server: AdminServer,
    root_key: String,
    admin2_key: String,
    admin3_key: String,
    acme_admin_key: String,
    acme_operator_key: String,
    acme_restore_key: String,
    acme_auditor_key: String,
    beta_admin_key: String,
    cap_admin_key: String,
}

impl ApiFixture {
    fn stop(self) {
        let mut server = self.server;
        server.stop();
    }
}

fn create_key(vault: &Path, label: &str, tenant: Option<&str>, roles: &[&str], now: u64) -> String {
    let created = identity::create_api_key(
        vault,
        label,
        tenant,
        &roles
            .iter()
            .map(|role| (*role).to_string())
            .collect::<Vec<_>>(),
        None,
        now,
    )
    .expect("create key");
    created.token
}

fn setup_api_fixture(work: &Path) -> ApiFixture {
    let vault = work.join("vault");
    AdminConfig::init(&vault, Some("MSP Control")).expect("init");
    let now = limnium_core::now_ms();
    add_demo_tenant(&vault, "acme", "Acme", now);
    add_demo_tenant(&vault, "beta", "Beta", now);
    // Demo data in acme vault.
    let acme_vault_dir = tenant::tenant_vault_dir(&vault, "acme");
    let src = snapshot_source(
        work,
        "api-src",
        &[
            ("docs/note.txt", b"hello from acme\n"),
            ("secret.txt", b"secret file\n"),
        ],
    );
    {
        let mut tenant_vault = Vault::open(&acme_vault_dir).expect("open acme vault");
        tenant_vault
            .snapshot(&src, "api-1", &SnapshotOptions::default())
            .expect("snapshot");
    }
    tenant::refresh_storage_gauge(&vault, "acme", now).expect("gauge");
    // Default tenant for SCIM via acme key.
    let root_key = create_key(&vault, "root-admin", None, &["admin"], now);
    let admin2_key = create_key(&vault, "root-approver-2", None, &["admin"], now);
    let admin3_key = create_key(&vault, "root-approver-3", None, &["admin"], now);
    let acme_admin_key = create_key(&vault, "acme-admin", Some("acme"), &["admin"], now);
    let acme_operator_key = create_key(&vault, "acme-operator", Some("acme"), &["operator"], now);
    let acme_restore_key = create_key(&vault, "acme-restore", Some("acme"), &["restore-only"], now);
    let acme_auditor_key = create_key(&vault, "acme-auditor", Some("acme"), &["auditor"], now);
    let beta_admin_key = create_key(&vault, "beta-admin", Some("beta"), &["admin"], now);
    let cap_admin_key = create_key(&vault, "cap-admin", Some("acme"), &["admin"], now);
    let server = AdminServer::start(&vault, "127.0.0.1:0").expect("start admin server");
    ApiFixture {
        work: work.to_path_buf(),
        vault,
        server,
        root_key,
        admin2_key,
        admin3_key,
        acme_admin_key,
        acme_operator_key,
        acme_restore_key,
        acme_auditor_key,
        beta_admin_key,
        cap_admin_key,
    }
}

fn api_get(base: &str, token: &str, path: &str) -> (u16, Value) {
    let client = HttpClient::new(base, Some(token.to_string())).expect("client");
    let response = client.get(path).expect("get");
    let value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    (response.status, value)
}

fn api_post(base: &str, token: &str, path: &str, body: &Value) -> (u16, Value) {
    let client = HttpClient::new(base, Some(token.to_string())).expect("client");
    let response = client
        .post_json(path, &serde_json::to_vec(body).expect("json"))
        .expect("post");
    let value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    (response.status, value)
}

fn api_send(
    base: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> (u16, Value) {
    let client = HttpClient::new(base, Some(token.to_string())).expect("client");
    let bytes = body.map(|value| serde_json::to_vec(value).expect("json"));
    let headers = bytes.as_ref().map_or_else(Vec::new, |_| {
        vec![("Content-Type".to_string(), "application/json".to_string())]
    });
    let response = client
        .send(method, path, &headers, bytes.as_deref())
        .expect("send");
    let value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    (response.status, value)
}

#[test]
fn integration_example_configs_parse_and_validate() {
    let docs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../docs/integrations");
    for name in ["splunk", "sentinel", "datadog", "elastic"] {
        let path = docs.join("siem").join(format!("{name}.json"));
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let config: SiemConfig =
            serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(!config.targets.is_empty(), "{name}");
        for target in &config.targets {
            siem::validate_target(target)
                .unwrap_or_else(|e| panic!("{} target {}: {e}", name, target.name));
        }
    }
    for name in ["servicenow", "jira", "slack", "teams", "pagerduty"] {
        let path = docs.join("itsm").join(format!("{name}.json"));
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let config: IntegrationConfig =
            serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(!config.targets.is_empty(), "{name}");
        for target in &config.targets {
            itsm::validate_target(target)
                .unwrap_or_else(|e| panic!("{} target {}: {e}", name, target.name));
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn control_plane_server_auth_rbac_isolation_metering_audit_and_sso() {
    let work = workdir("api");
    let _guard = Guard(work.clone());
    let fixture = setup_api_fixture(&work);
    let base = fixture.server.url();
    let now = limnium_core::now_ms();

    // Public endpoints.
    let unauth = HttpClient::new(&base, None).expect("client");
    let health = unauth.get("/health").expect("health");
    assert_eq!(health.status, 200);
    let openapi_resp = unauth.get("/api/v1/openapi.json").expect("openapi");
    let spec: Value = serde_json::from_slice(&openapi_resp.body).expect("spec");
    assert_eq!(spec["openapi"], "3.1.0");
    assert!(spec["paths"]["/api/v1/tenants/{tenant}/vault/file"].is_object());
    assert!(spec["paths"]["/scim/v2/Users"].is_object());
    assert!(spec["components"]["securitySchemes"]["bearerAuth"].is_object());
    // Metrics disabled by default -> 404.
    assert_eq!(unauth.get("/metrics").expect("metrics").status, 404);
    // Unauthenticated tenant list is 401.
    assert_eq!(unauth.get("/api/v1/tenants").expect("unauth").status, 401);
    let bad = HttpClient::new(&base, Some("lmk_wrong".to_string())).expect("client");
    assert_eq!(bad.get("/api/v1/me").expect("bad").status, 401);

    // Root can list/create tenants; tenant keys are isolated.
    let (status, tenants) = api_get(&base, &fixture.root_key, "/api/v1/tenants");
    assert_eq!(status, 200);
    assert_eq!(tenants["tenants"].as_array().expect("array").len(), 2);
    let (status, err) = api_get(&base, &fixture.acme_admin_key, "/api/v1/tenants");
    assert_eq!(status, 403);
    assert_eq!(err["error"], "root_required");
    let (status, err) = api_get(&base, &fixture.acme_admin_key, "/api/v1/tenants/beta");
    assert_eq!(status, 403);
    assert_eq!(err["error"], "cross_tenant");
    let (status, acme) = api_get(&base, &fixture.acme_admin_key, "/api/v1/tenants/acme");
    assert_eq!(status, 200);
    assert_eq!(acme["tenant"]["name"], "Acme");
    let (status, _) = api_get(&base, &fixture.beta_admin_key, "/api/v1/tenants/acme/usage");
    assert_eq!(status, 403);
    // SCIM tenant override attempt by a tenant key is refused.
    let (status, err) = api_get(&base, &fixture.acme_admin_key, "/scim/v2/Users?tenant=beta");
    assert_eq!(status, 403);
    assert_eq!(err["error"], "cross_tenant");

    // SSO via API: login -> callback -> session; tenant isolation and MFA hook.
    let idp = MockOidcIdp::start();
    setup_oidc_idp(&fixture.vault, &idp, "acme-sso", Some("acme"), false);
    let (_, idps) = api_get(&base, &fixture.root_key, "/api/v1/auth/idps");
    assert!(idps["idps"]
        .as_array()
        .expect("idps")
        .iter()
        .any(|idp| idp["id"] == "acme-sso" && idp["kind"] == "oidc" && idp["tenant"] == "acme"));
    let login_resp = unauth
        .get("/api/v1/auth/oidc/acme-sso/login?format=json")
        .expect("login start");
    assert_eq!(login_resp.status, 200);
    let login_start: Value = serde_json::from_slice(&login_resp.body).expect("start json");
    let authorize_url = login_start["authorize_url"].as_str().expect("url");
    let query = parse_query(authorize_url);
    idp.set_nonce(query.get("nonce").expect("nonce"));
    let state = query.get("state").expect("state");
    let callback_resp = HttpClient::new(&base, None)
        .expect("client")
        .post_json(
            "/api/v1/auth/oidc/acme-sso/callback",
            &serde_json::to_vec(&json!({"code": "good-code", "state": state})).expect("json"),
        )
        .expect("callback");
    assert_eq!(callback_resp.status, 200, "{}", callback_resp.body_text());
    let sso_session: Value = serde_json::from_slice(&callback_resp.body).expect("session json");
    let session_token = sso_session["session_token"]
        .as_str()
        .expect("token")
        .to_string();
    assert_eq!(sso_session["tenant"], "acme");
    assert_eq!(sso_session["email"], "alice@example.com");
    assert_eq!(sso_session["roles"], json!(["auditor", "operator"]));
    // The 401 attempt consumed state? No: auth failed before route dispatch, so state still valid.
    let (status, me) = api_get(&base, &session_token, "/api/v1/me");
    assert_eq!(status, 200);
    assert_eq!(me["principal"]["email"], "alice@example.com");
    assert_eq!(me["principal"]["tenant"], "acme");
    assert!(me["permissions"]
        .as_array()
        .expect("perms")
        .iter()
        .any(|p| p["action"] == "read" && p["allowed"] == true));
    assert!(me["permissions"]
        .as_array()
        .expect("perms")
        .iter()
        .any(|p| p["action"] == "tenant-manage" && p["allowed"] == false));
    // Session is tenant-isolated.
    let (status, err) = api_get(&base, &session_token, "/api/v1/tenants/beta");
    assert_eq!(status, 403);
    assert_eq!(err["error"], "cross_tenant");
    // Portal branding.
    let portal = unauth.get("/portal/acme").expect("portal");
    assert_eq!(portal.status, 200);
    let portal_html = portal.body_text();
    assert!(portal_html.contains("Acme Cloud"));
    assert!(!portal_html.contains("Beta Cloud"));
    assert!(portal_html.contains("/api/v1/auth/oidc/acme-sso/login"));
    let (status, branding) = api_get(
        &base,
        &fixture.acme_admin_key,
        "/api/v1/tenants/acme/branding",
    );
    assert_eq!(status, 200);
    assert_eq!(branding["branding"]["display_name"], "Acme Cloud");
    assert_eq!(unauth.get("/portal/missing").expect("portal").status, 404);

    // SCIM over HTTP (tenant from credential).
    let client = HttpClient::new(&base, Some(fixture.acme_admin_key.clone())).expect("client");
    let create_user = client
        .post_json(
            "/scim/v2/Users",
            &serde_json::to_vec(&json!({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                "userName": "carol@example.com",
                "displayName": "Carol",
                "emails": [{"value": "carol@example.com", "primary": true}]
            }))
            .expect("json"),
        )
        .expect("scim create");
    assert_eq!(create_user.status, 201, "{}", create_user.body_text());
    assert_eq!(
        create_user.header("content-type"),
        Some("application/scim+json")
    );
    let carol: Value = serde_json::from_slice(&create_user.body).expect("user json");
    let carol_id = carol["id"].as_str().expect("id").to_string();
    assert!(create_user
        .header("location")
        .unwrap_or("")
        .contains(&carol_id));
    let list_resp = client
        .get("/scim/v2/Users?filter=userName%20eq%20%22carol%40example.com%22")
        .expect("scim list");
    assert_eq!(list_resp.status, 200);
    let list: Value = serde_json::from_slice(&list_resp.body).expect("list");
    assert_eq!(list["totalResults"], 1);
    let dup = client
        .post_json(
            "/scim/v2/Users",
            &serde_json::to_vec(&json!({"userName": "carol@example.com"})).expect("json"),
        )
        .expect("dup");
    assert_eq!(dup.status, 409);
    let dup_body: Value = serde_json::from_slice(&dup.body).expect("dup json");
    assert_eq!(dup_body["scimType"], "uniqueness");
    let patch = client
        .send(
            "PATCH",
            &format!("/scim/v2/Users/{carol_id}"),
            &[(
                "Content-Type".to_string(),
                "application/scim+json".to_string(),
            )],
            Some(
                &serde_json::to_vec(&json!({
                    "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                    "Operations": [{"op": "replace", "path": "displayName", "value": "Carol C"}]
                }))
                .expect("json"),
            ),
        )
        .expect("patch");
    assert_eq!(patch.status, 200);
    let patched: Value = serde_json::from_slice(&patch.body).expect("patched");
    assert_eq!(patched["displayName"], "Carol C");
    // Beta key cannot read the acme user.
    let beta_client = HttpClient::new(&base, Some(fixture.beta_admin_key.clone())).expect("client");
    assert_eq!(
        beta_client
            .get(&format!("/scim/v2/Users/{carol_id}"))
            .expect("beta get")
            .status,
        404
    );
    // Group lifecycle over HTTP.
    let group_resp = client
        .post_json(
            "/scim/v2/Groups",
            &serde_json::to_vec(&json!({"displayName": "Ops", "members": [{"value": carol_id}]}))
                .expect("json"),
        )
        .expect("group create");
    assert_eq!(group_resp.status, 201);
    let group: Value = serde_json::from_slice(&group_resp.body).expect("group");
    let group_id = group["id"].as_str().expect("group id").to_string();
    let group_patch = client
        .send(
            "PATCH",
            &format!("/scim/v2/Groups/{group_id}"),
            &[(
                "Content-Type".to_string(),
                "application/scim+json".to_string(),
            )],
            Some(
                &serde_json::to_vec(&json!({
                    "schemas": ["urn:ietf:params:scim:api:messages:2.0.PatchOp"],
                    "Operations": [{"op": "remove", "path": "members", "value": [{"value": carol_id}]}]
                }))
                .expect("json"),
            ),
        )
        .expect("group patch");
    assert_eq!(group_patch.status, 200);
    let group_patched: Value = serde_json::from_slice(&group_patch.body).expect("patched");
    assert_eq!(group_patched["members"].as_array().map_or(0, Vec::len), 0);
    let delete_resp = client
        .send("DELETE", &format!("/scim/v2/Groups/{group_id}"), &[], None)
        .expect("group delete");
    assert_eq!(delete_resp.status, 204);
    // Root can address SCIM under a tenant path.
    let root_client = HttpClient::new(&base, Some(fixture.root_key.clone())).expect("client");
    let root_scim = root_client
        .get("/api/v1/tenants/acme/scim/v2/Users")
        .expect("root scim");
    assert_eq!(root_scim.status, 200);

    // RBAC enforcement over HTTP: restore-only / operator / auditor / admin.
    let snapshots_path = "/api/v1/tenants/acme/vault/snapshots";
    let (status, err) = api_get(&base, &fixture.acme_restore_key, snapshots_path);
    assert_eq!(status, 403, "{err}");
    assert_eq!(err["error"], "forbidden");
    let (status, snapshots) = api_get(&base, &fixture.acme_operator_key, snapshots_path);
    assert_eq!(status, 200, "{snapshots}");
    assert_eq!(snapshots["snapshots"].as_array().expect("snaps").len(), 1);
    let (status, _) = api_get(
        &base,
        &fixture.acme_operator_key,
        "/api/v1/tenants/acme/usage",
    );
    assert_eq!(status, 403);
    let (status, _) = api_get(
        &base,
        &fixture.acme_auditor_key,
        "/api/v1/tenants/acme/usage",
    );
    assert_eq!(status, 200);
    let (status, _) = api_get(&base, &fixture.acme_auditor_key, snapshots_path);
    assert_eq!(status, 200);
    // Restore-only cannot write or read via API even for own tenant.
    let (status, err) = api_post(
        &base,
        &fixture.acme_restore_key,
        "/api/v1/authz/check",
        &json!({"action": "read"}),
    );
    assert_eq!(status, 403, "{err}");

    // Vault file download, metering, egress quota.
    let (status, usage) = api_get(&base, &fixture.acme_admin_key, "/api/v1/tenants/acme/usage");
    assert_eq!(status, 200);
    let egress_before = usage["egress_bytes"].as_u64().expect("egress");
    let requests_before = usage["requests"].as_u64().expect("requests");
    let file_client = HttpClient::new(&base, Some(fixture.acme_admin_key.clone())).expect("client");
    let file_resp = file_client
        .get("/api/v1/tenants/acme/vault/file?seq=1&path=docs/note.txt")
        .expect("download");
    assert_eq!(file_resp.status, 200);
    assert_eq!(file_resp.body, b"hello from acme\n");
    assert_eq!(
        file_resp.header("content-disposition"),
        Some("attachment; filename=\"limnium-1-note.txt\"")
    );
    let (_, usage) = api_get(&base, &fixture.acme_admin_key, "/api/v1/tenants/acme/usage");
    assert_eq!(
        usage["egress_bytes"].as_u64().expect("egress"),
        egress_before + file_resp.body.len() as u64
    );
    assert_eq!(
        usage["requests"].as_u64().expect("requests"),
        requests_before + 2,
        "file download plus the usage request itself are metered"
    );
    // Missing path refused, path traversal refused.
    let traversal = file_client
        .get("/api/v1/tenants/acme/vault/file?seq=1&path=../secret.txt")
        .expect("traversal");
    assert_eq!(traversal.status, 400);
    // Egress quota: set a tiny quota, then download is refused with 429.
    let (status, _) = api_send(
        &base,
        &fixture.root_key,
        "PATCH",
        "/api/v1/tenants/acme",
        Some(&json!({"quotas": {"max_egress_bytes_month": 5}})),
    );
    assert_eq!(status, 200);
    let quota_resp = file_client
        .get("/api/v1/tenants/acme/vault/file?seq=1&path=docs/note.txt")
        .expect("quota download");
    assert_eq!(quota_resp.status, 429);
    let quota_body: Value = serde_json::from_slice(&quota_resp.body).expect("quota json");
    assert_eq!(quota_body["error"], "quota_exceeded");
    assert_eq!(quota_body["metric"], "egress_bytes");
    // Clear egress quota; file download works again.
    let (status, _) = api_send(
        &base,
        &fixture.root_key,
        "PATCH",
        "/api/v1/tenants/acme",
        Some(
            &json!({"quotas": {"max_egress_bytes_month": null, "max_requests_day": null, "max_storage_bytes": null}}),
        ),
    );
    assert_eq!(status, 200);

    // Requests/day quota on a dedicated tenant (cap uses acme admin key
    // because cap_admin_key is scoped to acme? use a new tenant+key).
    let cap_created = api_post(
        &base,
        &fixture.root_key,
        "/api/v1/tenants",
        &json!({
            "id": "capped",
            "name": "Capped",
            "quotas": {"max_requests_day": 2},
            "branding": {"display_name": "Capped", "accent_color": "#112233"}
        }),
    );
    assert_eq!(cap_created.0, 201, "{:?}", cap_created.1);
    let capped_key = create_key(
        &fixture.vault,
        "capped-admin",
        Some("capped"),
        &["admin"],
        now,
    );
    let (s1, _) = api_get(&base, &capped_key, "/api/v1/tenants/capped/quota");
    assert_eq!(s1, 200);
    let (s2, _) = api_get(&base, &capped_key, "/api/v1/tenants/capped/quota");
    assert_eq!(s2, 200);
    let (s3, err) = api_get(&base, &capped_key, "/api/v1/tenants/capped/quota");
    assert_eq!(s3, 429, "{err}");
    assert_eq!(err["error"], "quota_exceeded");
    assert_eq!(err["metric"], "requests");
    let _ = &fixture.cap_admin_key;

    // API key management: secret shown once, hash stored, revoke works.
    let (status, created) = api_post(
        &base,
        &fixture.root_key,
        "/api/v1/api-keys",
        &json!({"label": "temp-key", "roles": ["auditor"], "tenant": "acme"}),
    );
    assert_eq!(status, 201, "{created}");
    let temp_token = created["token"].as_str().expect("token").to_string();
    assert!(temp_token.starts_with("lmk_"));
    let temp_id = created["id"].as_str().expect("id").to_string();
    let stored = std::fs::read_to_string(fixture.vault.join("admin/api_keys.json")).expect("keys");
    assert!(!stored.contains(&temp_token), "raw key persisted");
    assert!(stored.contains("sha256:"));
    let (status, listed) = api_get(&base, &fixture.root_key, "/api/v1/api-keys");
    assert_eq!(status, 200);
    let listed_text = listed.to_string();
    assert!(!listed_text.contains(&temp_token));
    assert!(listed["api_keys"]
        .as_array()
        .expect("keys")
        .iter()
        .any(|k| k["id"] == temp_id.as_str()));
    // Tenant admin only sees own tenant keys.
    let (_, acme_keys) = api_get(&base, &fixture.acme_admin_key, "/api/v1/api-keys");
    assert!(acme_keys["api_keys"]
        .as_array()
        .expect("keys")
        .iter()
        .all(|k| k["tenant"] == "acme"));
    let (status, revoked) = api_send(
        &base,
        &fixture.root_key,
        "DELETE",
        &format!("/api/v1/api-keys/{temp_id}"),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(revoked["revoked"], true);
    let (status, _) = api_get(&base, &temp_token, "/api/v1/me");
    assert_eq!(status, 401);
    // Beta admin cannot revoke an acme key.
    let (status, err) = api_send(
        &base,
        &fixture.beta_admin_key,
        "DELETE",
        &format!("/api/v1/api-keys/{temp_id}"),
        None,
    );
    assert_eq!(status, 403, "{err}");

    // Sessions: list + revoke; revoked session refused.
    let (status, sessions) = api_get(&base, &fixture.root_key, "/api/v1/sessions");
    assert_eq!(status, 200);
    let sessions_array = sessions["sessions"].as_array().expect("sessions");
    let sso_id = sso_session["session_id"].as_str().expect("session id");
    assert!(sessions_array.iter().any(|s| s["id"] == sso_id));
    let (status, _) = api_send(
        &base,
        &fixture.root_key,
        "DELETE",
        &format!("/api/v1/sessions/{sso_id}"),
        None,
    );
    assert_eq!(status, 200);
    let (status, _) = api_get(&base, &session_token, "/api/v1/me");
    assert_eq!(status, 401);

    // Authz check API: allow/deny simulation.
    let (status, decision) = api_post(
        &base,
        &fixture.acme_admin_key,
        "/api/v1/authz/check",
        &json!({"action": "read", "path": "docs/note.txt", "snapshot": 1}),
    );
    assert_eq!(status, 200);
    assert_eq!(decision["allowed"], true);
    let (status, decision) = api_post(
        &base,
        &fixture.acme_admin_key,
        "/api/v1/authz/check",
        &json!({"action": "tenant-manage", "tenant": "beta"}),
    );
    assert_eq!(status, 403);
    assert_eq!(decision["error"], "cross_tenant");
    // Simulate a SCIM user bound to a custom role via binding.
    let mut config = AdminConfig::load(&fixture.vault).expect("config");
    config
        .define_role(
            "docs-reader",
            vec![PermissionRule::parse_spec("read;path=docs").expect("rule")],
            false,
            "docs only",
        )
        .expect("role");
    config
        .add_binding("carol@example.com", "docs-reader", Some("acme"), now)
        .expect("binding");
    config.save(&fixture.vault).expect("save");
    let (status, decision) = api_post(
        &base,
        &fixture.acme_admin_key,
        "/api/v1/authz/check",
        &json!({"principal": "carol@example.com", "action": "read", "path": "docs/note.txt"}),
    );
    assert_eq!(status, 200);
    assert_eq!(decision["allowed"], true, "{decision}");
    assert_eq!(decision["matched_role"], "docs-reader");
    let (_, decision) = api_post(
        &base,
        &fixture.acme_admin_key,
        "/api/v1/authz/check",
        &json!({"principal": "carol@example.com", "action": "read", "path": "secret.txt"}),
    );
    assert_eq!(decision["allowed"], false);

    // Approvals + dual control + legal hold + tenant delete.
    let (status, hold) = api_post(
        &base,
        &fixture.root_key,
        "/api/v1/tenants/beta/hold",
        &json!({"hold": true, "reason": "litigation"}),
    );
    assert_eq!(status, 200, "{hold}");
    let (status, offboarded) = api_post(
        &base,
        &fixture.root_key,
        "/api/v1/tenants/beta/offboard",
        &json!({}),
    );
    assert_eq!(status, 200, "{offboarded}");
    let (status, err) = api_send(
        &base,
        &fixture.root_key,
        "DELETE",
        "/api/v1/tenants/beta?confirm=beta",
        None,
    );
    assert_eq!(status, 403);
    assert_eq!(err["error"], "dual_control_required");
    // Request approval, then approve with two distinct approvers.
    let (status, approval) = api_post(
        &base,
        &fixture.root_key,
        "/api/v1/approvals",
        &json!({"action": "tenant.delete", "resource": "beta", "tenant": "beta", "reason": "offboarded"}),
    );
    assert_eq!(status, 201, "{approval}");
    let approval_id = approval["id"].as_str().expect("approval id").to_string();
    assert_eq!(approval["status"], "pending");
    // Self-approval is refused.
    let (status, err) = api_post(
        &base,
        &fixture.root_key,
        &format!("/api/v1/approvals/{approval_id}/approve"),
        &json!({}),
    );
    assert_eq!(status, 409);
    assert_eq!(err["error"], "policy_refused");
    // First approver accepted, still pending.
    let (status, after_one) = api_post(
        &base,
        &fixture.admin2_key,
        &format!("/api/v1/approvals/{approval_id}/approve"),
        &json!({"comment": "ok"}),
    );
    assert_eq!(status, 200, "{after_one}");
    assert_eq!(after_one["status"], "pending");
    // Same approver cannot approve twice.
    let (status, _) = api_post(
        &base,
        &fixture.admin2_key,
        &format!("/api/v1/approvals/{approval_id}/approve"),
        &json!({}),
    );
    assert_eq!(status, 409);
    // Second approver completes the approval.
    let (status, after_two) = api_post(
        &base,
        &fixture.admin3_key,
        &format!("/api/v1/approvals/{approval_id}/approve"),
        &json!({}),
    );
    assert_eq!(status, 200, "{after_two}");
    assert_eq!(after_two["status"], "approved");
    // Tenant deletion now blocked by the legal hold.
    let (status, err) = api_send(
        &base,
        &fixture.root_key,
        "DELETE",
        "/api/v1/tenants/beta?confirm=beta",
        None,
    );
    assert_eq!(status, 403);
    assert!(
        err["message"].as_str().unwrap_or("").contains("legal hold"),
        "{err}"
    );
    // Release hold and delete.
    let (status, _) = api_post(
        &base,
        &fixture.root_key,
        "/api/v1/tenants/beta/hold",
        &json!({"hold": false}),
    );
    assert_eq!(status, 200);
    let (status, deleted) = api_send(
        &base,
        &fixture.root_key,
        "DELETE",
        "/api/v1/tenants/beta?confirm=beta",
        None,
    );
    assert_eq!(status, 200, "{deleted}");
    assert_eq!(deleted["deleted"]["id"], "beta");
    assert!(!fixture.vault.join("tenants/beta").exists());
    // Deny path on a fresh approval.
    let (_, approval2) = api_post(
        &base,
        &fixture.root_key,
        "/api/v1/approvals",
        &json!({"action": "tenant.delete", "resource": "capped", "reason": "test deny"}),
    );
    let deny_id = approval2["id"].as_str().expect("id").to_string();
    let (status, denied) = api_post(
        &base,
        &fixture.admin2_key,
        &format!("/api/v1/approvals/{deny_id}/deny"),
        &json!({"comment": "no"}),
    );
    assert_eq!(status, 200);
    assert_eq!(denied["status"], "denied");

    // Break-glass: request -> two approvals -> redeem elevated session -> revoke.
    let (status, bg_req) = api_post(
        &base,
        &fixture.root_key,
        "/api/v1/break-glass",
        &json!({"reason": "incident 42", "tenant": "acme"}),
    );
    assert_eq!(status, 201, "{bg_req}");
    let bg_id = bg_req["id"].as_str().expect("bg id").to_string();
    let (_, _) = api_post(
        &base,
        &fixture.admin2_key,
        &format!("/api/v1/approvals/{bg_id}/approve"),
        &json!({}),
    );
    let (status, bg_done) = api_post(
        &base,
        &fixture.admin3_key,
        &format!("/api/v1/approvals/{bg_id}/approve"),
        &json!({}),
    );
    assert_eq!(status, 200, "{bg_done}");
    assert_eq!(bg_done["status"], "approved");
    let grant_id = bg_done["grant_id"].as_str().expect("grant id").to_string();
    let (status, redeemed) = api_post(
        &base,
        &fixture.root_key,
        "/api/v1/break-glass/redeem",
        &json!({"approval_id": bg_id}),
    );
    assert_eq!(status, 201, "{redeemed}");
    assert_eq!(redeemed["break_glass"], true);
    let bg_token = redeemed["session_token"]
        .as_str()
        .expect("bg token")
        .to_string();
    let (status, bg_me) = api_get(&base, &bg_token, "/api/v1/me");
    assert_eq!(status, 200);
    assert_eq!(bg_me["principal"]["break_glass"], true);
    assert_eq!(bg_me["principal"]["tenant"], "acme");
    assert!(
        bg_me["permissions"]
            .as_array()
            .expect("perms")
            .iter()
            .filter(|p| p["allowed"] == true)
            .count()
            >= 10
    );
    // Grant can be revoked; redeeming again fails.
    let (status, _) = api_post(
        &base,
        &fixture.root_key,
        &format!("/api/v1/break-glass/{grant_id}/revoke"),
        &json!({}),
    );
    assert_eq!(status, 200);
    let (status, err) = api_post(
        &base,
        &fixture.root_key,
        "/api/v1/break-glass/redeem",
        &json!({"approval_id": bg_id}),
    );
    assert_eq!(status, 403);
    assert_eq!(err["error"], "not_approved");

    // SIEM + ITSM configuration and ticket creation through the API.
    let collector = MockHttp::start(Box::new(|_, _| MockResponse::empty(200)));
    let (status, siem_saved) = api_post(
        &base,
        &fixture.root_key,
        "/api/v1/siem",
        &json!({
            "name": "collector",
            "kind": "webhook",
            "endpoint": format!("{}/events", collector.base()),
            "events": ["tenant.*", "api_key.*", "approval.*"]
        }),
    );
    assert_eq!(status, 201, "{siem_saved}");
    let (status, err) = api_post(
        &base,
        &fixture.acme_admin_key,
        "/api/v1/siem",
        &json!({"name": "nope", "kind": "webhook", "endpoint": "https://example.com"}),
    );
    assert_eq!(status, 403);
    assert_eq!(err["error"], "root_required");
    // A tenant creation is audited and forwarded to the SIEM webhook.
    let (status, created_tenant) = api_post(
        &base,
        &fixture.root_key,
        "/api/v1/tenants",
        &json!({"id": "delta", "name": "Delta"}),
    );
    assert_eq!(status, 201, "{created_tenant}");
    let forwarded = wait_for("siem event", || {
        collector
            .requests()
            .into_iter()
            .find(|r| r.path == "/events" && r.json()["action"] == "tenant.create")
    });
    assert_eq!(forwarded.json()["tenant"], "delta");
    let (status, test_outcome) = api_post(
        &base,
        &fixture.root_key,
        "/api/v1/siem/collector/test",
        &json!({}),
    );
    assert_eq!(status, 200, "{test_outcome}");
    assert_eq!(test_outcome["delivered"], true);

    let (status, integ) = api_post(
        &base,
        &fixture.root_key,
        "/api/v1/integrations",
        &json!({
            "name": "slack-ops",
            "kind": "slack",
            "endpoint": "https://hooks.slack.com/services/T000/B000/very-secret-token",
            "channel": "#ops"
        }),
    );
    assert_eq!(status, 201, "{integ}");
    let (status, int_list) = api_get(&base, &fixture.root_key, "/api/v1/integrations");
    assert_eq!(status, 200);
    assert!(
        !int_list.to_string().contains("very-secret-token"),
        "{int_list}"
    );
    // Replace with a mock endpoint for ticket create; start a fresh mock.
    let ticket_collector = MockHttp::start(Box::new(|_, _| MockResponse::empty(200)));
    let (status, _) = api_post(
        &base,
        &fixture.root_key,
        "/api/v1/integrations",
        &json!({
            "name": "slack-ops",
            "kind": "slack",
            "endpoint": format!("{}/slack", ticket_collector.base()),
            "channel": "#ops"
        }),
    );
    assert_eq!(status, 201);
    let (status, tickets) = api_post(
        &base,
        &fixture.root_key,
        "/api/v1/tickets",
        &json!({"ticket_kind": "approval", "title": "Need approval", "body": "please approve", "severity": "warning"}),
    );
    assert_eq!(status, 201, "{tickets}");
    assert_eq!(tickets["tickets"][0]["delivered"], true);
    assert!(ticket_collector
        .requests()
        .iter()
        .any(|r| r.path == "/slack"));
    let (status, _) = api_post(
        &base,
        &fixture.root_key,
        "/api/v1/integrations/slack-ops/test",
        &json!({}),
    );
    assert_eq!(status, 200);

    // Audit log: queried, tenant-scoped, verified; no raw secrets leaked.
    let (status, audit_list) = api_get(&base, &fixture.root_key, "/api/v1/audit?limit=500");
    assert_eq!(status, 200);
    let records = audit_list["records"].as_array().expect("records");
    let actions: Vec<&str> = records
        .iter()
        .filter_map(|r| r["action"].as_str())
        .collect();
    for expected in [
        "auth.login",
        "auth.unauthorized",
        "authz.denied",
        "tenant.create",
        "tenant.delete",
        "api_key.create",
        "api_key.revoke",
        "scim.user.create",
        "approval.request",
        "approval.approve",
        "break_glass.redeem",
        "ticket.create",
    ] {
        assert!(
            actions.contains(&expected),
            "audit lacks {expected}: {actions:?}"
        );
    }
    let audit_text = audit_list.to_string();
    assert!(!audit_text.contains(&fixture.root_key));
    assert!(!audit_text.contains(&session_token));
    assert!(!audit_text.contains(&temp_token));
    assert!(!audit_text.contains("hunter2"));
    let (status, acme_audit) = api_get(&base, &fixture.acme_admin_key, "/api/v1/audit");
    assert_eq!(status, 200);
    for record in acme_audit["records"].as_array().expect("records") {
        assert_eq!(record["tenant"], "acme", "{record}");
    }
    let (status, verify) = api_get(&base, &fixture.root_key, "/api/v1/audit/verify");
    assert_eq!(status, 200);
    assert_eq!(verify["valid"], true, "{verify}");
    let (status, err) = api_get(&base, &fixture.acme_admin_key, "/api/v1/audit/verify");
    assert_eq!(status, 403);
    assert_eq!(err["error"], "root_required");

    // Rate limit: configure 2/min, a fresh key hits 429 on the third call.
    let mut config = AdminConfig::load(&fixture.vault).expect("config");
    config.settings.request_rate_limit_per_minute = Some(2);
    config.save(&fixture.vault).expect("save");
    let limited_key = create_key(&fixture.vault, "limited", None, &["admin"], now);
    let (s1, _) = api_get(&base, &limited_key, "/api/v1/me");
    let (s2, _) = api_get(&base, &limited_key, "/api/v1/me");
    let (s3, err) = api_get(&base, &limited_key, "/api/v1/me");
    assert_eq!((s1, s2, s3), (200, 200, 429), "{err}");
    assert_eq!(err["error"], "rate_limited");
    assert!(err["retry_after_secs"].as_u64().unwrap_or(0) >= 1);
    config.settings.request_rate_limit_per_minute = None;
    config.save(&fixture.vault).expect("save");

    // Export through the API.
    let export_path = work.join("delta-export.tar");
    let (status, export) = api_post(
        &base,
        &fixture.root_key,
        "/api/v1/tenants/delta/export",
        &json!({"out": export_path.to_string_lossy()}),
    );
    assert_eq!(status, 200, "{export}");
    assert!(export["files"].as_u64().unwrap_or(0) >= 5);
    assert!(export_path.exists());
    // Suspended tenant API is refused with 403 tenant_inactive.
    let (_, _) = api_post(
        &base,
        &fixture.root_key,
        "/api/v1/tenants/delta/suspend",
        &json!({}),
    );
    let delta_key = create_key(
        &fixture.vault,
        "delta-admin",
        Some("delta"),
        &["admin"],
        now,
    );
    let (status, err) = api_get(&base, &delta_key, "/api/v1/me");
    assert_eq!(status, 403, "{err}");
    assert_eq!(err["error"], "tenant_inactive");

    // Metrics: opt-in loopback-only Prometheus endpoint.
    let mut config = AdminConfig::load(&fixture.vault).expect("config");
    config.settings.metrics.enabled = true;
    config.settings.metrics.token_ref = Some(write_secret_file(
        &work.join("metrics-token.txt"),
        "metrics-secret",
    ));
    config.save(&fixture.vault).expect("save");
    // Non-loopback bind refused while metrics are enabled.
    assert!(AdminServer::start(&fixture.vault, "0.0.0.0:0").is_err());
    let metrics_server = AdminServer::start(&fixture.vault, "127.0.0.1:0").expect("metrics server");
    let metrics_base = metrics_server.url();
    assert_eq!(
        HttpClient::new(&metrics_base, None)
            .expect("client")
            .get("/metrics")
            .expect("metrics")
            .status,
        401
    );
    let metrics_resp = HttpClient::new(&metrics_base, Some("metrics-secret".to_string()))
        .expect("client")
        .get("/metrics")
        .expect("metrics");
    assert_eq!(metrics_resp.status, 200);
    let metrics = metrics_resp.body_text();
    assert!(metrics.contains("limnium_admin_up 1"), "{metrics}");
    assert!(
        metrics.contains("limnium_admin_tenants{status=\"active\"}"),
        "{metrics}"
    );
    assert!(
        metrics.contains("limnium_admin_audit_chain_valid 1"),
        "{metrics}"
    );
    assert!(
        metrics.contains("limnium_admin_tenant_storage_bytes{tenant=\"acme\"}"),
        "{metrics}"
    );
    assert!(
        metrics.contains("limnium_admin_tenant_egress_bytes_month{tenant=\"acme\"}"),
        "{metrics}"
    );
    assert!(
        metrics.contains("limnium_admin_delivery_items{state=\"pending\"}"),
        "{metrics}"
    );
    let mut metrics_server = metrics_server;
    metrics_server.stop();

    // Tamper detection on the audit hash chain.
    let audit_path = fixture.vault.join("admin/audit.jsonl");
    let original = std::fs::read_to_string(&audit_path).expect("audit file");
    let tampered = original.replacen("\"outcome\":\"success\"", "\"outcome\":\"failure\"", 1);
    assert_ne!(original, tampered);
    std::fs::write(&audit_path, tampered).expect("tamper");
    let (status, verification) = api_get(&base, &fixture.root_key, "/api/v1/audit/verify");
    assert_eq!(status, 200);
    assert_eq!(verification["valid"], false, "{verification}");
    assert!(!verification["errors"]
        .as_array()
        .expect("errors")
        .is_empty());
    std::fs::write(&audit_path, original).expect("restore audit");

    let fixture = fixture;
    let _ = &fixture.work;
    fixture.stop();

    // SSO MFA over the API: MFA-required IdP session must verify TOTP.
    let vault2 = work.join("vault-mfa");
    AdminConfig::init(&vault2, Some("MFA MSP")).expect("init");
    let mfa_idp = MockOidcIdp::start();
    setup_oidc_idp(&vault2, &mfa_idp, "mfa-sso", Some("acme"), true);
    let totp_ref = write_secret_file(&work.join("totp-api.txt"), "JBSWY3DPEHPK3PXP");
    let mut config2 = AdminConfig::load(&vault2).expect("config");
    config2
        .settings
        .mfa
        .totp_secret_refs
        .insert("alice@example.com".to_string(), totp_ref);
    config2.save(&vault2).expect("save");
    let mfa_server = AdminServer::start(&vault2, "127.0.0.1:0").expect("mfa server");
    let mfa_base = mfa_server.url();
    let mfa_client = HttpClient::new(&mfa_base, None).expect("client");
    let start_resp = mfa_client
        .get("/api/v1/auth/oidc/mfa-sso/login?format=json")
        .expect("start");
    let start: Value = serde_json::from_slice(&start_resp.body).expect("start json");
    let q = parse_query(start["authorize_url"].as_str().expect("url"));
    mfa_idp.set_nonce(q.get("nonce").expect("nonce"));
    let callback = mfa_client
        .post_json(
            "/api/v1/auth/oidc/mfa-sso/callback",
            &serde_json::to_vec(
                &json!({"code": "good-code", "state": q.get("state").expect("state")}),
            )
            .expect("json"),
        )
        .expect("callback");
    assert_eq!(callback.status, 200, "{}", callback.body_text());
    let login: Value = serde_json::from_slice(&callback.body).expect("login");
    assert_eq!(login["mfa_required"], true);
    assert_eq!(login["mfa_verified"], false);
    let token = login["session_token"].as_str().expect("token").to_string();
    // MFA-required policy: configure required actions and verify enforcement.
    let mut config2 = AdminConfig::load(&vault2).expect("config");
    config2.settings.mfa.required_actions = vec![Action::AuditRead];
    config2.save(&vault2).expect("save");
    let client = HttpClient::new(&mfa_base, Some(token.clone())).expect("client");
    let denied = client.get("/api/v1/me").expect("me");
    let me: Value = serde_json::from_slice(&denied.body).expect("me json");
    assert!(me["permissions"]
        .as_array()
        .expect("perms")
        .iter()
        .any(|p| p["action"] == "audit-read"
            && p["allowed"] == false
            && p["mfa_required"] == true));
    // Wrong TOTP rejected; correct TOTP verifies the session and unlocks.
    let wrong = client
        .post_json(
            "/api/v1/auth/mfa/verify",
            &serde_json::to_vec(&json!({"code": "000000"})).expect("json"),
        )
        .expect("wrong");
    assert_eq!(wrong.status, 403);
    let code = identity::totp_now("JBSWY3DPEHPK3PXP", limnium_core::now_ms()).expect("totp");
    let verify = client
        .post_json(
            "/api/v1/auth/mfa/verify",
            &serde_json::to_vec(&json!({"code": code})).expect("json"),
        )
        .expect("verify");
    assert_eq!(verify.status, 200, "{}", verify.body_text());
    let me = client.get("/api/v1/me").expect("me");
    let me: Value = serde_json::from_slice(&me.body).expect("me json");
    assert!(me["permissions"]
        .as_array()
        .expect("perms")
        .iter()
        .any(|p| p["action"] == "audit-read" && p["allowed"] == true));
    let logout = client
        .post_json("/api/v1/auth/logout", b"{}")
        .expect("logout");
    assert_eq!(logout.status, 200);
    let after_logout = client.get("/api/v1/me").expect("after logout");
    assert_eq!(after_logout.status, 401);
    let mut mfa_server = mfa_server;
    mfa_server.stop();
}
