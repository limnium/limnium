//! In-process mock servers for the native GCS JSON API and Azure Blob
//! REST transports (#206). Std TCP only; records every request so tests
//! can assert auth headers, JWT token exchange, resumable/block uploads,
//! range reads, holds/immutability, and soft-delete behavior.

#![allow(dead_code)]
#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;

use rsa::sha2::{Digest as _, Sha256 as RsaSha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// One request observed by the GCS/Azure mocks.
#[derive(Clone, Debug)]
pub struct CloudRequest {
    pub method: String,
    pub path: String,
    pub raw_target: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub authorization: Option<String>,
    pub body: Vec<u8>,
}

impl CloudRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn query(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

fn percent_decode(text: &str, plus_as_space: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let high = (bytes[index + 1] as char).to_digit(16);
                let low = (bytes[index + 2] as char).to_digit(16);
                if let (Some(high), Some(low)) = (high, low) {
                    out.push((high * 16 + low) as u8);
                    index += 3;
                    continue;
                }
                out.push(bytes[index]);
                index += 1;
            }
            b'+' if plus_as_space => {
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

fn parse_query(query: &str) -> Vec<(String, String)> {
    if query.is_empty() {
        return Vec::new();
    }
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((key, value)) => (percent_decode(key, true), percent_decode(value, true)),
            None => (percent_decode(pair, true), String::new()),
        })
        .collect()
}

fn read_request(stream: &mut BufReader<TcpStream>) -> Option<CloudRequest> {
    let mut line = String::new();
    if stream.read_line(&mut line).ok()? == 0 {
        return None;
    }
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let raw_target = parts.next()?.to_string();
    let (path_part, query_part) = raw_target
        .split_once('?')
        .map_or((raw_target.as_str(), ""), |(path, query)| (path, query));
    let path = percent_decode(path_part, false);
    let query = parse_query(query_part);
    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let mut header_line = String::new();
        if stream.read_line(&mut header_line).ok()? == 0 {
            break;
        }
        let trimmed = header_line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    let content_length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        stream.read_exact(&mut body).ok()?;
    }
    let authorization = headers
        .iter()
        .find(|(name, _)| name == "authorization")
        .map(|(_, value)| value.clone());
    Some(CloudRequest {
        method,
        path,
        raw_target,
        query,
        headers,
        authorization,
        body,
    })
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    headers: &[(&str, String)],
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        308 => "Resume Incomplete",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        412 => "Precondition Failed",
        416 => "Range Not Satisfiable",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    };
    let has_length = headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("content-length"));
    let mut head = if has_length {
        format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\n")
    } else {
        format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        )
    };
    for (name, value) in headers {
        let _ = write!(head, "{name}: {value}\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn json_response(
    stream: &mut TcpStream,
    status: u16,
    value: &serde_json::Value,
) -> std::io::Result<()> {
    write_response(
        stream,
        status,
        &[("Content-Type", "application/json".to_string())],
        value.to_string().as_bytes(),
    )
}

fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in text.bytes() {
        let index = alphabet.iter().position(|c| *c == byte)? as u32;
        buffer = (buffer << 6) | index;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

fn base64_standard_decode(text: &str) -> Option<Vec<u8>> {
    let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in cleaned.bytes() {
        if byte == b'=' {
            break;
        }
        let index = alphabet.iter().position(|c| *c == byte)? as u32;
        buffer = (buffer << 6) | index;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Mock Google Cloud Storage JSON API server
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct GcsMockObject {
    name: String,
    data: Vec<u8>,
    generation: u64,
    storage_class: String,
    temporary_hold: bool,
    event_based_hold: bool,
    created_ms: u64,
    retention_period_secs: Option<u64>,
    soft_delete_time: Option<String>,
    hard_delete_time: Option<String>,
}

impl GcsMockObject {
    fn metadata_json(&self) -> serde_json::Value {
        let mut value = serde_json::json!({
            "name": self.name,
            "size": self.data.len().to_string(),
            "generation": self.generation.to_string(),
            "storageClass": self.storage_class,
            "temporaryHold": self.temporary_hold,
            "eventBasedHold": self.event_based_hold,
            "timeCreated": "2026-01-01T00:00:00.000Z",
        });
        if let Some(time) = &self.soft_delete_time {
            value["softDeleteTime"] = serde_json::json!(time);
        }
        if let Some(time) = &self.hard_delete_time {
            value["hardDeleteTime"] = serde_json::json!(time);
        }
        value
    }
}

#[derive(Default)]
struct GcsMockBucket {
    objects: BTreeMap<String, GcsMockObject>,
    soft_deleted: BTreeMap<String, GcsMockObject>,
    soft_delete_secs: Option<u64>,
    retention_period_secs: Option<u64>,
    retention_locked: bool,
    next_generation: u64,
}

#[derive(Default)]
struct GcsResumableUpload {
    bucket: String,
    name: String,
    storage_class: String,
    temporary_hold: bool,
    event_based_hold: bool,
    total: Option<u64>,
    data: Vec<u8>,
}

struct GcsMockState {
    endpoint: String,
    token_url: String,
    sts_url: String,
    impersonation_url: String,
    buckets: BTreeMap<String, GcsMockBucket>,
    uploads: BTreeMap<String, GcsResumableUpload>,
    next_upload_id: u64,
    access_token: String,
    requests: Vec<CloudRequest>,
    token_requests: usize,
    sts_requests: usize,
    impersonation_requests: usize,
    fail_next: VecDeque<u16>,
    expected_email: Option<String>,
    expected_public_pem: Option<String>,
    expected_subject: Option<String>,
    require_auth: bool,
}

/// Handle to a running mock GCS JSON API server.
#[derive(Clone)]
pub struct MockGcs {
    endpoint: String,
    state: Arc<Mutex<GcsMockState>>,
}

impl MockGcs {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock gcs");
        let addr = listener.local_addr().expect("mock gcs addr");
        let endpoint = format!("http://{addr}");
        let state = Arc::new(Mutex::new(GcsMockState {
            endpoint: endpoint.clone(),
            token_url: format!("{endpoint}/token"),
            sts_url: format!("{endpoint}/v1/token"),
            impersonation_url: format!("{endpoint}/v1/impersonate"),
            buckets: BTreeMap::new(),
            uploads: BTreeMap::new(),
            next_upload_id: 0,
            access_token: "gcs-mock-access-token".to_string(),
            requests: Vec::new(),
            token_requests: 0,
            sts_requests: 0,
            impersonation_requests: 0,
            fail_next: VecDeque::new(),
            expected_email: None,
            expected_public_pem: None,
            expected_subject: None,
            require_auth: true,
        }));
        let thread_state = Arc::clone(&state);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let state = Arc::clone(&thread_state);
                thread::spawn(move || {
                    let mut stream = stream;
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                    let Ok(mut reader) = clone_reader(&stream) else {
                        return;
                    };
                    let Some(request) = read_request(&mut reader) else {
                        return;
                    };
                    let _ = handle_gcs(&mut stream, &state, &request);
                });
            }
        });
        Self { endpoint, state }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn token_url(&self) -> String {
        format!("{}/token", self.endpoint)
    }

    pub fn sts_url(&self) -> String {
        format!("{}/v1/token", self.endpoint)
    }

    pub fn impersonation_url(&self) -> String {
        format!("{}/v1/impersonate", self.endpoint)
    }

    pub fn access_token(&self) -> String {
        self.state.lock().expect("gcs state").access_token.clone()
    }

    /// Require service-account JWTs to carry `email` as issuer and a
    /// valid RS256 signature under `public_pem`.
    pub fn require_service_account(&self, email: &str, public_pem: Option<&str>) {
        let mut state = self.state.lock().expect("gcs state");
        state.expected_email = Some(email.to_string());
        state.expected_public_pem = public_pem.map(str::to_string);
    }

    /// Require an external-account STS exchange to carry `subject` as
    /// the subject token.
    pub fn require_external_subject(&self, subject: &str) {
        self.state.lock().expect("gcs state").expected_subject = Some(subject.to_string());
    }

    pub fn disable_auth(&self) {
        self.state.lock().expect("gcs state").require_auth = false;
    }

    pub fn create_bucket(&self, bucket: &str) {
        self.state
            .lock()
            .expect("gcs state")
            .buckets
            .entry(bucket.to_string())
            .or_default();
    }

    pub fn set_soft_delete(&self, bucket: &str, seconds: u64) {
        let mut state = self.state.lock().expect("gcs state");
        state
            .buckets
            .entry(bucket.to_string())
            .or_default()
            .soft_delete_secs = Some(seconds);
    }

    pub fn set_bucket_retention(&self, bucket: &str, seconds: u64) {
        let mut state = self.state.lock().expect("gcs state");
        state
            .buckets
            .entry(bucket.to_string())
            .or_default()
            .retention_period_secs = Some(seconds);
    }

    pub fn put_object(&self, bucket: &str, name: &str, data: &[u8]) {
        let mut state = self.state.lock().expect("gcs state");
        let entry = state.buckets.entry(bucket.to_string()).or_default();
        entry.next_generation += 1;
        let generation = entry.next_generation;
        entry.objects.insert(
            name.to_string(),
            GcsMockObject {
                name: name.to_string(),
                data: data.to_vec(),
                generation,
                storage_class: "STANDARD".to_string(),
                temporary_hold: false,
                event_based_hold: false,
                created_ms: 0,
                retention_period_secs: None,
                soft_delete_time: None,
                hard_delete_time: None,
            },
        );
    }

    pub fn object_keys(&self, bucket: &str) -> Vec<String> {
        self.state
            .lock()
            .expect("gcs state")
            .buckets
            .get(bucket)
            .map(|bucket| bucket.objects.keys().cloned().collect())
            .unwrap_or_default()
    }

    pub fn soft_deleted_keys(&self, bucket: &str) -> Vec<String> {
        self.state
            .lock()
            .expect("gcs state")
            .buckets
            .get(bucket)
            .map(|bucket| bucket.soft_deleted.keys().cloned().collect())
            .unwrap_or_default()
    }

    pub fn object(&self, bucket: &str, name: &str) -> Option<Vec<u8>> {
        self.state
            .lock()
            .expect("gcs state")
            .buckets
            .get(bucket)
            .and_then(|bucket| bucket.objects.get(name))
            .map(|object| object.data.clone())
    }

    pub fn object_storage_class(&self, bucket: &str, name: &str) -> Option<String> {
        self.state
            .lock()
            .expect("gcs state")
            .buckets
            .get(bucket)
            .and_then(|bucket| bucket.objects.get(name))
            .map(|object| object.storage_class.clone())
    }

    pub fn requests(&self) -> Vec<CloudRequest> {
        self.state.lock().expect("gcs state").requests.clone()
    }

    pub fn token_requests(&self) -> usize {
        self.state.lock().expect("gcs state").token_requests
    }

    pub fn sts_requests(&self) -> usize {
        self.state.lock().expect("gcs state").sts_requests
    }

    pub fn fail_next(&self, status: u16, count: usize) {
        let mut state = self.state.lock().expect("gcs state");
        for _ in 0..count {
            state.fail_next.push_back(status);
        }
    }
}

fn clone_reader(stream: &TcpStream) -> std::io::Result<BufReader<TcpStream>> {
    let copy = stream.try_clone()?;
    Ok(BufReader::new(copy))
}

fn gcs_auth_error(stream: &mut TcpStream) -> std::io::Result<()> {
    json_response(
        stream,
        401,
        &serde_json::json!({
            "error": {
                "code": 401,
                "message": "invalid credentials",
                "errors": [{"reason": "authError", "message": "invalid credentials"}]
            }
        }),
    )
}

fn handle_gcs(
    stream: &mut TcpStream,
    state: &Arc<Mutex<GcsMockState>>,
    request: &CloudRequest,
) -> std::io::Result<()> {
    {
        let mut guard = state.lock().expect("gcs state");
        guard.requests.push(request.clone());
        if let Some(status) = guard.fail_next.pop_front() {
            let body =
                serde_json::json!({"error": {"code": status, "message": "injected failure"}});
            return json_response(stream, status, &body);
        }
    }
    if request.path == "/token" {
        return handle_gcs_token(stream, state, request);
    }
    if request.path == "/v1/token" {
        return handle_gcs_sts(stream, state, request);
    }
    if request.path == "/v1/impersonate" {
        return handle_gcs_impersonate(stream, state, request);
    }
    {
        let guard = state.lock().expect("gcs state");
        if guard.require_auth {
            let expected = format!("Bearer {}", guard.access_token);
            if request.authorization.as_deref() != Some(expected.as_str()) {
                drop(guard);
                return gcs_auth_error(stream);
            }
        }
    }
    if request.method == "POST" && request.path == "/storage/v1/b" {
        return handle_gcs_create_bucket(stream, state, request);
    }
    if let Some(rest) = request.path.strip_prefix("/storage/v1/b/") {
        let (bucket, tail) = rest
            .split_once('/')
            .map_or((rest, ""), |(bucket, tail)| (bucket, tail));
        if tail.is_empty() {
            return match request.method.as_str() {
                "GET" => handle_gcs_get_bucket(stream, state, bucket),
                "PATCH" => handle_gcs_patch_bucket(stream, state, request, bucket),
                _ => json_response(
                    stream,
                    404,
                    &serde_json::json!({"error": {"code": 404, "message": "not found"}}),
                ),
            };
        }
        if let Some(object_rest) = tail.strip_prefix("o/") {
            let (object_name, suffix) = match object_rest.split_once("/restore") {
                Some((name, _)) => (name, "restore"),
                None => (object_rest, ""),
            };
            if request.method == "POST" && suffix == "restore" {
                return handle_gcs_restore(stream, state, bucket, object_name);
            }
            return handle_gcs_object(stream, state, request, bucket, object_name);
        }
        if tail == "o" {
            return handle_gcs_list(stream, state, request, bucket);
        }
        return json_response(
            stream,
            404,
            &serde_json::json!({"error": {"code": 404, "message": "not found"}}),
        );
    }
    if let Some(rest) = request.path.strip_prefix("/upload/storage/v1/b/") {
        let (bucket, tail) = rest
            .split_once('/')
            .map_or((rest, ""), |(bucket, tail)| (bucket, tail));
        if tail == "o" && request.method == "POST" {
            return handle_gcs_resumable_init(stream, state, request, bucket);
        }
        let _ = bucket;
    }
    if let Some(upload_id) = request.path.strip_prefix("/upload/resumable/") {
        if request.method == "PUT" {
            return handle_gcs_resumable_chunk(stream, state, request, upload_id);
        }
    }
    json_response(
        stream,
        404,
        &serde_json::json!({"error": {"code": 404, "message": "route not found"}}),
    )
}

fn handle_gcs_token(
    stream: &mut TcpStream,
    state: &Arc<Mutex<GcsMockState>>,
    request: &CloudRequest,
) -> std::io::Result<()> {
    let text = String::from_utf8_lossy(&request.body);
    let pairs: Vec<(String, String)> = text
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((key, value)) => (percent_decode(key, true), percent_decode(value, true)),
            None => (percent_decode(pair, true), String::new()),
        })
        .collect();
    let grant = pairs
        .iter()
        .find(|(key, _)| key == "grant_type")
        .map(|(_, value)| value.as_str());
    let assertion = pairs
        .iter()
        .find(|(key, _)| key == "assertion")
        .map_or("", |(_, value)| value.as_str());
    if grant != Some(limnium_core::gcs::JWT_GRANT_TYPE) {
        return json_response(
            stream,
            400,
            &serde_json::json!({
                "error": "unsupported_grant_type",
                "error_description": "expected jwt-bearer grant"
            }),
        );
    }
    let mut guard = state.lock().expect("gcs state");
    guard.token_requests += 1;
    let parts: Vec<&str> = assertion.split('.').collect();
    if parts.len() != 3 {
        return json_response(
            stream,
            400,
            &serde_json::json!({"error": "invalid_grant", "error_description": "malformed JWT"}),
        );
    }
    let Some(header_bytes) = base64url_decode(parts[0]) else {
        return json_response(
            stream,
            400,
            &serde_json::json!({"error": "invalid_grant", "error_description": "bad header"}),
        );
    };
    let Some(claims_bytes) = base64url_decode(parts[1]) else {
        return json_response(
            stream,
            400,
            &serde_json::json!({"error": "invalid_grant", "error_description": "bad claims"}),
        );
    };
    let header: serde_json::Value =
        serde_json::from_slice(&header_bytes).unwrap_or(serde_json::Value::Null);
    let claims: serde_json::Value =
        serde_json::from_slice(&claims_bytes).unwrap_or(serde_json::Value::Null);
    if header.get("alg").and_then(serde_json::Value::as_str) != Some("RS256") {
        return json_response(
            stream,
            400,
            &serde_json::json!({"error": "invalid_grant", "error_description": "alg must be RS256"}),
        );
    }
    if let Some(expected_email) = &guard.expected_email {
        if claims.get("iss").and_then(serde_json::Value::as_str) != Some(expected_email.as_str()) {
            return json_response(
                stream,
                400,
                &serde_json::json!({"error": "invalid_grant", "error_description": "unexpected issuer"}),
            );
        }
    }
    if claims.get("aud").and_then(serde_json::Value::as_str) != Some(guard.token_url.as_str()) {
        return json_response(
            stream,
            400,
            &serde_json::json!({"error": "invalid_grant", "error_description": "unexpected aud"}),
        );
    }
    let scope = claims
        .get("scope")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if !scope.contains("devstorage") {
        return json_response(
            stream,
            400,
            &serde_json::json!({"error": "invalid_grant", "error_description": "missing devstorage scope"}),
        );
    }
    if let Some(public_pem) = &guard.expected_public_pem {
        use rsa::pkcs8::DecodePublicKey as _;
        let Ok(public) = rsa::PublicKey::from_public_key_pem(public_pem) else {
            return json_response(
                stream,
                500,
                &serde_json::json!({"error": "server_error", "error_description": "bad test key"}),
            );
        };
        let Some(signature) = base64url_decode(parts[2]) else {
            return json_response(
                stream,
                400,
                &serde_json::json!({"error": "invalid_grant", "error_description": "bad signature"}),
            );
        };
        let digest = RsaSha256::digest(format!("{}.{}", parts[0], parts[1]).as_bytes());
        if public
            .verify(
                rsa::Pkcs1v15Sign::new::<RsaSha256>(),
                digest.as_slice(),
                &signature,
            )
            .is_err()
        {
            return json_response(
                stream,
                400,
                &serde_json::json!({"error": "invalid_grant", "error_description": "invalid signature"}),
            );
        }
    }
    let token = guard.access_token.clone();
    json_response(
        stream,
        200,
        &serde_json::json!({
            "access_token": token,
            "expires_in": 3600,
            "token_type": "Bearer",
            "scope": "https://www.googleapis.com/auth/devstorage.read_write",
        }),
    )
}

fn handle_gcs_sts(
    stream: &mut TcpStream,
    state: &Arc<Mutex<GcsMockState>>,
    request: &CloudRequest,
) -> std::io::Result<()> {
    let value: serde_json::Value =
        serde_json::from_slice(&request.body).unwrap_or(serde_json::Value::Null);
    let mut guard = state.lock().expect("gcs state");
    guard.sts_requests += 1;
    let valid = value.get("grantType").and_then(serde_json::Value::as_str)
        == Some("urn:ietf:params:oauth:grant-type:token-exchange")
        && value
            .get("requestedTokenType")
            .and_then(serde_json::Value::as_str)
            == Some("urn:ietf:params:oauth:token-type:access_token")
        && value
            .get("audience")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|audience| !audience.is_empty())
        && value
            .get("subjectToken")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|token| !token.is_empty());
    let subject_ok = match &guard.expected_subject {
        Some(expected) => {
            value
                .get("subjectToken")
                .and_then(serde_json::Value::as_str)
                == Some(expected.as_str())
        }
        None => true,
    };
    if !valid || !subject_ok {
        return json_response(
            stream,
            400,
            &serde_json::json!({
                "error": "invalid_request",
                "error_description": "invalid token exchange"
            }),
        );
    }
    let token = guard.access_token.clone();
    json_response(
        stream,
        200,
        &serde_json::json!({
            "access_token": token,
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "token_type": "Bearer",
            "expires_in": 3600,
        }),
    )
}

fn handle_gcs_impersonate(
    stream: &mut TcpStream,
    state: &Arc<Mutex<GcsMockState>>,
    request: &CloudRequest,
) -> std::io::Result<()> {
    let mut guard = state.lock().expect("gcs state");
    guard.impersonation_requests += 1;
    let expected = format!("Bearer {}", guard.access_token);
    if request.authorization.as_deref() != Some(expected.as_str()) {
        return gcs_auth_error(stream);
    }
    let token = guard.access_token.clone();
    json_response(
        stream,
        200,
        &serde_json::json!({
            "accessToken": token,
            "expireTime": "2027-01-01T00:00:00Z"
        }),
    )
}

fn handle_gcs_create_bucket(
    stream: &mut TcpStream,
    state: &Arc<Mutex<GcsMockState>>,
    request: &CloudRequest,
) -> std::io::Result<()> {
    let value: serde_json::Value =
        serde_json::from_slice(&request.body).unwrap_or(serde_json::Value::Null);
    let Some(name) = value.get("name").and_then(serde_json::Value::as_str) else {
        return json_response(
            stream,
            400,
            &serde_json::json!({"error": {"code": 400, "message": "missing bucket name"}}),
        );
    };
    let mut guard = state.lock().expect("gcs state");
    if guard.buckets.contains_key(name) {
        return json_response(
            stream,
            409,
            &serde_json::json!({"error": {"code": 409, "message": "bucket already exists"}}),
        );
    }
    guard
        .buckets
        .insert(name.to_string(), GcsMockBucket::default());
    json_response(
        stream,
        200,
        &serde_json::json!({"name": name, "kind": "storage#bucket"}),
    )
}

fn bucket_json(name: &str, bucket: &GcsMockBucket) -> serde_json::Value {
    let mut value = serde_json::json!({
        "name": name,
        "location": "US",
        "storageClass": "STANDARD",
        "kind": "storage#bucket",
    });
    if let Some(seconds) = bucket.retention_period_secs {
        value["retentionPolicy"] = serde_json::json!({
            "retentionPeriod": seconds.to_string(),
            "isLocked": bucket.retention_locked,
        });
    }
    if let Some(seconds) = bucket.soft_delete_secs {
        value["softDeletePolicy"] = serde_json::json!({
            "retentionDurationSeconds": seconds.to_string(),
        });
    }
    value
}

fn handle_gcs_get_bucket(
    stream: &mut TcpStream,
    state: &Arc<Mutex<GcsMockState>>,
    bucket: &str,
) -> std::io::Result<()> {
    let guard = state.lock().expect("gcs state");
    let Some(entry) = guard.buckets.get(bucket) else {
        return json_response(
            stream,
            404,
            &serde_json::json!({
                "error": {
                    "code": 404,
                    "message": format!("bucket not found: {bucket}"),
                    "errors": [{"reason": "notFound"}]
                }
            }),
        );
    };
    json_response(stream, 200, &bucket_json(bucket, entry))
}

fn handle_gcs_patch_bucket(
    stream: &mut TcpStream,
    state: &Arc<Mutex<GcsMockState>>,
    request: &CloudRequest,
    bucket: &str,
) -> std::io::Result<()> {
    let value: serde_json::Value =
        serde_json::from_slice(&request.body).unwrap_or(serde_json::Value::Null);
    let mut guard = state.lock().expect("gcs state");
    let Some(entry) = guard.buckets.get_mut(bucket) else {
        return json_response(
            stream,
            404,
            &serde_json::json!({"error": {"code": 404, "message": "bucket not found"}}),
        );
    };
    if let Some(period) = value
        .get("retentionPolicy")
        .and_then(|policy| policy.get("retentionPeriod"))
        .and_then(|period| {
            period
                .as_str()
                .and_then(|text| text.parse::<u64>().ok())
                .or_else(|| period.as_u64())
        })
    {
        entry.retention_period_secs = Some(period);
    }
    let body = bucket_json(bucket, entry);
    json_response(stream, 200, &body)
}

fn handle_gcs_list(
    stream: &mut TcpStream,
    state: &Arc<Mutex<GcsMockState>>,
    request: &CloudRequest,
    bucket: &str,
) -> std::io::Result<()> {
    let prefix = request.query("prefix").unwrap_or("");
    let soft_deleted = request
        .query("softDeleted")
        .is_some_and(|value| value == "true");
    let guard = state.lock().expect("gcs state");
    let Some(entry) = guard.buckets.get(bucket) else {
        return json_response(
            stream,
            404,
            &serde_json::json!({
                "error": {
                    "code": 404,
                    "message": format!("bucket not found: {bucket}"),
                    "errors": [{"reason": "notFound"}]
                }
            }),
        );
    };
    let items: Vec<serde_json::Value> = if soft_deleted {
        entry
            .soft_deleted
            .values()
            .filter(|object| object.name.starts_with(prefix))
            .map(GcsMockObject::metadata_json)
            .collect()
    } else {
        entry
            .objects
            .values()
            .filter(|object| object.name.starts_with(prefix))
            .map(GcsMockObject::metadata_json)
            .collect()
    };
    json_response(
        stream,
        200,
        &serde_json::json!({"kind": "storage#objects", "items": items}),
    )
}

fn handle_gcs_object(
    stream: &mut TcpStream,
    state: &Arc<Mutex<GcsMockState>>,
    request: &CloudRequest,
    bucket: &str,
    object_name: &str,
) -> std::io::Result<()> {
    let name = percent_decode(object_name, false);
    match request.method.as_str() {
        "GET" => {
            let alt_media = request.query("alt") == Some("media");
            let guard = state.lock().expect("gcs state");
            let Some(entry) = guard.buckets.get(bucket) else {
                return json_response(
                    stream,
                    404,
                    &serde_json::json!({"error": {"code": 404, "message": "bucket not found"}}),
                );
            };
            let Some(object) = entry.objects.get(&name) else {
                return json_response(
                    stream,
                    404,
                    &serde_json::json!({
                        "error": {
                            "code": 404,
                            "message": format!("No such object: {bucket}/{name}"),
                            "errors": [{"reason": "notFound"}]
                        }
                    }),
                );
            };
            if !alt_media {
                return json_response(stream, 200, &object.metadata_json());
            }
            if let Some(range) = request.header("range") {
                let Some((start, end)) = parse_byte_range(range, object.data.len()) else {
                    return write_response(
                        stream,
                        416,
                        &[("Content-Range", format!("bytes */{}", object.data.len()))],
                        b"",
                    );
                };
                let slice = &object.data[start..=end];
                return write_response(
                    stream,
                    206,
                    &[(
                        "Content-Range",
                        format!("bytes {start}-{end}/{}", object.data.len()),
                    )],
                    slice,
                );
            }
            write_response(stream, 200, &[], &object.data)
        }
        "PATCH" => {
            let value: serde_json::Value =
                serde_json::from_slice(&request.body).unwrap_or(serde_json::Value::Null);
            let mut guard = state.lock().expect("gcs state");
            let Some(entry) = guard.buckets.get_mut(bucket) else {
                return json_response(
                    stream,
                    404,
                    &serde_json::json!({"error": {"code": 404, "message": "bucket not found"}}),
                );
            };
            let Some(object) = entry.objects.get_mut(&name) else {
                return json_response(
                    stream,
                    404,
                    &serde_json::json!({"error": {"code": 404, "message": "object not found"}}),
                );
            };
            if let Some(hold) = value
                .get("temporaryHold")
                .and_then(serde_json::Value::as_bool)
            {
                object.temporary_hold = hold;
            }
            if let Some(hold) = value
                .get("eventBasedHold")
                .and_then(serde_json::Value::as_bool)
            {
                object.event_based_hold = hold;
            }
            let body = object.metadata_json();
            json_response(stream, 200, &body)
        }
        "DELETE" => {
            let mut guard = state.lock().expect("gcs state");
            let Some(entry) = guard.buckets.get_mut(bucket) else {
                return json_response(
                    stream,
                    404,
                    &serde_json::json!({"error": {"code": 404, "message": "bucket not found"}}),
                );
            };
            let Some(object) = entry.objects.get(&name).cloned() else {
                return json_response(
                    stream,
                    404,
                    &serde_json::json!({"error": {"code": 404, "message": "object not found"}}),
                );
            };
            let retention_active = entry
                .retention_period_secs
                .or(object.retention_period_secs)
                .is_some_and(|period| {
                    period > 0
                        && limnium_core::vault::now_ms().saturating_sub(object.created_ms)
                            < period.saturating_mul(1_000)
                });
            if object.temporary_hold || object.event_based_hold || retention_active {
                return json_response(
                    stream,
                    403,
                    &serde_json::json!({
                        "error": {
                            "code": 403,
                            "message": "object is under retention or hold",
                            "errors": [{"reason": "retentionPolicyNotMet"}]
                        }
                    }),
                );
            }
            entry.objects.remove(&name);
            if entry.soft_delete_secs.is_some() {
                let mut deleted = object;
                deleted.soft_delete_time = Some("2026-12-31T00:00:00.000Z".to_string());
                deleted.hard_delete_time = Some("2027-01-07T00:00:00.000Z".to_string());
                entry.soft_deleted.insert(name, deleted);
            }
            write_response(stream, 204, &[], b"")
        }
        _ => json_response(
            stream,
            405,
            &serde_json::json!({"error": {"code": 405, "message": "method not allowed"}}),
        ),
    }
}

fn handle_gcs_restore(
    stream: &mut TcpStream,
    state: &Arc<Mutex<GcsMockState>>,
    bucket: &str,
    object_name: &str,
) -> std::io::Result<()> {
    let name = percent_decode(object_name, false);
    let mut guard = state.lock().expect("gcs state");
    let Some(entry) = guard.buckets.get_mut(bucket) else {
        return json_response(
            stream,
            404,
            &serde_json::json!({"error": {"code": 404, "message": "bucket not found"}}),
        );
    };
    let Some(mut object) = entry.soft_deleted.remove(&name) else {
        return json_response(
            stream,
            404,
            &serde_json::json!({"error": {"code": 404, "message": "soft-deleted object not found"}}),
        );
    };
    object.soft_delete_time = None;
    object.hard_delete_time = None;
    let body = object.metadata_json();
    entry.objects.insert(name, object);
    json_response(stream, 200, &body)
}

fn handle_gcs_resumable_init(
    stream: &mut TcpStream,
    state: &Arc<Mutex<GcsMockState>>,
    request: &CloudRequest,
    bucket: &str,
) -> std::io::Result<()> {
    let metadata: serde_json::Value =
        serde_json::from_slice(&request.body).unwrap_or(serde_json::Value::Null);
    let mut guard = state.lock().expect("gcs state");
    if !guard.buckets.contains_key(bucket) {
        return json_response(
            stream,
            404,
            &serde_json::json!({
                "error": {
                    "code": 404,
                    "message": format!("bucket not found: {bucket}"),
                    "errors": [{"reason": "notFound"}]
                }
            }),
        );
    }
    let Some(name) = metadata.get("name").and_then(serde_json::Value::as_str) else {
        return json_response(
            stream,
            400,
            &serde_json::json!({"error": {"code": 400, "message": "missing object name"}}),
        );
    };
    let upload_id = format!("upload-{}", guard.next_upload_id + 1);
    guard.next_upload_id += 1;
    let total = request
        .header("x-upload-content-length")
        .and_then(|value| value.parse::<u64>().ok());
    guard.uploads.insert(
        upload_id.clone(),
        GcsResumableUpload {
            bucket: bucket.to_string(),
            name: name.to_string(),
            storage_class: metadata
                .get("storageClass")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("STANDARD")
                .to_string(),
            temporary_hold: metadata
                .get("temporaryHold")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            event_based_hold: metadata
                .get("eventBasedHold")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            total,
            data: Vec::new(),
        },
    );
    let location = format!("{}/upload/resumable/{upload_id}", guard.endpoint);
    write_response(stream, 200, &[("Location", location)], b"")
}

fn handle_gcs_resumable_chunk(
    stream: &mut TcpStream,
    state: &Arc<Mutex<GcsMockState>>,
    request: &CloudRequest,
    upload_id: &str,
) -> std::io::Result<()> {
    let Some(content_range) = request.header("content-range") else {
        return json_response(
            stream,
            400,
            &serde_json::json!({"error": {"code": 400, "message": "missing Content-Range"}}),
        );
    };
    let mut guard = state.lock().expect("gcs state");
    let Some(upload) = guard.uploads.get_mut(upload_id) else {
        return json_response(
            stream,
            404,
            &serde_json::json!({"error": {"code": 404, "message": "upload session not found"}}),
        );
    };
    let trimmed = content_range.trim();
    if trimmed == "bytes */0" {
        let total = upload.total.unwrap_or(0);
        if total != 0 || !upload.data.is_empty() {
            return json_response(
                stream,
                400,
                &serde_json::json!({"error": {"code": 400, "message": "invalid empty finalize"}}),
            );
        }
    } else {
        let Some(rest) = trimmed.strip_prefix("bytes ") else {
            return json_response(
                stream,
                400,
                &serde_json::json!({"error": {"code": 400, "message": "bad Content-Range"}}),
            );
        };
        let Some((range, total_text)) = rest.split_once('/') else {
            return json_response(
                stream,
                400,
                &serde_json::json!({"error": {"code": 400, "message": "bad Content-Range total"}}),
            );
        };
        let Some((start_text, end_text)) = range.split_once('-') else {
            return json_response(
                stream,
                400,
                &serde_json::json!({"error": {"code": 400, "message": "bad Content-Range range"}}),
            );
        };
        let (Ok(start), Ok(end), Ok(total)) = (
            start_text.parse::<usize>(),
            end_text.parse::<usize>(),
            total_text.parse::<usize>(),
        ) else {
            return json_response(
                stream,
                400,
                &serde_json::json!({"error": {"code": 400, "message": "bad Content-Range numbers"}}),
            );
        };
        if start != upload.data.len() || request.body.len() != end + 1 - start {
            return json_response(
                stream,
                400,
                &serde_json::json!({"error": {"code": 400, "message": "chunk offset mismatch"}}),
            );
        }
        upload.total = Some(total as u64);
        upload.data.extend_from_slice(&request.body);
        if upload.data.len() < total {
            let last = upload.data.len().saturating_sub(1);
            return write_response(stream, 308, &[("Range", format!("bytes=0-{last}"))], b"");
        }
    }
    let upload = guard
        .uploads
        .remove(upload_id)
        .expect("upload present after check");
    let bucket = upload.bucket.clone();
    let name = upload.name.clone();
    let Some(entry) = guard.buckets.get_mut(&bucket) else {
        return json_response(
            stream,
            404,
            &serde_json::json!({"error": {"code": 404, "message": "bucket not found"}}),
        );
    };
    entry.next_generation += 1;
    let generation = entry.next_generation;
    let retention_period_secs = entry.retention_period_secs;
    let object = GcsMockObject {
        name,
        data: upload.data,
        generation,
        storage_class: upload.storage_class,
        temporary_hold: upload.temporary_hold,
        event_based_hold: upload.event_based_hold,
        created_ms: limnium_core::vault::now_ms(),
        retention_period_secs,
        soft_delete_time: None,
        hard_delete_time: None,
    };
    let body = object.metadata_json();
    entry.objects.insert(object.name.clone(), object);
    json_response(stream, 200, &body)
}

fn parse_byte_range(range: &str, total: usize) -> Option<(usize, usize)> {
    if total == 0 {
        return None;
    }
    let rest = range.trim().strip_prefix("bytes=")?;
    let (start, end) = rest.split_once('-')?;
    let start = start.parse::<usize>().ok()?;
    if start >= total {
        return None;
    }
    let end = if end.is_empty() {
        total - 1
    } else {
        end.parse::<usize>().ok()?.min(total - 1)
    };
    if start > end {
        return None;
    }
    Some((start, end))
}

// ---------------------------------------------------------------------------
// Mock Azure Blob Storage REST server
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct AzureMockBlob {
    data: Vec<u8>,
    tier: String,
    legal_hold: bool,
    immutability: Option<(String, String)>,
    etag: String,
}

#[derive(Default)]
struct AzureMockContainer {
    blobs: BTreeMap<String, AzureMockBlob>,
    staged: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
    immutability: Option<(String, String)>,
}

struct AzureMockState {
    endpoint: String,
    token_url: String,
    account: String,
    access_token: String,
    expected_client_id: Option<String>,
    expected_client_secret: Option<String>,
    expected_sas: Option<String>,
    containers: BTreeMap<String, AzureMockContainer>,
    requests: Vec<CloudRequest>,
    token_requests: usize,
    fail_next: VecDeque<u16>,
    etag_counter: u64,
}

/// Handle to a running mock Azure Blob server.
#[derive(Clone)]
pub struct MockAzure {
    endpoint: String,
    state: Arc<Mutex<AzureMockState>>,
}

impl MockAzure {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock azure");
        let addr = listener.local_addr().expect("mock azure addr");
        let base = format!("http://{addr}");
        let account = "devstoreaccount1".to_string();
        let endpoint = format!("{base}/{account}");
        let state = Arc::new(Mutex::new(AzureMockState {
            endpoint: endpoint.clone(),
            token_url: format!("{base}/oauth2/token"),
            account,
            access_token: "azure-mock-access-token".to_string(),
            expected_client_id: None,
            expected_client_secret: None,
            expected_sas: None,
            containers: BTreeMap::new(),
            requests: Vec::new(),
            token_requests: 0,
            fail_next: VecDeque::new(),
            etag_counter: 0,
        }));
        let thread_state = Arc::clone(&state);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let state = Arc::clone(&thread_state);
                thread::spawn(move || {
                    let mut stream = stream;
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                    let Ok(mut reader) = clone_reader(&stream) else {
                        return;
                    };
                    let Some(request) = read_request(&mut reader) else {
                        return;
                    };
                    let _ = handle_azure(&mut stream, &state, &request);
                });
            }
        });
        Self { endpoint, state }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn token_url(&self) -> String {
        self.state.lock().expect("azure state").token_url.clone()
    }

    pub fn access_token(&self) -> String {
        self.state.lock().expect("azure state").access_token.clone()
    }

    pub fn require_oauth(&self, client_id: &str, client_secret: &str) {
        let mut state = self.state.lock().expect("azure state");
        state.expected_client_id = Some(client_id.to_string());
        state.expected_client_secret = Some(client_secret.to_string());
        state.expected_sas = None;
    }

    pub fn require_sas(&self, sas: &str) {
        let mut state = self.state.lock().expect("azure state");
        state.expected_sas = Some(sas.trim_start_matches('?').to_string());
        state.expected_client_id = None;
        state.expected_client_secret = None;
    }

    pub fn create_container(&self, container: &str) {
        self.state
            .lock()
            .expect("azure state")
            .containers
            .entry(container.to_string())
            .or_default();
    }

    pub fn requests(&self) -> Vec<CloudRequest> {
        self.state.lock().expect("azure state").requests.clone()
    }

    pub fn token_requests(&self) -> usize {
        self.state.lock().expect("azure state").token_requests
    }

    pub fn fail_next(&self, status: u16, count: usize) {
        let mut state = self.state.lock().expect("azure state");
        for _ in 0..count {
            state.fail_next.push_back(status);
        }
    }

    pub fn object_keys(&self, container: &str) -> Vec<String> {
        self.state
            .lock()
            .expect("azure state")
            .containers
            .get(container)
            .map(|entry| entry.blobs.keys().cloned().collect())
            .unwrap_or_default()
    }

    pub fn object(&self, container: &str, blob: &str) -> Option<Vec<u8>> {
        self.state
            .lock()
            .expect("azure state")
            .containers
            .get(container)
            .and_then(|entry| entry.blobs.get(blob))
            .map(|blob| blob.data.clone())
    }

    pub fn blob_tier(&self, container: &str, blob: &str) -> Option<String> {
        self.state
            .lock()
            .expect("azure state")
            .containers
            .get(container)
            .and_then(|entry| entry.blobs.get(blob))
            .map(|blob| blob.tier.clone())
    }

    pub fn blob_legal_hold(&self, container: &str, blob: &str) -> Option<bool> {
        self.state
            .lock()
            .expect("azure state")
            .containers
            .get(container)
            .and_then(|entry| entry.blobs.get(blob))
            .map(|blob| blob.legal_hold)
    }
}

fn azure_error(
    stream: &mut TcpStream,
    status: u16,
    code: &str,
    message: &str,
) -> std::io::Result<()> {
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><Error><Code>{code}</Code><Message>{message}</Message></Error>"
    );
    write_response(
        stream,
        status,
        &[("Content-Type", "application/xml".to_string())],
        body.as_bytes(),
    )
}

fn strip_azure_account<'a>(path: &'a str, account: &str) -> &'a str {
    let prefix = format!("/{account}");
    path.strip_prefix(&prefix).unwrap_or(path)
}

fn decode_blob_name(text: &str) -> String {
    percent_decode(text, false)
}

fn handle_azure(
    stream: &mut TcpStream,
    state: &Arc<Mutex<AzureMockState>>,
    request: &CloudRequest,
) -> std::io::Result<()> {
    {
        let mut guard = state.lock().expect("azure state");
        guard.requests.push(request.clone());
        if request.path == "/oauth2/token" {
            drop(guard);
            return handle_azure_token(stream, state, request);
        }
        if let Some(status) = guard.fail_next.pop_front() {
            return azure_error(stream, status, "InjectedFailure", "injected failure");
        }
    }
    if request.header("x-ms-version").is_none() {
        return azure_error(
            stream,
            400,
            "MissingRequiredHeader",
            "x-ms-version header is required",
        );
    }
    let account = state.lock().expect("azure state").account.clone();
    let path = strip_azure_account(&request.path, &account).to_string();
    let segments: Vec<&str> = path.trim_start_matches('/').splitn(2, '/').collect();
    let Some(container) = segments.first().copied().filter(|value| !value.is_empty()) else {
        return azure_error(stream, 404, "ResourceNotFound", "missing container");
    };
    let blob = segments.get(1).copied().filter(|value| !value.is_empty());
    {
        let guard = state.lock().expect("azure state");
        let authorized = if let Some(expected_sas) = &guard.expected_sas {
            let expected_pairs = parse_query(expected_sas);
            expected_pairs
                .iter()
                .all(|(key, value)| request.query(key) == Some(value.as_str()))
        } else {
            let expected_token = format!("Bearer {}", guard.access_token);
            request.authorization.as_deref() == Some(expected_token.as_str())
        };
        if !authorized {
            drop(guard);
            return azure_error(
                stream,
                401,
                "AuthenticationFailed",
                "Server failed to authenticate the request.",
            );
        }
    }
    match (request.method.as_str(), blob) {
        ("PUT", None) if request.query("restype") == Some("container") => {
            if request.query("comp") == Some("immutabilitypolicy") {
                return handle_azure_container_immutability(stream, state, request, container);
            }
            handle_azure_create_container(stream, state, container)
        }
        ("GET", None) if request.query("comp") == Some("list") => {
            handle_azure_list(stream, state, request, container)
        }
        ("GET", None) if request.query("comp") == Some("immutabilitypolicy") => {
            handle_azure_get_container_immutability(stream, state, container)
        }
        ("PUT", Some(name)) if request.query("comp") == Some("block") => {
            handle_azure_put_block(stream, state, request, container, name)
        }
        ("PUT", Some(name)) if request.query("comp") == Some("blocklist") => {
            handle_azure_put_blocklist(stream, state, request, container, name)
        }
        ("PUT", Some(name)) if request.query("comp") == Some("legalhold") => {
            handle_azure_legal_hold(stream, state, request, container, name)
        }
        ("PUT", Some(name)) if request.query("comp") == Some("immutabilitypolicy") => {
            handle_azure_blob_immutability(stream, state, request, container, name)
        }
        ("PUT", Some(name)) if request.query("comp") == Some("tier") => {
            handle_azure_set_tier(stream, state, request, container, name)
        }
        ("PUT", Some(name)) => handle_azure_put_blob(stream, state, request, container, name),
        ("GET", Some(name)) => handle_azure_get_blob(stream, state, request, container, name),
        ("HEAD", Some(name)) => handle_azure_head_blob(stream, state, container, name),
        ("DELETE", Some(name)) => handle_azure_delete_blob(stream, state, container, name),
        _ => azure_error(stream, 404, "ResourceNotFound", "route not found"),
    }
}

fn handle_azure_token(
    stream: &mut TcpStream,
    state: &Arc<Mutex<AzureMockState>>,
    request: &CloudRequest,
) -> std::io::Result<()> {
    let text = String::from_utf8_lossy(&request.body);
    let pairs: Vec<(String, String)> = text
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((key, value)) => (percent_decode(key, true), percent_decode(value, true)),
            None => (percent_decode(pair, true), String::new()),
        })
        .collect();
    let value = |key: &str| {
        pairs
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    };
    let mut guard = state.lock().expect("azure state");
    guard.token_requests += 1;
    let grant_ok = value("grant_type") == Some("client_credentials");
    let client_ok = match (&guard.expected_client_id, &guard.expected_client_secret) {
        (Some(client_id), Some(secret)) => {
            value("client_id") == Some(client_id.as_str())
                && value("client_secret") == Some(secret.as_str())
        }
        _ => value("client_id").is_some() && value("client_secret").is_some(),
    };
    let scope_ok = value("scope").is_some_and(|scope| scope.contains("storage.azure.com"));
    if !grant_ok || !client_ok || !scope_ok {
        return json_response(
            stream,
            401,
            &serde_json::json!({
                "error": "invalid_client",
                "error_description": "AADSTS7000215: Invalid client secret provided."
            }),
        );
    }
    let token = guard.access_token.clone();
    json_response(
        stream,
        200,
        &serde_json::json!({
            "token_type": "Bearer",
            "expires_in": 3599,
            "access_token": token,
        }),
    )
}

fn handle_azure_create_container(
    stream: &mut TcpStream,
    state: &Arc<Mutex<AzureMockState>>,
    container: &str,
) -> std::io::Result<()> {
    let mut guard = state.lock().expect("azure state");
    if guard.containers.contains_key(container) {
        return azure_error(
            stream,
            409,
            "ContainerAlreadyExists",
            "The specified container already exists.",
        );
    }
    guard
        .containers
        .insert(container.to_string(), AzureMockContainer::default());
    write_response(stream, 201, &[], b"")
}

fn handle_azure_list(
    stream: &mut TcpStream,
    state: &Arc<Mutex<AzureMockState>>,
    request: &CloudRequest,
    container: &str,
) -> std::io::Result<()> {
    let prefix = request.query("prefix").unwrap_or("");
    let guard = state.lock().expect("azure state");
    let Some(entry) = guard.containers.get(container) else {
        return azure_error(stream, 404, "ContainerNotFound", "container not found");
    };
    let mut xml =
        String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?><EnumerationResults><Blobs>");
    for (name, blob) in &entry.blobs {
        if !name.starts_with(prefix) {
            continue;
        }
        let escaped = name
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        let _ = write!(
            xml,
            "<Blob><Name>{escaped}</Name><Properties><Content-Length>{}</Content-Length>\
             <BlobType>BlockBlob</BlobType><AccessTier>{}</AccessTier></Properties></Blob>",
            blob.data.len(),
            blob.tier
        );
    }
    xml.push_str("</Blobs><NextMarker /></EnumerationResults>");
    write_response(
        stream,
        200,
        &[("Content-Type", "application/xml".to_string())],
        xml.as_bytes(),
    )
}

fn handle_azure_get_container_immutability(
    stream: &mut TcpStream,
    state: &Arc<Mutex<AzureMockState>>,
    container: &str,
) -> std::io::Result<()> {
    let guard = state.lock().expect("azure state");
    let Some(entry) = guard.containers.get(container) else {
        return azure_error(stream, 404, "ContainerNotFound", "container not found");
    };
    let Some((until, mode)) = &entry.immutability else {
        return azure_error(
            stream,
            404,
            "ImmutabilityPolicyNotFound",
            "no container immutability policy",
        );
    };
    write_response(
        stream,
        200,
        &[
            ("x-ms-immutability-policy-until-date", until.clone()),
            ("x-ms-immutability-policy-mode", mode.clone()),
        ],
        b"",
    )
}

fn handle_azure_container_immutability(
    stream: &mut TcpStream,
    state: &Arc<Mutex<AzureMockState>>,
    request: &CloudRequest,
    container: &str,
) -> std::io::Result<()> {
    let until = request
        .header("x-ms-immutability-policy-until-date")
        .map(str::to_string);
    let mode = request
        .header("x-ms-immutability-policy-mode")
        .map(str::to_string);
    let (Some(until), Some(mode)) = (until, mode) else {
        return azure_error(
            stream,
            400,
            "MissingRequiredHeader",
            "immutability policy headers required",
        );
    };
    let mut guard = state.lock().expect("azure state");
    let Some(entry) = guard.containers.get_mut(container) else {
        return azure_error(stream, 404, "ContainerNotFound", "container not found");
    };
    if let Some((_, existing_mode)) = &entry.immutability {
        if existing_mode == "locked" {
            return azure_error(
                stream,
                409,
                "ImmutabilityPolicyLocked",
                "container immutability policy is locked",
            );
        }
    }
    entry.immutability = Some((until, mode));
    write_response(stream, 200, &[], b"")
}

fn handle_azure_put_block(
    stream: &mut TcpStream,
    state: &Arc<Mutex<AzureMockState>>,
    request: &CloudRequest,
    container: &str,
    blob: &str,
) -> std::io::Result<()> {
    let name = decode_blob_name(blob);
    let Some(block_id) = request.query("blockid") else {
        return azure_error(stream, 400, "MissingQueryParameter", "blockid required");
    };
    let mut guard = state.lock().expect("azure state");
    let Some(entry) = guard.containers.get_mut(container) else {
        return azure_error(stream, 404, "ContainerNotFound", "container not found");
    };
    entry
        .staged
        .entry(name)
        .or_default()
        .insert(block_id.to_string(), request.body.clone());
    write_response(stream, 201, &[], b"")
}

fn handle_azure_put_blocklist(
    stream: &mut TcpStream,
    state: &Arc<Mutex<AzureMockState>>,
    request: &CloudRequest,
    container: &str,
    blob: &str,
) -> std::io::Result<()> {
    let name = decode_blob_name(blob);
    let body = String::from_utf8_lossy(&request.body);
    let block_ids = extract_block_ids(&body);
    let tier = request
        .header("x-ms-access-tier")
        .unwrap_or("Hot")
        .to_string();
    let mut guard = state.lock().expect("azure state");
    guard.etag_counter += 1;
    let etag = format!("\"{}\"", guard.etag_counter);
    let Some(entry) = guard.containers.get_mut(container) else {
        return azure_error(stream, 404, "ContainerNotFound", "container not found");
    };
    let Some(staged) = entry.staged.remove(&name) else {
        return azure_error(stream, 400, "InvalidBlockList", "no staged blocks for blob");
    };
    let mut data = Vec::new();
    for block_id in &block_ids {
        let Some(chunk) = staged.get(block_id) else {
            return azure_error(stream, 400, "InvalidBlockList", "unknown block id");
        };
        data.extend_from_slice(chunk);
    }
    entry.blobs.insert(
        name,
        AzureMockBlob {
            data,
            tier,
            legal_hold: false,
            immutability: None,
            etag,
        },
    );
    write_response(stream, 201, &[], b"")
}

fn extract_block_ids(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let rest = body;
    for tag in ["Latest", "Uncommitted", "Committed"] {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let mut search = rest;
        while let Some(start) = search.find(&open) {
            let after = &search[start + open.len()..];
            let Some(end) = after.find(&close) else {
                break;
            };
            out.push(after[..end].to_string());
            search = &after[end + close.len()..];
        }
        if !out.is_empty() {
            break;
        }
    }
    out
}

fn handle_azure_legal_hold(
    stream: &mut TcpStream,
    state: &Arc<Mutex<AzureMockState>>,
    request: &CloudRequest,
    container: &str,
    blob: &str,
) -> std::io::Result<()> {
    let name = decode_blob_name(blob);
    let Some(hold) = request
        .header("x-ms-legal-hold")
        .and_then(|value| value.parse::<bool>().ok())
    else {
        return azure_error(
            stream,
            400,
            "InvalidHeaderValue",
            "x-ms-legal-hold must be true or false",
        );
    };
    let mut guard = state.lock().expect("azure state");
    let Some(entry) = guard.containers.get_mut(container) else {
        return azure_error(stream, 404, "ContainerNotFound", "container not found");
    };
    let Some(blob_entry) = entry.blobs.get_mut(&name) else {
        return azure_error(stream, 404, "BlobNotFound", "blob not found");
    };
    blob_entry.legal_hold = hold;
    write_response(stream, 200, &[], b"")
}

fn handle_azure_blob_immutability(
    stream: &mut TcpStream,
    state: &Arc<Mutex<AzureMockState>>,
    request: &CloudRequest,
    container: &str,
    blob: &str,
) -> std::io::Result<()> {
    let name = decode_blob_name(blob);
    let until = request
        .header("x-ms-immutability-policy-until-date")
        .map(str::to_string);
    let mode = request
        .header("x-ms-immutability-policy-mode")
        .map(str::to_string);
    let (Some(until), Some(mode)) = (until, mode) else {
        return azure_error(
            stream,
            400,
            "MissingRequiredHeader",
            "immutability policy headers required",
        );
    };
    let mut guard = state.lock().expect("azure state");
    let Some(entry) = guard.containers.get_mut(container) else {
        return azure_error(stream, 404, "ContainerNotFound", "container not found");
    };
    let Some(blob_entry) = entry.blobs.get_mut(&name) else {
        return azure_error(stream, 404, "BlobNotFound", "blob not found");
    };
    if let Some((_, existing_mode)) = &blob_entry.immutability {
        if existing_mode == "locked" {
            return azure_error(
                stream,
                409,
                "ImmutabilityPolicyLocked",
                "blob immutability policy is locked",
            );
        }
    }
    blob_entry.immutability = Some((until, mode));
    write_response(stream, 200, &[], b"")
}

fn handle_azure_set_tier(
    stream: &mut TcpStream,
    state: &Arc<Mutex<AzureMockState>>,
    request: &CloudRequest,
    container: &str,
    blob: &str,
) -> std::io::Result<()> {
    let name = decode_blob_name(blob);
    let Some(tier) = request.header("x-ms-access-tier") else {
        return azure_error(stream, 400, "MissingRequiredHeader", "tier required");
    };
    let mut guard = state.lock().expect("azure state");
    let Some(entry) = guard.containers.get_mut(container) else {
        return azure_error(stream, 404, "ContainerNotFound", "container not found");
    };
    let Some(blob_entry) = entry.blobs.get_mut(&name) else {
        return azure_error(stream, 404, "BlobNotFound", "blob not found");
    };
    blob_entry.tier = tier.to_string();
    write_response(stream, 200, &[], b"")
}

fn handle_azure_put_blob(
    stream: &mut TcpStream,
    state: &Arc<Mutex<AzureMockState>>,
    request: &CloudRequest,
    container: &str,
    blob: &str,
) -> std::io::Result<()> {
    if request.header("x-ms-blob-type") != Some("BlockBlob") {
        return azure_error(
            stream,
            400,
            "InvalidHeaderValue",
            "x-ms-blob-type must be BlockBlob",
        );
    }
    let name = decode_blob_name(blob);
    let tier = request
        .header("x-ms-access-tier")
        .unwrap_or("Hot")
        .to_string();
    let mut guard = state.lock().expect("azure state");
    guard.etag_counter += 1;
    let etag = format!("\"{}\"", guard.etag_counter);
    let Some(entry) = guard.containers.get_mut(container) else {
        return azure_error(stream, 404, "ContainerNotFound", "container not found");
    };
    entry.blobs.insert(
        name,
        AzureMockBlob {
            data: request.body.clone(),
            tier,
            legal_hold: false,
            immutability: None,
            etag,
        },
    );
    write_response(stream, 201, &[], b"")
}

fn handle_azure_head_blob(
    stream: &mut TcpStream,
    state: &Arc<Mutex<AzureMockState>>,
    container: &str,
    blob: &str,
) -> std::io::Result<()> {
    let name = decode_blob_name(blob);
    let guard = state.lock().expect("azure state");
    let Some(entry) = guard.containers.get(container) else {
        return azure_error(stream, 404, "ContainerNotFound", "container not found");
    };
    let Some(blob_entry) = entry.blobs.get(&name) else {
        return azure_error(stream, 404, "BlobNotFound", "blob not found");
    };
    let mut headers: Vec<(&str, String)> = vec![
        ("Content-Length", blob_entry.data.len().to_string()),
        ("Content-Type", "application/octet-stream".to_string()),
        ("ETag", blob_entry.etag.clone()),
        ("x-ms-blob-type", "BlockBlob".to_string()),
        ("x-ms-access-tier", blob_entry.tier.clone()),
        ("x-ms-legal-hold", blob_entry.legal_hold.to_string()),
        ("Last-Modified", "Thu, 01 Jan 2026 00:00:00 GMT".to_string()),
    ];
    if let Some((until, mode)) = &blob_entry.immutability {
        headers.push(("x-ms-immutability-policy-until-date", until.clone()));
        headers.push(("x-ms-immutability-policy-mode", mode.clone()));
    }
    write_response(stream, 200, &headers, b"")
}

fn handle_azure_get_blob(
    stream: &mut TcpStream,
    state: &Arc<Mutex<AzureMockState>>,
    request: &CloudRequest,
    container: &str,
    blob: &str,
) -> std::io::Result<()> {
    let name = decode_blob_name(blob);
    let guard = state.lock().expect("azure state");
    let Some(entry) = guard.containers.get(container) else {
        return azure_error(stream, 404, "ContainerNotFound", "container not found");
    };
    let Some(blob_entry) = entry.blobs.get(&name) else {
        return azure_error(stream, 404, "BlobNotFound", "blob not found");
    };
    if blob_entry.tier == "Archive" {
        return azure_error(
            stream,
            409,
            "BlobArchived",
            "This operation is not permitted on an archived blob.",
        );
    }
    let range = request
        .header("x-ms-range")
        .or_else(|| request.header("range"));
    if let Some(range) = range {
        let Some((start, end)) = parse_byte_range(range, blob_entry.data.len()) else {
            return azure_error(stream, 416, "InvalidRange", "range not satisfiable");
        };
        let slice = &blob_entry.data[start..=end];
        return write_response(
            stream,
            206,
            &[
                (
                    "Content-Range",
                    format!("bytes {start}-{end}/{}", blob_entry.data.len()),
                ),
                ("ETag", blob_entry.etag.clone()),
            ],
            slice,
        );
    }
    write_response(
        stream,
        200,
        &[("ETag", blob_entry.etag.clone())],
        &blob_entry.data,
    )
}

fn handle_azure_delete_blob(
    stream: &mut TcpStream,
    state: &Arc<Mutex<AzureMockState>>,
    container: &str,
    blob: &str,
) -> std::io::Result<()> {
    let name = decode_blob_name(blob);
    let mut guard = state.lock().expect("azure state");
    let Some(entry) = guard.containers.get_mut(container) else {
        return azure_error(stream, 404, "ContainerNotFound", "container not found");
    };
    let Some(blob_entry) = entry.blobs.get(&name) else {
        return azure_error(stream, 404, "BlobNotFound", "blob not found");
    };
    if blob_entry.legal_hold || blob_entry.immutability.is_some() || entry.immutability.is_some() {
        return azure_error(
            stream,
            409,
            "BlobImmutableDueToPolicy",
            "The blob is protected by an immutability policy or legal hold.",
        );
    }
    entry.blobs.remove(&name);
    write_response(stream, 202, &[], b"")
}
