//! Local mock S3-compatible server for tests (std TCP only).
//!
//! Speaks enough of the S3 REST API for the Limnium S3 transport:
//! `ListObjectsV2`, `CreateBucket`, `PutObject`, `GetObject` (ranged),
//! `HeadObject`, `DeleteObject`, multipart uploads, and
//! `RestoreObject`/`x-amz-restore` polling. Records every request
//! (method, path, query, headers, body length) so tests can assert
//! `SigV4` shape and request counts. Failure injection returns a chosen
//! status for the next N requests to exercise retries.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// Static test-only CA + localhost leaf certificate/key (DER) used by
/// the TLS mock servers. Valid 2020-2040, SAN `localhost` and
/// `127.0.0.1`. Generated once with OpenSSL; see `tests/fixtures/tls`.
pub const TEST_TLS_CA_DER: &[u8] = include_bytes!("../fixtures/tls/ca.der");
pub const TEST_TLS_LEAF_DER: &[u8] = include_bytes!("../fixtures/tls/leaf.der");
pub const TEST_TLS_LEAF_KEY_DER: &[u8] = include_bytes!("../fixtures/tls/leaf-key.der");

/// Trust the local TLS mock's test CA for subsequent HTTPS clients in
/// this test process via the doc-hidden root-store hook. Verification
/// stays enabled; only this test CA is added to the Mozilla roots.
pub fn trust_test_tls_ca() {
    limnium_core::http::install_test_root_certificate(TEST_TLS_CA_DER)
        .expect("install test root CA");
}

/// Server config using the same pure-Rust provider as the client.
fn test_tls_server_config() -> Arc<rustls::ServerConfig> {
    let provider = rustls_rustcrypto::provider();
    let cert = rustls::pki_types::CertificateDer::from(TEST_TLS_LEAF_DER.to_vec());
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        TEST_TLS_LEAF_KEY_DER.to_vec(),
    ));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("test TLS protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("test TLS server config");
    Arc::new(config)
}

/// Serve one TLS connection for the S3 mock: run `handle_connection`
/// over the decrypted stream, then send `close_notify` so the client
/// sees a clean EOF.
fn serve_s3_tls(
    stream: TcpStream,
    config: Arc<rustls::ServerConfig>,
    state: &Arc<Mutex<MockState>>,
) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let conn = rustls::ServerConnection::new(config)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    let mut tls = rustls::StreamOwned::new(conn, stream);
    let outcome = handle_connection(&mut tls, state);
    tls.conn.send_close_notify();
    while tls.conn.wants_write() {
        if tls.conn.write_tls(&mut tls.sock).is_err() {
            break;
        }
    }
    let _ = tls.sock.flush();
    outcome
}

/// Same for the `WebDAV` mock.
fn serve_dav_tls(
    stream: TcpStream,
    config: Arc<rustls::ServerConfig>,
    state: &Arc<Mutex<MockDavState>>,
) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let conn = rustls::ServerConnection::new(config)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    let mut tls = rustls::StreamOwned::new(conn, stream);
    let outcome = handle_dav_connection(&mut tls, state);
    tls.conn.send_close_notify();
    while tls.conn.wants_write() {
        if tls.conn.write_tls(&mut tls.sock).is_err() {
            break;
        }
    }
    let _ = tls.sock.flush();
    outcome
}

/// One request observed by the mock server.
#[derive(Clone, Debug)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub body_len: usize,
    pub authorization: Option<String>,
    pub content_sha256: Option<String>,
    pub amz_date: Option<String>,
    pub range: Option<String>,
}

impl RecordedRequest {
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

struct MultipartUpload {
    bucket: String,
    key: String,
    object_class: Option<String>,
    lock_mode: Option<String>,
    lock_until_ms: Option<u64>,
    parts: BTreeMap<u32, Vec<u8>>,
}

#[derive(Default)]
struct RestoreState {
    polls_remaining: u32,
}

#[derive(Clone, Debug)]
struct MockRetention {
    mode: String,
    retain_until_ms: u64,
}

#[derive(Clone, Debug, Default)]
struct MockBucketLock {
    enabled: bool,
    default_mode: Option<String>,
    default_days: Option<u32>,
}

struct MockState {
    buckets: BTreeSet<String>,
    objects: BTreeMap<(String, String), Vec<u8>>,
    object_classes: BTreeMap<(String, String), String>,
    uploads: BTreeMap<String, MultipartUpload>,
    restores: BTreeMap<(String, String), RestoreState>,
    restore_requests: u64,
    restore_polls_required: u32,
    next_upload_id: u64,
    requests: Vec<RecordedRequest>,
    fail_next: VecDeque<u16>,
    bucket_lock: BTreeMap<String, MockBucketLock>,
    retentions: BTreeMap<(String, String), MockRetention>,
    legal_holds: BTreeMap<(String, String), bool>,
    clock_ms: Option<u64>,
}

/// Handle to a running mock S3 server.
#[derive(Clone)]
pub struct MockS3 {
    endpoint: String,
    state: Arc<Mutex<MockState>>,
}

impl MockS3 {
    pub fn start() -> Self {
        Self::start_with_tls(false)
    }

    /// TLS mock: same S3 API over HTTPS (rustls with the pure-Rust
    /// provider and the static test certificate fixture). Call
    /// [`trust_test_tls_ca`] before creating a client.
    pub fn start_tls() -> Self {
        Self::start_with_tls(true)
    }

    fn start_with_tls(tls: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock s3");
        let addr = listener.local_addr().expect("mock s3 addr");
        let state = Arc::new(Mutex::new(MockState {
            buckets: BTreeSet::new(),
            objects: BTreeMap::new(),
            object_classes: BTreeMap::new(),
            uploads: BTreeMap::new(),
            restores: BTreeMap::new(),
            restore_requests: 0,
            restore_polls_required: 1,
            next_upload_id: 0,
            requests: Vec::new(),
            fail_next: VecDeque::new(),
            bucket_lock: BTreeMap::new(),
            retentions: BTreeMap::new(),
            legal_holds: BTreeMap::new(),
            clock_ms: None,
        }));
        let thread_state = Arc::clone(&state);
        let server_config = if tls {
            Some(test_tls_server_config())
        } else {
            None
        };
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let state = Arc::clone(&thread_state);
                let config = server_config.clone();
                thread::spawn(move || {
                    if let Some(config) = config {
                        let _ = serve_s3_tls(stream, config, &state);
                    } else {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                        let _ = handle_connection(stream, &state);
                    }
                });
            }
        });
        let scheme = if tls { "https" } else { "http" };
        Self {
            endpoint: format!("{scheme}://{addr}"),
            state,
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn create_bucket(&self, bucket: &str) {
        self.state
            .lock()
            .expect("mock state")
            .buckets
            .insert(bucket.to_string());
    }

    pub fn put_object(&self, bucket: &str, key: &str, bytes: &[u8]) {
        let mut state = self.state.lock().expect("mock state");
        state.buckets.insert(bucket.to_string());
        state
            .objects
            .insert((bucket.to_string(), key.to_string()), bytes.to_vec());
    }

    pub fn put_object_with_class(&self, bucket: &str, key: &str, bytes: &[u8], class: &str) {
        self.put_object(bucket, key, bytes);
        self.state
            .lock()
            .expect("mock state")
            .object_classes
            .insert((bucket.to_string(), key.to_string()), class.to_string());
    }

    pub fn get_object(&self, bucket: &str, key: &str) -> Option<Vec<u8>> {
        self.state
            .lock()
            .expect("mock state")
            .objects
            .get(&(bucket.to_string(), key.to_string()))
            .cloned()
    }

    pub fn object_keys(&self, bucket: &str) -> Vec<String> {
        self.state
            .lock()
            .expect("mock state")
            .objects
            .keys()
            .filter(|(b, _)| b == bucket)
            .map(|(_, k)| k.clone())
            .collect()
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.state.lock().expect("mock state").requests.clone()
    }

    pub fn request_count(&self, method: &str) -> usize {
        self.state
            .lock()
            .expect("mock state")
            .requests
            .iter()
            .filter(|request| request.method.eq_ignore_ascii_case(method))
            .count()
    }

    pub fn reset_requests(&self) {
        self.state.lock().expect("mock state").requests.clear();
    }

    pub fn restore_requests(&self) -> u64 {
        self.state.lock().expect("mock state").restore_requests
    }

    pub fn set_restore_polls(&self, polls: u32) {
        self.state
            .lock()
            .expect("mock state")
            .restore_polls_required = polls;
    }

    /// Return `status` for the next `count` requests (retry tests).
    pub fn fail_next(&self, status: u16, count: usize) {
        let mut state = self.state.lock().expect("mock state");
        for _ in 0..count {
            state.fail_next.push_back(status);
        }
    }

    /// Remove an object (test setup/breakage).
    pub fn remove_object(&self, bucket: &str, key: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.objects.remove(&(bucket.to_string(), key.to_string()));
        state
            .retentions
            .remove(&(bucket.to_string(), key.to_string()));
        state
            .legal_holds
            .remove(&(bucket.to_string(), key.to_string()));
    }

    /// Enable Object Lock on a bucket (the equivalent of creating the
    /// bucket with Object Lock enabled).
    pub fn enable_object_lock(&self, bucket: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.buckets.insert(bucket.to_string());
        state.bucket_lock.insert(
            bucket.to_string(),
            MockBucketLock {
                enabled: true,
                default_mode: None,
                default_days: None,
            },
        );
    }

    /// Bucket has Object Lock enabled.
    pub fn object_lock_enabled(&self, bucket: &str) -> bool {
        self.state
            .lock()
            .expect("mock state")
            .bucket_lock
            .get(bucket)
            .is_some_and(|lock| lock.enabled)
    }

    /// Configured provider retention for an object.
    pub fn object_retention(&self, bucket: &str, key: &str) -> Option<(String, u64)> {
        self.state
            .lock()
            .expect("mock state")
            .retentions
            .get(&(bucket.to_string(), key.to_string()))
            .map(|retention| (retention.mode.clone(), retention.retain_until_ms))
    }

    /// Legal-hold state for an object (`false` when unset).
    pub fn object_legal_hold(&self, bucket: &str, key: &str) -> bool {
        self.state
            .lock()
            .expect("mock state")
            .legal_holds
            .get(&(bucket.to_string(), key.to_string()))
            .copied()
            .unwrap_or(false)
    }

    /// Freeze the mock server's clock (unix ms) for deterministic
    /// retention-expiry checks.
    pub fn set_clock_ms(&self, ms: u64) {
        self.state.lock().expect("mock state").clock_ms = Some(ms);
    }
}

fn handle_connection<S: Read + Write>(
    mut stream: S,
    state: &Arc<Mutex<MockState>>,
) -> std::io::Result<()> {
    let request = read_request(&mut stream)?;
    let Some(request) = request else {
        return Ok(());
    };
    let mut state = state.lock().expect("mock state");
    state.requests.push(request.clone());
    if let Some(status) = state.fail_next.pop_front() {
        let body = error_xml(
            if status == 503 {
                "SlowDown"
            } else {
                "InternalError"
            },
            "injected failure",
        );
        return respond(&mut stream, status, vec![], &body);
    }
    dispatch(&mut stream, &mut state, &request)
}

fn read_request(stream: &mut dyn Read) -> std::io::Result<Option<RecordedRequest>> {
    let mut reader = BufReader::new(&mut *stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(None);
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut headers: Vec<(String, String)> = Vec::new();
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
        reader.read_exact(&mut body)?;
    }
    let (path_raw, query_raw) = match target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (target.as_str(), ""),
    };
    let query = query_raw
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((key, value)) => (percent_decode(key), percent_decode(value)),
            None => (percent_decode(pair), String::new()),
        })
        .collect();
    let header = |name: &str| -> Option<String> {
        headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
    };
    Ok(Some(RecordedRequest {
        method,
        path: percent_decode(path_raw),
        query,
        authorization: header("authorization"),
        content_sha256: header("x-amz-content-sha256"),
        amz_date: header("x-amz-date"),
        range: header("range"),
        body_len: content_length,
        body,
        headers,
    }))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(value) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
            {
                out.push(value);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[allow(clippy::too_many_lines)]
fn dispatch(
    stream: &mut dyn Write,
    state: &mut MockState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    let trimmed = request.path.trim_start_matches('/');
    let (bucket_raw, key_raw) = match trimmed.split_once('/') {
        Some((bucket, key)) => (bucket, Some(key)),
        None => (trimmed, None),
    };
    let bucket = percent_decode(bucket_raw);
    let Some(key_raw) = key_raw else {
        return dispatch_bucket(stream, state, request, &bucket);
    };
    let key = percent_decode(key_raw);
    let has_uploads = request.query.iter().any(|(name, _)| name == "uploads");
    let upload_id = request
        .query
        .iter()
        .find(|(name, _)| name == "uploadId")
        .map(|(_, value)| value.clone());
    let has_restore = request.query.iter().any(|(name, _)| name == "restore");
    let has_retention = request.query.iter().any(|(name, _)| name == "retention");
    let has_legal_hold = request.query.iter().any(|(name, _)| name == "legal-hold");

    match request.method.as_str() {
        "POST" if has_uploads => {
            state.next_upload_id += 1;
            let id = format!("upload-{}", state.next_upload_id);
            state.uploads.insert(
                id.clone(),
                MultipartUpload {
                    bucket: bucket.clone(),
                    key: key.clone(),
                    object_class: request.header("x-amz-storage-class").map(str::to_string),
                    lock_mode: request
                        .header("x-amz-object-lock-mode")
                        .map(|value| value.trim().to_ascii_uppercase()),
                    lock_until_ms: request
                        .header("x-amz-object-lock-retain-until-date")
                        .and_then(parse_retain_until_ms),
                    parts: BTreeMap::new(),
                },
            );
            let body = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                 <InitiateMultipartUploadResult><Bucket>{}</Bucket><Key>{}</Key>\
                 <UploadId>{id}</UploadId></InitiateMultipartUploadResult>",
                xml_escape(&bucket),
                xml_escape(&key)
            );
            respond(stream, 200, vec![], body.as_bytes())
        }
        "PUT" if upload_id.is_some() => {
            let id = upload_id.expect("checked");
            let part_number = request
                .query
                .iter()
                .find(|(name, _)| name == "partNumber")
                .and_then(|(_, value)| value.parse::<u32>().ok())
                .unwrap_or(0);
            let Some(upload) = state.uploads.get_mut(&id) else {
                return respond(
                    stream,
                    404,
                    vec![],
                    &error_xml("NoSuchUpload", "unknown upload id"),
                );
            };
            upload.parts.insert(part_number, request.body.clone());
            let etag = format!("\"part-{part_number}-{}\"", request.body.len());
            respond(stream, 200, vec![("ETag".to_string(), etag)], &[])
        }
        "POST" if upload_id.is_some() => {
            let id = upload_id.expect("checked");
            let Some(upload) = state.uploads.remove(&id) else {
                return respond(
                    stream,
                    404,
                    vec![],
                    &error_xml("NoSuchUpload", "unknown upload id"),
                );
            };
            if upload.parts.is_empty() {
                return respond(
                    stream,
                    400,
                    vec![],
                    &error_xml("InvalidPart", "no parts supplied"),
                );
            }
            let mut assembled = Vec::new();
            for bytes in upload.parts.values() {
                assembled.extend_from_slice(bytes);
            }
            state.buckets.insert(upload.bucket.clone());
            state
                .objects
                .insert((upload.bucket.clone(), upload.key.clone()), assembled);
            if let Some(class) = upload.object_class {
                state
                    .object_classes
                    .insert((upload.bucket.clone(), upload.key.clone()), class);
            }
            if let (Some(mode), Some(until)) = (upload.lock_mode, upload.lock_until_ms) {
                state.retentions.insert(
                    (upload.bucket.clone(), upload.key.clone()),
                    MockRetention {
                        mode,
                        retain_until_ms: until,
                    },
                );
            }
            let body = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                 <CompleteMultipartUploadResult><Bucket>{}</Bucket><Key>{}</Key>\
                 <ETag>\"complete\"</ETag></CompleteMultipartUploadResult>",
                xml_escape(&upload.bucket),
                xml_escape(&upload.key)
            );
            respond(stream, 200, vec![], body.as_bytes())
        }
        "DELETE" if upload_id.is_some() => {
            let id = upload_id.expect("checked");
            state.uploads.remove(&id);
            respond(stream, 204, vec![], &[])
        }
        "POST" if has_restore => {
            if !state.objects.contains_key(&(bucket.clone(), key.clone())) {
                return respond(
                    stream,
                    404,
                    vec![],
                    &error_xml("NoSuchKey", "The specified key does not exist."),
                );
            }
            state.restore_requests += 1;
            state.restores.insert(
                (bucket.clone(), key.clone()),
                RestoreState {
                    polls_remaining: state.restore_polls_required,
                },
            );
            let mut headers = Vec::new();
            if state.restore_polls_required == 0 {
                headers.push((
                    "x-amz-restore".to_string(),
                    "ongoing-request=\"false\", expiry-date=\"future\"".to_string(),
                ));
            }
            respond(stream, 202, headers, &[])
        }
        "PUT" if has_retention => {
            if !state
                .bucket_lock
                .get(&bucket)
                .is_some_and(|lock| lock.enabled)
            {
                return respond(
                    stream,
                    400,
                    vec![],
                    &error_xml(
                        "InvalidRequest",
                        "Bucket is missing Object Lock Configuration",
                    ),
                );
            }
            if !state.objects.contains_key(&(bucket.clone(), key.clone())) {
                return respond(
                    stream,
                    404,
                    vec![],
                    &error_xml("NoSuchKey", "The specified key does not exist."),
                );
            }
            let Some(mode) = lock_mode_from(request) else {
                return respond(
                    stream,
                    400,
                    vec![],
                    &error_xml("InvalidRequest", "missing object-lock mode"),
                );
            };
            let Some(retain_until_ms) = retain_until_from(request) else {
                return respond(
                    stream,
                    400,
                    vec![],
                    &error_xml("InvalidRequest", "missing or invalid RetainUntilDate"),
                );
            };
            if mode != "GOVERNANCE" && mode != "COMPLIANCE" {
                return respond(
                    stream,
                    400,
                    vec![],
                    &error_xml("InvalidRequest", "invalid object-lock mode"),
                );
            }
            if let Some(existing) = state.retentions.get(&(bucket.clone(), key.clone())) {
                if existing.mode == "COMPLIANCE" && retain_until_ms < existing.retain_until_ms {
                    return respond(
                        stream,
                        400,
                        vec![],
                        &error_xml(
                            "InvalidRequest",
                            "cannot shorten a COMPLIANCE retention period",
                        ),
                    );
                }
            }
            state.retentions.insert(
                (bucket.clone(), key.clone()),
                MockRetention {
                    mode,
                    retain_until_ms,
                },
            );
            respond(stream, 200, vec![], &[])
        }
        "GET" if has_retention => {
            if !state.objects.contains_key(&(bucket.clone(), key.clone())) {
                return respond(
                    stream,
                    404,
                    vec![],
                    &error_xml("NoSuchKey", "The specified key does not exist."),
                );
            }
            let Some(retention) = state.retentions.get(&(bucket.clone(), key.clone())) else {
                return respond(
                    stream,
                    404,
                    vec![],
                    &error_xml(
                        "NoSuchObjectLockConfiguration",
                        "the object has no retention configured",
                    ),
                );
            };
            let body = format!(
                "<Retention xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                 <Mode>{}</Mode><RetainUntilDate>{}</RetainUntilDate></Retention>",
                xml_escape(&retention.mode),
                format_retain_until(retention.retain_until_ms)
            );
            respond(stream, 200, vec![], body.as_bytes())
        }
        "PUT" if has_legal_hold => {
            if !state
                .bucket_lock
                .get(&bucket)
                .is_some_and(|lock| lock.enabled)
            {
                return respond(
                    stream,
                    400,
                    vec![],
                    &error_xml(
                        "InvalidRequest",
                        "Bucket is missing Object Lock Configuration",
                    ),
                );
            }
            if !state.objects.contains_key(&(bucket.clone(), key.clone())) {
                return respond(
                    stream,
                    404,
                    vec![],
                    &error_xml("NoSuchKey", "The specified key does not exist."),
                );
            }
            let status = request
                .header("x-amz-object-lock-legal-hold")
                .map(str::to_string)
                .or_else(|| xml_value(&request.body, "Status"));
            let hold = match status.as_deref() {
                Some("ON" | "on") => true,
                Some("OFF" | "off") => false,
                _ => {
                    return respond(
                        stream,
                        400,
                        vec![],
                        &error_xml("InvalidRequest", "invalid legal-hold status"),
                    )
                }
            };
            state
                .legal_holds
                .insert((bucket.clone(), key.clone()), hold);
            respond(stream, 200, vec![], &[])
        }
        "GET" if has_legal_hold => {
            if !state.objects.contains_key(&(bucket.clone(), key.clone())) {
                return respond(
                    stream,
                    404,
                    vec![],
                    &error_xml("NoSuchKey", "The specified key does not exist."),
                );
            }
            let status = if state
                .legal_holds
                .get(&(bucket.clone(), key.clone()))
                .copied()
                .unwrap_or(false)
            {
                "ON"
            } else {
                "OFF"
            };
            let body = format!(
                "<LegalHold xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                 <Status>{status}</Status></LegalHold>"
            );
            respond(stream, 200, vec![], body.as_bytes())
        }
        "PUT" => {
            let lock_mode = request.header("x-amz-object-lock-mode").map(str::to_string);
            let lock_until = request
                .header("x-amz-object-lock-retain-until-date")
                .and_then(parse_retain_until_ms);
            if lock_mode.is_some()
                || request
                    .header("x-amz-object-lock-retain-until-date")
                    .is_some()
            {
                if !state
                    .bucket_lock
                    .get(&bucket)
                    .is_some_and(|lock| lock.enabled)
                {
                    return respond(
                        stream,
                        400,
                        vec![],
                        &error_xml(
                            "InvalidRequest",
                            "Bucket is missing Object Lock Configuration",
                        ),
                    );
                }
                if lock_mode.is_none() || lock_until.is_none() {
                    return respond(
                        stream,
                        400,
                        vec![],
                        &error_xml(
                            "InvalidRequest",
                            "missing object-lock mode or retention date",
                        ),
                    );
                }
            }
            if let Some(error) = locked_object_error(state, &bucket, &key) {
                return respond(stream, 403, vec![], &error);
            }
            state.buckets.insert(bucket.clone());
            state
                .objects
                .insert((bucket.clone(), key.clone()), request.body.clone());
            if let Some(class) = request.header("x-amz-storage-class") {
                state
                    .object_classes
                    .insert((bucket.clone(), key.clone()), class.to_string());
            } else {
                state.object_classes.remove(&(bucket.clone(), key.clone()));
            }
            if let (Some(mode), Some(retain_until_ms)) = (lock_mode, lock_until) {
                state.retentions.insert(
                    (bucket.clone(), key.clone()),
                    MockRetention {
                        mode: mode.to_ascii_uppercase(),
                        retain_until_ms,
                    },
                );
            } else {
                state.retentions.remove(&(bucket.clone(), key.clone()));
            }
            let etag = format!("\"object-{}\"", request.body.len());
            respond(stream, 200, vec![("ETag".to_string(), etag)], &[])
        }
        "GET" => {
            if !state.objects.contains_key(&(bucket.clone(), key.clone())) {
                return respond(
                    stream,
                    404,
                    vec![],
                    &error_xml("NoSuchKey", "The specified key does not exist."),
                );
            }
            if is_archive_state(state, &bucket, &key) {
                return respond(
                    stream,
                    403,
                    vec![],
                    &error_xml("InvalidObjectState", "object is in an archive tier"),
                );
            }
            let object = state
                .objects
                .get(&(bucket.clone(), key.clone()))
                .cloned()
                .unwrap_or_default();
            if let Some(range) = &request.range {
                let Some((start, end)) = parse_range(range, object.len() as u64) else {
                    return respond(stream, 416, vec![], &[]);
                };
                let start_us = usize::try_from(start).unwrap_or(object.len());
                let stop_us = usize::try_from(end + 1)
                    .unwrap_or(object.len())
                    .min(object.len());
                if start_us >= object.len() || start_us > stop_us {
                    return respond(stream, 416, vec![], &[]);
                }
                let slice = &object[start_us..stop_us];
                let content_range = format!(
                    "bytes {start}-{}/{total}",
                    stop_us.saturating_sub(1),
                    total = object.len()
                );
                return respond(
                    stream,
                    206,
                    vec![("Content-Range".to_string(), content_range)],
                    slice,
                );
            }
            respond(stream, 200, vec![], &object)
        }
        "HEAD" => {
            let Some(object) = state.objects.get(&(bucket.clone(), key.clone())).cloned() else {
                return respond_head(stream, 404, 0, vec![]);
            };
            let mut headers = Vec::new();
            if let Some(restore) = state.restores.get_mut(&(bucket.clone(), key.clone())) {
                if restore.polls_remaining > 0 {
                    restore.polls_remaining -= 1;
                }
                let value = if restore.polls_remaining > 0 {
                    "ongoing-request=\"true\"".to_string()
                } else {
                    "ongoing-request=\"false\", expiry-date=\"Fri, 21 Dec 2099 00:00:00 GMT\""
                        .to_string()
                };
                headers.push(("x-amz-restore".to_string(), value));
            }
            respond_head(stream, 200, object.len(), headers)
        }
        "DELETE" => {
            if let Some(error) = locked_object_error(state, &bucket, &key) {
                return respond(stream, 403, vec![], &error);
            }
            state.objects.remove(&(bucket.clone(), key.clone()));
            state.object_classes.remove(&(bucket.clone(), key.clone()));
            state.restores.remove(&(bucket.clone(), key.clone()));
            state.retentions.remove(&(bucket.clone(), key.clone()));
            state.legal_holds.remove(&(bucket.clone(), key.clone()));
            respond(stream, 204, vec![], &[])
        }
        _ => respond(
            stream,
            400,
            vec![],
            &error_xml("InvalidRequest", "unsupported method"),
        ),
    }
}

fn is_archive_state(state: &MockState, bucket: &str, key: &str) -> bool {
    let class = state
        .object_classes
        .get(&(bucket.to_string(), key.to_string()))
        .map(|class| class.to_ascii_uppercase());
    let archive = matches!(class.as_deref(), Some("GLACIER" | "DEEP_ARCHIVE"));
    if !archive {
        return false;
    }
    // Blocked until a restore job has completed (polls_remaining == 0).
    state
        .restores
        .get(&(bucket.to_string(), key.to_string()))
        .is_none_or(|restore| restore.polls_remaining != 0)
}

#[allow(clippy::too_many_lines)]
fn dispatch_bucket(
    stream: &mut dyn Write,
    state: &mut MockState,
    request: &RecordedRequest,
    bucket: &str,
) -> std::io::Result<()> {
    let has_object_lock = request.query.iter().any(|(name, _)| name == "object-lock");
    match request.method.as_str() {
        "PUT" if has_object_lock => {
            if !state.buckets.contains(bucket) && !state.bucket_lock.contains_key(bucket) {
                return respond(
                    stream,
                    404,
                    vec![],
                    &error_xml("NoSuchBucket", "The specified bucket does not exist."),
                );
            }
            let enabled = xml_value(&request.body, "ObjectLockEnabled")
                .is_some_and(|value| value.eq_ignore_ascii_case("Enabled"));
            let lock = state.bucket_lock.entry(bucket.to_string()).or_default();
            lock.enabled = enabled;
            lock.default_mode = xml_value(&request.body, "Mode").map(|m| m.to_ascii_uppercase());
            lock.default_days =
                xml_value(&request.body, "Days").and_then(|value| value.parse::<u32>().ok());
            state.buckets.insert(bucket.to_string());
            respond(stream, 200, vec![], &[])
        }
        "GET" if has_object_lock => {
            if !state.buckets.contains(bucket) && !state.bucket_lock.contains_key(bucket) {
                return respond(
                    stream,
                    404,
                    vec![],
                    &error_xml("NoSuchBucket", "The specified bucket does not exist."),
                );
            }
            let Some(lock) = state.bucket_lock.get(bucket).filter(|lock| lock.enabled) else {
                return respond(
                    stream,
                    404,
                    vec![],
                    &error_xml(
                        "ObjectLockConfigurationNotFoundError",
                        "Object Lock configuration does not exist for this bucket",
                    ),
                );
            };
            let mut body = String::from(
                "<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                 <ObjectLockEnabled>Enabled</ObjectLockEnabled>",
            );
            if let (Some(mode), Some(days)) = (&lock.default_mode, lock.default_days) {
                let _ = write!(
                    body,
                    "<Rule><DefaultRetention><Mode>{}</Mode><Days>{days}</Days></DefaultRetention></Rule>",
                    xml_escape(mode)
                );
            }
            body.push_str("</ObjectLockConfiguration>");
            respond(stream, 200, vec![], body.as_bytes())
        }
        "PUT" => {
            state.buckets.insert(bucket.to_string());
            respond(stream, 200, vec![], &[])
        }
        "GET" => {
            if !state.buckets.contains(bucket) {
                return respond(
                    stream,
                    404,
                    vec![],
                    &error_xml("NoSuchBucket", "The specified bucket does not exist."),
                );
            }
            let prefix = request.query("prefix").unwrap_or("");
            let mut contents = String::new();
            let mut count = 0usize;
            for ((obj_bucket, key), bytes) in &state.objects {
                if obj_bucket != bucket || !key.starts_with(prefix) {
                    continue;
                }
                count += 1;
                let _ = write!(
                    contents,
                    "<Contents><Key>{}</Key><Size>{}</Size></Contents>",
                    xml_escape(key),
                    bytes.len()
                );
            }
            let body = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                 <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                 <Name>{}</Name><Prefix>{}</Prefix><KeyCount>{count}</KeyCount>\
                 <IsTruncated>false</IsTruncated>{contents}</ListBucketResult>",
                xml_escape(bucket),
                xml_escape(prefix)
            );
            respond(stream, 200, vec![], body.as_bytes())
        }
        "HEAD" => {
            if state.buckets.contains(bucket) {
                respond_head(stream, 200, 0, vec![])
            } else {
                respond_head(stream, 404, 0, vec![])
            }
        }
        _ => respond(
            stream,
            400,
            vec![],
            &error_xml("InvalidRequest", "unsupported bucket method"),
        ),
    }
}

fn parse_range(value: &str, total: u64) -> Option<(u64, u64)> {
    let spec = value.trim().strip_prefix("bytes=")?;
    let (start, end) = spec.split_once('-')?;
    let start: u64 = start.parse().ok()?;
    let end: u64 = end.parse().ok()?;
    if start >= total || start > end {
        return None;
    }
    Some((start, end.min(total.saturating_sub(1))))
}

fn xml_value(body: &[u8], tag: &str) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open)? + open.len();
    let end = text[start..].find(&close)?;
    Some(text[start..start + end].trim().to_string())
}

fn lock_mode_from(request: &RecordedRequest) -> Option<String> {
    request
        .header("x-amz-object-lock-mode")
        .map(|value| value.trim().to_ascii_uppercase())
        .or_else(|| xml_value(&request.body, "Mode").map(|m| m.to_ascii_uppercase()))
}

fn retain_until_from(request: &RecordedRequest) -> Option<u64> {
    request
        .header("x-amz-object-lock-retain-until-date")
        .map(str::to_string)
        .or_else(|| xml_value(&request.body, "RetainUntilDate"))
        .and_then(|value| parse_retain_until_ms(&value))
}

fn mock_now_ms(state: &MockState) -> u64 {
    state.clock_ms.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_millis() as u64)
    })
}

fn locked_object_error(state: &MockState, bucket: &str, key: &str) -> Option<Vec<u8>> {
    let key_pair = (bucket.to_string(), key.to_string());
    if state.legal_holds.get(&key_pair).copied().unwrap_or(false) {
        return Some(error_xml(
            "AccessDenied",
            "object is under an Object Lock legal hold",
        ));
    }
    if let Some(retention) = state.retentions.get(&key_pair) {
        if retention.retain_until_ms > mock_now_ms(state) {
            return Some(error_xml(
                "AccessDenied",
                &format!(
                    "object is protected by Object Lock ({}) until {}",
                    retention.mode,
                    format_retain_until(retention.retain_until_ms)
                ),
            ));
        }
    }
    None
}

fn format_retain_until(ms: u64) -> String {
    let total_secs = ms / 1_000;
    let millis = ms % 1_000;
    let days = i64::try_from(total_secs / 86_400).unwrap_or(i64::MAX);
    let secs_of_day = total_secs % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    if millis == 0 {
        format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
    } else {
        format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
    }
}

fn parse_retain_until_ms(text: &str) -> Option<u64> {
    let trimmed = text.trim().strip_suffix('Z')?;
    let (datetime, fraction) = match trimmed.split_once('.') {
        Some((datetime, fraction)) => (datetime, Some(fraction)),
        None => (trimmed, None),
    };
    let (date, time) = datetime.split_once('T')?;
    let mut date_parts = date.split('-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: u32 = date_parts.next()?.parse().ok()?;
    let day: u32 = date_parts.next()?.parse().ok()?;
    if date_parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let mut time_parts = time.split(':');
    let hour: u64 = time_parts.next()?.parse().ok()?;
    let minute: u64 = time_parts.next()?.parse().ok()?;
    let second: u64 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let millis = match fraction {
        Some(fraction) => {
            if fraction.is_empty() || !fraction.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            let padded: String = fraction.chars().chain("000".chars()).take(3).collect();
            padded.parse::<u64>().ok()?
        }
        None => 0,
    };
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = i64::from(month) + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = u64::try_from(era * 146_097 + doe - 719_468).ok()?;
    Some(((days * 86_400) + hour * 3_600 + minute * 60 + second) * 1_000 + millis)
}

fn error_xml(code: &str, message: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <Error><Code>{}</Code><Message>{}</Message></Error>",
        xml_escape(code),
        xml_escape(message)
    )
    .into_bytes()
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        416 => "Range Not Satisfiable",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

fn respond(
    stream: &mut dyn Write,
    status: u16,
    mut headers: Vec<(String, String)>,
    body: &[u8],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        reason(status),
        body.len()
    );
    for (name, value) in headers.drain(..) {
        let _ = write!(head, "{name}: {value}\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

fn respond_head(
    stream: &mut dyn Write,
    status: u16,
    content_length: usize,
    mut headers: Vec<(String, String)>,
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Length: {content_length}\r\nConnection: close\r\n",
        reason(status)
    );
    for (name, value) in headers.drain(..) {
        let _ = write!(head, "{name}: {value}\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.flush()
}

// ---------------------------------------------------------------------------
// Local mock WebDAV server (#105, GUI provider onboarding tests)
// ---------------------------------------------------------------------------

struct MockDavState {
    base_prefix: String,
    expected_auth: String,
    collections: BTreeSet<String>,
    objects: BTreeMap<String, Vec<u8>>,
    requests: Vec<RecordedRequest>,
    fail_next: VecDeque<u16>,
    listing_disabled: bool,
}

/// Handle to a running mock `WebDAV` server (std TCP only).
///
/// Serves `PROPFIND` (Depth 0/1), `PUT`, ranged/full `GET`, `HEAD`,
/// `DELETE`, `MKCOL`, and `OPTIONS` under a `/dav` base path with
/// Basic auth. Records every request so tests can assert method,
/// path, auth header, and body shape. `disable_propfind()` returns 405
/// for listing (HEAD-fallback tests) and `fail_next()` injects status
/// failures for retry tests.
#[derive(Clone)]
pub struct MockWebDav {
    endpoint: String,
    state: Arc<Mutex<MockDavState>>,
}

impl MockWebDav {
    pub fn start() -> Self {
        Self::start_with_auth_mode("davuser", "davsecret", false)
    }

    /// TLS mock: same `WebDAV` API over HTTPS (rustls with the
    /// pure-Rust provider and the static test certificate fixture).
    /// Call [`trust_test_tls_ca`] before creating a client.
    pub fn start_tls() -> Self {
        Self::start_with_auth_mode("davuser", "davsecret", true)
    }

    pub fn start_with_auth(username: &str, password: &str) -> Self {
        Self::start_with_auth_mode(username, password, false)
    }

    fn start_with_auth_mode(username: &str, password: &str, tls: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock dav");
        let addr = listener.local_addr().expect("mock dav addr");
        let state = Arc::new(Mutex::new(MockDavState {
            base_prefix: "/dav".to_string(),
            expected_auth: format!(
                "Basic {}",
                mock_base64_encode(format!("{username}:{password}").as_bytes())
            ),
            collections: BTreeSet::new(),
            objects: BTreeMap::new(),
            requests: Vec::new(),
            fail_next: VecDeque::new(),
            listing_disabled: false,
        }));
        let thread_state = Arc::clone(&state);
        let server_config = if tls {
            Some(test_tls_server_config())
        } else {
            None
        };
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let state = Arc::clone(&thread_state);
                let config = server_config.clone();
                thread::spawn(move || {
                    if let Some(config) = config {
                        let _ = serve_dav_tls(stream, config, &state);
                    } else {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                        let _ = handle_dav_connection(stream, &state);
                    }
                });
            }
        });
        let scheme = if tls { "https" } else { "http" };
        Self {
            endpoint: format!("{scheme}://{addr}/dav"),
            state,
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// The exact `Authorization` header the mock expects (for request
    /// shape assertions in tests).
    pub fn auth_header(&self) -> String {
        self.state
            .lock()
            .expect("mock dav state")
            .expected_auth
            .clone()
    }

    pub fn create_collection(&self, path: &str) {
        let mut state = self.state.lock().expect("mock dav state");
        insert_dav_parents(&mut state.collections, path);
    }

    pub fn collection_exists(&self, path: &str) -> bool {
        let path = path.trim_matches('/');
        path.is_empty()
            || self
                .state
                .lock()
                .expect("mock dav state")
                .collections
                .contains(path)
    }

    pub fn disable_propfind(&self) {
        self.state.lock().expect("mock dav state").listing_disabled = true;
    }

    pub fn put_object(&self, key: &str, bytes: &[u8]) {
        let mut state = self.state.lock().expect("mock dav state");
        let key = key.trim_matches('/').to_string();
        insert_dav_parents(&mut state.collections, &key);
        state.objects.insert(key, bytes.to_vec());
    }

    pub fn get_object(&self, key: &str) -> Option<Vec<u8>> {
        self.state
            .lock()
            .expect("mock dav state")
            .objects
            .get(key.trim_matches('/'))
            .cloned()
    }

    pub fn object_keys(&self) -> Vec<String> {
        self.state
            .lock()
            .expect("mock dav state")
            .objects
            .keys()
            .cloned()
            .collect()
    }

    pub fn remove_object(&self, key: &str) {
        self.state
            .lock()
            .expect("mock dav state")
            .objects
            .remove(key.trim_matches('/'));
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.state.lock().expect("mock dav state").requests.clone()
    }

    pub fn reset_requests(&self) {
        self.state.lock().expect("mock dav state").requests.clear();
    }

    pub fn request_count(&self, method: &str) -> usize {
        self.state
            .lock()
            .expect("mock dav state")
            .requests
            .iter()
            .filter(|request| request.method.eq_ignore_ascii_case(method))
            .count()
    }

    pub fn fail_next(&self, status: u16, count: usize) {
        let mut state = self.state.lock().expect("mock dav state");
        for _ in 0..count {
            state.fail_next.push_back(status);
        }
    }
}

fn insert_dav_parents(collections: &mut BTreeSet<String>, path: &str) {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return;
    }
    let mut partial = String::new();
    for segment in trimmed.split('/').filter(|segment| !segment.is_empty()) {
        if !partial.is_empty() {
            partial.push('/');
        }
        partial.push_str(segment);
        collections.insert(partial.clone());
    }
}

fn mock_base64_encode(bytes: &[u8]) -> String {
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

fn dav_encode_segment(segment: &str) -> String {
    let mut out = String::new();
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn dav_encode_path(path: &str) -> String {
    path.split('/')
        .filter(|segment| !segment.is_empty())
        .map(dav_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn handle_dav_connection<S: Read + Write>(
    mut stream: S,
    state: &Arc<Mutex<MockDavState>>,
) -> std::io::Result<()> {
    let request = read_request(&mut stream)?;
    let Some(request) = request else {
        return Ok(());
    };
    let mut state = state.lock().expect("mock dav state");
    state.requests.push(request.clone());
    if let Some(status) = state.fail_next.pop_front() {
        return respond(&mut stream, status, vec![], b"injected failure");
    }
    if request.authorization.as_deref() != Some(state.expected_auth.as_str()) {
        return respond(
            &mut stream,
            401,
            vec![(
                "WWW-Authenticate".to_string(),
                "Basic realm=\"mockdav\"".to_string(),
            )],
            b"authentication required",
        );
    }
    let base_prefix = state.base_prefix.clone();
    let Some(relative) = dav_relative_path(&request.path, &base_prefix) else {
        return respond(&mut stream, 404, vec![], b"not under base path");
    };
    let trailing = request.path.ends_with('/');
    dispatch_dav(&mut stream, &mut state, &request, &relative, trailing)
}

fn dav_relative_path(path: &str, base_prefix: &str) -> Option<String> {
    let rest = if path == base_prefix {
        ""
    } else {
        path.strip_prefix(&format!("{base_prefix}/"))?
    };
    Some(rest.trim_matches('/').to_string())
}

#[allow(clippy::too_many_lines)]
fn dispatch_dav(
    stream: &mut dyn Write,
    state: &mut MockDavState,
    request: &RecordedRequest,
    relative: &str,
    _trailing: bool,
) -> std::io::Result<()> {
    match request.method.as_str() {
        "OPTIONS" => {
            let headers = vec![
                (
                    "Allow".to_string(),
                    "OPTIONS, GET, HEAD, PROPFIND, PUT, DELETE, MKCOL".to_string(),
                ),
                ("DAV".to_string(), "1".to_string()),
            ];
            respond(stream, 200, headers, b"")
        }
        "PUT" => {
            if relative.is_empty() {
                return respond(stream, 400, vec![], b"cannot PUT a collection");
            }
            let key = relative.to_string();
            insert_dav_parents(&mut state.collections, &key);
            state.objects.insert(key, request.body.clone());
            respond(stream, 201, vec![], b"")
        }
        "GET" | "HEAD" => {
            let is_head = request.method == "HEAD";
            let Some(bytes) = state.objects.get(relative).cloned() else {
                return if is_head {
                    respond_head(stream, 404, 0, vec![])
                } else {
                    respond(stream, 404, vec![], b"not found")
                };
            };
            if let Some(range) = request.range.as_deref() {
                let Some((start, end)) = parse_range(range, bytes.len() as u64) else {
                    return respond(
                        stream,
                        416,
                        vec![(
                            "Content-Range".to_string(),
                            format!("bytes */{}", bytes.len()),
                        )],
                        b"",
                    );
                };
                let slice = &bytes[start as usize..=end as usize];
                let headers = vec![(
                    "Content-Range".to_string(),
                    format!("bytes {start}-{end}/{}", bytes.len()),
                )];
                if is_head {
                    return respond_head(stream, 206, slice.len(), headers);
                }
                return respond(stream, 206, headers, slice);
            }
            if is_head {
                respond_head(stream, 200, bytes.len(), vec![])
            } else {
                respond(stream, 200, vec![], &bytes)
            }
        }
        "DELETE" => {
            if state.objects.remove(relative).is_some() {
                respond(stream, 204, vec![], b"")
            } else {
                respond(stream, 404, vec![], b"not found")
            }
        }
        "MKCOL" => {
            if relative.is_empty() || state.collections.contains(relative) {
                return respond(stream, 405, vec![], b"already exists");
            }
            let key = relative.to_string();
            insert_dav_parents(&mut state.collections, &key);
            respond(stream, 201, vec![], b"")
        }
        "PROPFIND" => {
            if state.listing_disabled {
                return respond(
                    stream,
                    405,
                    vec![("Allow".to_string(), "OPTIONS, GET, HEAD".to_string())],
                    b"PROPFIND not supported",
                );
            }
            if !relative.is_empty() && !state.collections.contains(relative) {
                return respond(stream, 404, vec![], b"collection not found");
            }
            let depth = request.header("depth").unwrap_or("1").trim().to_string();
            let body = dav_multistatus(state, &state.base_prefix, relative, &depth);
            respond(
                stream,
                207,
                vec![("Content-Type".to_string(), "application/xml".to_string())],
                body.as_bytes(),
            )
        }
        _ => respond(stream, 405, vec![], b"method not allowed by mock dav"),
    }
}

fn dav_multistatus(state: &MockDavState, base_prefix: &str, relative: &str, depth: &str) -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">\n",
    );
    let self_href = if relative.is_empty() {
        format!("{base_prefix}/")
    } else {
        format!("{base_prefix}/{}/", dav_encode_path(relative))
    };
    xml.push_str("<D:response><D:href>");
    xml.push_str(&xml_escape(&self_href));
    xml.push_str("</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype><D:getcontentlength>0</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>\n");
    if depth != "0" {
        for (key, bytes) in &state.objects {
            let parent = key.rsplit_once('/').map_or("", |(parent, _)| parent);
            if parent != relative {
                continue;
            }
            let href = format!("{base_prefix}/{}", dav_encode_path(key));
            let _ = writeln!(
                xml,
                "<D:response><D:href>{}</D:href><D:propstat><D:prop><D:resourcetype/><D:getcontentlength>{}</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
                xml_escape(&href),
                bytes.len()
            );
        }
        for collection in &state.collections {
            let parent = collection.rsplit_once('/').map_or("", |(parent, _)| parent);
            if parent != relative || collection == relative {
                continue;
            }
            let href = format!("{base_prefix}/{}/", dav_encode_path(collection));
            let _ = writeln!(
                xml,
                "<D:response><D:href>{}</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
                xml_escape(&href)
            );
        }
    }
    xml.push_str("</D:multistatus>\n");
    xml
}

// ---------------------------------------------------------------------------
// Local mock OpenAI-compatible chat-completions server (std TCP only)
// ---------------------------------------------------------------------------

/// One request observed by [`MockAi`].
#[derive(Clone, Debug)]
pub struct MockAiRequest {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
    pub body: serde_json::Value,
    pub body_text: String,
}

#[derive(Clone, Debug)]
enum MockAiReply {
    Json {
        content: String,
        usage: Option<(u64, u64, u64)>,
    },
    Raw {
        status: u16,
        body: String,
    },
}

struct MockAiState {
    requests: Vec<MockAiRequest>,
    next_reply: MockAiReply,
}

/// Handle to a running mock chat-completions server. Serves
/// `POST /v1/chat/completions` with a `choices[0].message.content`
/// reply; records every request (method, path, authorization header,
/// parsed and raw body) so tests can assert the wire shape and that
/// nothing was sent on `--dry-run`.
#[derive(Clone)]
pub struct MockAi {
    endpoint: String,
    state: Arc<Mutex<MockAiState>>,
}

impl MockAi {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock ai");
        let addr = listener.local_addr().expect("mock ai addr");
        let state = Arc::new(Mutex::new(MockAiState {
            requests: Vec::new(),
            next_reply: MockAiReply::Json {
                content: "{\"ok\":true}".to_string(),
                usage: Some((7, 5, 12)),
            },
        }));
        let thread_state = Arc::clone(&state);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let state = Arc::clone(&thread_state);
                thread::spawn(move || {
                    let _ = handle_ai_connection(stream, &state);
                });
            }
        });
        Self {
            endpoint: format!("http://{addr}/v1/chat/completions"),
            state,
        }
    }

    /// Full chat-completions URL to configure as the AI endpoint.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Serve `content` as the assistant message with a fixed usage
    /// record (`11` prompt, `7` completion, `18` total tokens).
    pub fn set_content(&self, content: &str) {
        self.set_content_with_usage(content, Some((11, 7, 18)));
    }

    /// Serve `content` with an explicit usage record (or none at all).
    pub fn set_content_with_usage(&self, content: &str, usage: Option<(u64, u64, u64)>) {
        self.state.lock().expect("mock ai state").next_reply = MockAiReply::Json {
            content: content.to_string(),
            usage,
        };
    }

    /// Serve a raw HTTP status + body (error injection, malformed replies).
    pub fn set_raw(&self, status: u16, body: &str) {
        self.state.lock().expect("mock ai state").next_reply = MockAiReply::Raw {
            status,
            body: body.to_string(),
        };
    }

    pub fn requests(&self) -> Vec<MockAiRequest> {
        self.state.lock().expect("mock ai state").requests.clone()
    }

    pub fn request_count(&self) -> usize {
        self.state.lock().expect("mock ai state").requests.len()
    }

    pub fn reset_requests(&self) {
        self.state.lock().expect("mock ai state").requests.clear();
    }
}

fn mock_ai_completion(content: &str, usage: Option<(u64, u64, u64)>) -> String {
    let mut value = serde_json::json!({
        "id": "chatcmpl-mock",
        "object": "chat.completion",
        "model": "mock-model",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": content},
            "finish_reason": "stop"
        }]
    });
    if let Some((prompt_tokens, completion_tokens, total_tokens)) = usage {
        value["usage"] = serde_json::json!({
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": total_tokens
        });
    }
    value.to_string()
}

fn handle_ai_connection(stream: TcpStream, state: &Arc<Mutex<MockAiState>>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    let mut content_length = 0usize;
    let mut authorization = None;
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
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
            if name.eq_ignore_ascii_case("authorization") {
                authorization = Some(value.trim().to_string());
            }
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }
    let body_text = String::from_utf8_lossy(&body).into_owned();
    let body_json = serde_json::from_str(&body_text).unwrap_or(serde_json::Value::Null);
    let reply = {
        let mut guard = state.lock().expect("mock ai state");
        guard.requests.push(MockAiRequest {
            method,
            path,
            authorization,
            body: body_json,
            body_text,
        });
        guard.next_reply.clone()
    };
    let (status, response_body) = match reply {
        MockAiReply::Json { content, usage } => (200, mock_ai_completion(&content, usage)),
        MockAiReply::Raw { status, body } => (status, body),
    };
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response_body.len()
    );
    let stream = reader.get_mut();
    stream.write_all(head.as_bytes())?;
    stream.write_all(response_body.as_bytes())?;
    stream.flush()
}
