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
#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

pub mod db;
pub mod identity;
pub mod saas;
#[allow(unused_imports)]
pub use identity::{MockGoogleDirectory, MockGraph, MockLdap, MockOkta};
#[allow(unused_imports)]
pub use saas::{MockGoogleWorkspace, MockMicrosoft365, MockNextcloud};
pub mod cloud_workloads;
#[allow(unused_imports)]
pub use cloud_workloads::MockWorkloadApi;
pub mod enterprise;
#[allow(unused_imports)]
pub use enterprise::{
    MockBox, MockConfluence, MockDropboxSource, MockGitHub, MockGitLab, MockJira, MockSalesforce,
    MockServiceNow, MockSlack,
};
pub mod gcs_azure;
pub mod sftp;
pub mod smb;
#[allow(unused_imports)]
pub use gcs_azure::{CloudRequest, MockAzure, MockGcs};
#[allow(unused_imports)]
pub use sftp::{
    mock_host_certificate_ca_blob, mock_user_certificate_blob, MockHostKey, MockSftp,
    MockSftpConfig,
};
#[allow(unused_imports)]
pub use smb::{MockSmb, MockSmbConfig, MockSmbFailure};
#[cfg(unix)]
pub mod ssh_agent;
#[cfg(unix)]
#[allow(unused_imports)]
pub use ssh_agent::MockSshAgent;

/// Static test-only CA + localhost leaf certificate/key (DER) used by
/// the TLS mock servers. Valid 2020-2040, SAN `localhost` and
/// `127.0.0.1`. Generated once with OpenSSL; see `tests/fixtures/tls`.
pub const TEST_TLS_CA_DER: &[u8] = include_bytes!("../fixtures/tls/ca.der");
pub const TEST_TLS_LEAF_DER: &[u8] = include_bytes!("../fixtures/tls/leaf.der");
pub const TEST_TLS_LEAF_KEY_DER: &[u8] = include_bytes!("../fixtures/tls/leaf-key.der");

/// Static test-only mTLS fixtures (PEM, clientAuth EKU): two client CAs
/// with one client leaf/key each. Valid 2026-2046; generated once with
/// OpenSSL for the local `127.0.0.1` tests only (never production keys).
pub const TEST_TLS_CLIENT_CA_PEM: &str = include_str!("../fixtures/tls/client-ca.pem");
pub const TEST_TLS_CLIENT_CERT_PEM: &str = include_str!("../fixtures/tls/client.pem");
pub const TEST_TLS_CLIENT_KEY_PEM: &str = include_str!("../fixtures/tls/client-key.pem");
pub const TEST_TLS_CLIENT_CA2_PEM: &str = include_str!("../fixtures/tls/client-ca-2.pem");
pub const TEST_TLS_CLIENT2_CERT_PEM: &str = include_str!("../fixtures/tls/client-2.pem");
pub const TEST_TLS_CLIENT2_KEY_PEM: &str = include_str!("../fixtures/tls/client-2-key.pem");

/// Second test-only server certificate/key (self-signed EC P-256,
/// localhost SAN, serverAuth EKU) used to verify certificate rotation.
pub const TEST_TLS_LEAF2_PEM: &str = include_str!("../fixtures/tls/leaf-2.pem");
pub const TEST_TLS_LEAF2_KEY_PEM: &str = include_str!("../fixtures/tls/leaf-2-key.pem");

/// Trust the local TLS mock's test CA for subsequent HTTPS clients in
/// this test process via the doc-hidden root-store hook. Verification
/// stays enabled; only this test CA is added to the TLS roots.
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
    /// Request target path exactly as sent (still percent-encoded).
    pub raw_path: String,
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

/// `SigV4` expectation for [`MockS3::require_sigv4`]: every request must
/// carry a valid `AWS4-HMAC-SHA256` signature for these credentials
/// and region; missing/tampered signatures get HTTP 403.
#[derive(Clone, Debug)]
pub struct MockSigV4 {
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
    pub session_token: Option<String>,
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
    part_failures: VecDeque<(u32, u16)>,
    bucket_lock: BTreeMap<String, MockBucketLock>,
    retentions: BTreeMap<(String, String), MockRetention>,
    legal_holds: BTreeMap<(String, String), bool>,
    clock_ms: Option<u64>,
    sigv4: Option<MockSigV4>,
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
            part_failures: VecDeque::new(),
            bucket_lock: BTreeMap::new(),
            retentions: BTreeMap::new(),
            legal_holds: BTreeMap::new(),
            clock_ms: None,
            sigv4: None,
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

    /// Require every request to carry a valid `SigV4` signature for
    /// `expectation` (a private bucket); unsigned or tampered requests
    /// get HTTP 403 `SignatureDoesNotMatch`.
    pub fn require_sigv4(&self, expectation: MockSigV4) {
        self.state.lock().expect("mock state").sigv4 = Some(expectation);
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

    /// Return `status` for the next `count` uploads of part `part_number`.
    pub fn fail_part(&self, part_number: u32, status: u16, count: usize) {
        let mut state = self.state.lock().expect("mock state");
        for _ in 0..count {
            state.part_failures.push_back((part_number, status));
        }
    }

    /// Upload ids still in progress (not completed or aborted).
    pub fn upload_ids(&self) -> Vec<String> {
        let state = self.state.lock().expect("mock state");
        state.uploads.keys().cloned().collect()
    }

    /// Completed part numbers recorded for an in-progress upload.
    pub fn upload_part_numbers(&self, upload_id: &str) -> Vec<u32> {
        let state = self.state.lock().expect("mock state");
        state
            .uploads
            .get(upload_id)
            .map(|upload| upload.parts.keys().copied().collect())
            .unwrap_or_default()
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

/// Validate an `AWS4-HMAC-SHA256` header signature against the request
/// as received (path, signed headers, payload hash). Independent of
/// the engine signer: recomputes the canonical request and signing key
/// from scratch using Limnium's own SHA-256/HMAC primitives.
fn verify_sigv4(request: &RecordedRequest, expectation: &MockSigV4) -> Result<(), String> {
    let authorization = request
        .authorization
        .as_deref()
        .ok_or_else(|| "missing Authorization header".to_string())?;
    let fields = authorization
        .strip_prefix("AWS4-HMAC-SHA256 ")
        .ok_or_else(|| "unsupported authorization algorithm".to_string())?;
    let mut credential = None;
    let mut signed_headers = None;
    let mut signature = None;
    for field in fields.split(',') {
        let field = field.trim();
        if let Some(value) = field.strip_prefix("Credential=") {
            credential = Some(value);
        } else if let Some(value) = field.strip_prefix("SignedHeaders=") {
            signed_headers = Some(value);
        } else if let Some(value) = field.strip_prefix("Signature=") {
            signature = Some(value);
        }
    }
    let credential = credential.ok_or_else(|| "missing Credential".to_string())?;
    let signed_headers = signed_headers.ok_or_else(|| "missing SignedHeaders".to_string())?;
    let signature = signature.ok_or_else(|| "missing Signature".to_string())?;
    let scope_parts: Vec<&str> = credential.split('/').collect();
    if scope_parts.len() != 5 {
        return Err("malformed Credential scope".to_string());
    }
    let (access_key, date, region, service, terminator) = (
        scope_parts[0],
        scope_parts[1],
        scope_parts[2],
        scope_parts[3],
        scope_parts[4],
    );
    if access_key != expectation.access_key {
        return Err("unknown access key id".to_string());
    }
    if region != expectation.region {
        return Err(format!(
            "credential scope region {region} does not match {}",
            expectation.region
        ));
    }
    if service != "s3" || terminator != "aws4_request" {
        return Err("credential scope must end with /s3/aws4_request".to_string());
    }
    let amz_date = request
        .header("x-amz-date")
        .ok_or_else(|| "missing x-amz-date header".to_string())?;
    if amz_date.len() != 16
        || !amz_date.is_ascii()
        || !amz_date.ends_with('Z')
        || amz_date.get(..8) != Some(date)
    {
        return Err("x-amz-date does not match the credential date".to_string());
    }
    let payload_hash = request
        .content_sha256
        .clone()
        .ok_or_else(|| "missing x-amz-content-sha256 header".to_string())?;
    let names: Vec<&str> = signed_headers.split(';').collect();
    for required in ["host", "x-amz-content-sha256", "x-amz-date"] {
        if !names.contains(&required) {
            return Err(format!("signed headers must include {required}"));
        }
    }
    if let Some(token) = &expectation.session_token {
        if !names.contains(&"x-amz-security-token") {
            return Err("signed headers must include x-amz-security-token".to_string());
        }
        let actual = request
            .header("x-amz-security-token")
            .ok_or_else(|| "missing x-amz-security-token header".to_string())?;
        if actual != token {
            return Err("x-amz-security-token does not match".to_string());
        }
    }
    let mut canonical_headers = String::new();
    for name in &names {
        let value = request
            .header(name)
            .ok_or_else(|| format!("signed header `{name}` missing from request"))?;
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(&normalize_header_value(value));
        canonical_headers.push('\n');
    }
    let canonical_request = format!(
        "{}\n{}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        request.method.to_ascii_uppercase(),
        request.raw_path
    );
    let scope = format!("{date}/{region}/{service}/{terminator}");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        limnium_core::sigv4::sha256_hex(canonical_request.as_bytes())
    );
    let key = sigv4_signing_key(&expectation.secret_key, date, region);
    let expected = limnium_core::sigv4::hex_lower(&limnium_core::sigv4::hmac_sha256(
        &key,
        string_to_sign.as_bytes(),
    ));
    if expected != signature {
        return Err("signature does not match".to_string());
    }
    Ok(())
}

fn sigv4_signing_key(secret: &str, date: &str, region: &str) -> [u8; 32] {
    let hmac = limnium_core::sigv4::hmac_sha256;
    let k_date = hmac(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hmac(&k_date, region.as_bytes());
    let k_service = hmac(&k_region, b"s3");
    hmac(&k_service, b"aws4_request")
}

fn normalize_header_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut pending_space = false;
    for ch in value.trim().chars() {
        if ch == ' ' || ch == '\t' {
            pending_space = true;
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(ch);
        }
    }
    out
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
    if let Some(expectation) = state.sigv4.clone() {
        if let Err(reason) = verify_sigv4(&request, &expectation) {
            let body = error_xml("SignatureDoesNotMatch", &reason);
            return respond(&mut stream, 403, vec![], &body);
        }
    }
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
        raw_path: path_raw.to_string(),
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
            if let Some(position) = state
                .part_failures
                .iter()
                .position(|(failed_part, _)| *failed_part == part_number)
            {
                let (_, status) = state.part_failures.remove(position).expect("checked");
                return respond(
                    stream,
                    status,
                    vec![],
                    &error_xml(
                        if status == 503 {
                            "SlowDown"
                        } else {
                            "InternalError"
                        },
                        "injected part failure",
                    ),
                );
            }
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
        "GET" if upload_id.is_some() => {
            let id = upload_id.expect("checked");
            let Some(upload) = state.uploads.get(&id) else {
                return respond(
                    stream,
                    404,
                    vec![],
                    &error_xml("NoSuchUpload", "unknown upload id"),
                );
            };
            let mut parts = String::new();
            for (part_number, bytes) in &upload.parts {
                let _ = write!(
                    parts,
                    "<Part><PartNumber>{part_number}</PartNumber>\
                     <ETag>&quot;part-{part_number}-{}&quot;</ETag><Size>{}</Size></Part>",
                    bytes.len(),
                    bytes.len()
                );
            }
            let body = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                 <ListPartsResult><Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId>\
                 <PartNumberMarker>0</PartNumberMarker><IsTruncated>false</IsTruncated>\
                 {parts}</ListPartsResult>",
                xml_escape(&upload.bucket),
                xml_escape(&upload.key),
                xml_escape(&id)
            );
            respond(stream, 200, vec![], body.as_bytes())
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
        "GET" if request.query.iter().any(|(name, _)| name == "uploads") => {
            if !state.buckets.contains(bucket) {
                return respond(
                    stream,
                    404,
                    vec![],
                    &error_xml("NoSuchBucket", "The specified bucket does not exist."),
                );
            }
            let prefix = request.query("prefix").unwrap_or("");
            let mut uploads = String::new();
            for (id, upload) in &state.uploads {
                if upload.bucket != bucket || !upload.key.starts_with(prefix) {
                    continue;
                }
                let _ = write!(
                    uploads,
                    "<Upload><Key>{}</Key><UploadId>{}</UploadId></Upload>",
                    xml_escape(&upload.key),
                    xml_escape(id)
                );
            }
            let body = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                 <ListMultipartUploadsResult><Bucket>{}</Bucket>\
                 <IsTruncated>false</IsTruncated>{uploads}</ListMultipartUploadsResult>",
                xml_escape(bucket)
            );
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
    pub accept: Option<String>,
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
    /// Raw SSE body chunks written with a flush (and optional delay in
    /// milliseconds) between each chunk; `chunked` wraps them in HTTP
    /// chunked framing.
    Sse {
        chunks: Vec<(String, u64)>,
        chunked: bool,
    },
}

struct MockAiState {
    requests: Vec<MockAiRequest>,
    next_reply: MockAiReply,
    reply_queue: VecDeque<MockAiReply>,
}

/// Handle to a running mock chat-completions server. Serves
/// `POST /v1/chat/completions` with a `choices[0].message.content`
/// reply (or queued raw/SSE replies); records every request (method,
/// path, authorization/accept headers, parsed and raw body) so tests
/// can assert the wire shape and that nothing was sent on `--dry-run`.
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
            reply_queue: VecDeque::new(),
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

    /// Queue a JSON reply for the next request (in order; the persistent
    /// `set_*` reply is used once the queue is empty).
    pub fn queue_content(&self, content: &str) {
        self.state
            .lock()
            .expect("mock ai state")
            .reply_queue
            .push_back(MockAiReply::Json {
                content: content.to_string(),
                usage: Some((11, 7, 18)),
            });
    }

    /// Queue a raw HTTP status + body reply for the next request.
    pub fn queue_raw(&self, status: u16, body: &str) {
        self.state
            .lock()
            .expect("mock ai state")
            .reply_queue
            .push_back(MockAiReply::Raw {
                status,
                body: body.to_string(),
            });
    }

    /// Queue an SSE reply for the next request built from payload
    /// events (each becomes `data: <payload>\n\n`). Pass `"[DONE]"` as
    /// an event for the terminal sentinel. Events are written in
    /// chunked framing across separate flushed writes.
    pub fn queue_sse_events(&self, events: &[&str]) {
        let chunks: Vec<(String, u64)> = events
            .iter()
            .map(|event| (format!("data: {event}\n\n"), 0))
            .collect();
        self.state
            .lock()
            .expect("mock ai state")
            .reply_queue
            .push_back(MockAiReply::Sse {
                chunks,
                chunked: true,
            });
    }

    /// Queue a raw SSE reply from body chunks written in order with a
    /// flush (and optional delay in milliseconds) between them.
    pub fn queue_sse_chunks(&self, chunks: &[(&str, u64)], chunked: bool) {
        let chunks: Vec<(String, u64)> = chunks
            .iter()
            .map(|(text, delay)| ((*text).to_string(), *delay))
            .collect();
        self.state
            .lock()
            .expect("mock ai state")
            .reply_queue
            .push_back(MockAiReply::Sse { chunks, chunked });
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
    let mut accept = None;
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
            if name.eq_ignore_ascii_case("accept") {
                accept = Some(value.trim().to_string());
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
            accept,
            body: body_json,
            body_text,
        });
        guard
            .reply_queue
            .pop_front()
            .unwrap_or_else(|| guard.next_reply.clone())
    };
    let stream = reader.get_mut();
    if let MockAiReply::Sse { chunks, chunked } = reply {
        if chunked {
            stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )?;
            stream.flush()?;
            for (text, delay_ms) in chunks {
                if delay_ms > 0 {
                    thread::sleep(Duration::from_millis(delay_ms));
                }
                stream.write_all(format!("{:x}\r\n{}\r\n", text.len(), text).as_bytes())?;
                stream.flush()?;
            }
            stream.write_all(b"0\r\n\r\n")?;
            stream.flush()?;
        } else {
            let total: usize = chunks.iter().map(|(text, _)| text.len()).sum();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(head.as_bytes())?;
            stream.flush()?;
            for (text, delay_ms) in chunks {
                if delay_ms > 0 {
                    thread::sleep(Duration::from_millis(delay_ms));
                }
                stream.write_all(text.as_bytes())?;
                stream.flush()?;
            }
        }
        return Ok(());
    }
    let (status, response_body) = match reply {
        MockAiReply::Json { content, usage } => (200, mock_ai_completion(&content, usage)),
        MockAiReply::Raw { status, body } => (status, body),
        MockAiReply::Sse { .. } => unreachable!("handled above"),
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
    stream.write_all(head.as_bytes())?;
    stream.write_all(response_body.as_bytes())?;
    stream.flush()
}

// ---------------------------------------------------------------------------
// Local mock OAuth2 token/device server + consumer provider backends (#105)
// ---------------------------------------------------------------------------

fn respond_json(
    stream: &mut dyn Write,
    status: u16,
    value: &serde_json::Value,
) -> std::io::Result<()> {
    respond(
        stream,
        status,
        vec![("Content-Type".to_string(), "application/json".to_string())],
        value.to_string().as_bytes(),
    )
}

fn serve_mocked_bytes(
    stream: &mut dyn Write,
    bytes: &[u8],
    range: Option<&str>,
) -> std::io::Result<()> {
    if let Some(range) = range {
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
        return respond(
            stream,
            206,
            vec![(
                "Content-Range".to_string(),
                format!("bytes {start}-{end}/{}", bytes.len()),
            )],
            slice,
        );
    }
    respond(stream, 200, vec![], bytes)
}

trait MockHttpState {
    fn requests_mut(&mut self) -> &mut Vec<RecordedRequest>;
    fn fail_next_mut(&mut self) -> &mut VecDeque<u16>;
    fn token(&self) -> Option<&str>;
    fn auth_exempt(&self, _path: &str) -> bool {
        false
    }
    fn authorization_value(&self, token: &str) -> String {
        format!("Bearer {token}")
    }
}

fn spawn_http_mock<S: MockHttpState + Send + 'static>(
    state: Arc<Mutex<S>>,
    handle: fn(&mut dyn Write, &mut S, &RecordedRequest) -> std::io::Result<()>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock http");
    let addr = listener.local_addr().expect("mock http addr");
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let state = Arc::clone(&state);
            thread::spawn(move || {
                let mut stream = stream;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                let Ok(Some(request)) = read_request(&mut stream) else {
                    return;
                };
                let fail_status;
                let auth_token;
                let exempt;
                {
                    let mut guard = state.lock().expect("mock http state");
                    guard.requests_mut().push(request.clone());
                    fail_status = guard.fail_next_mut().pop_front();
                    auth_token = guard.token().map(str::to_string);
                    exempt = guard.auth_exempt(&request.path);
                }
                if let Some(status) = fail_status {
                    let _ = respond_json(
                        &mut stream,
                        status,
                        &serde_json::json!({"error": "injected failure"}),
                    );
                    return;
                }
                if !exempt {
                    if let Some(token) = auth_token {
                        let expected = {
                            let guard = state.lock().expect("mock http state");
                            guard.authorization_value(&token)
                        };
                        if request.authorization.as_deref() != Some(expected.as_str()) {
                            let _ = respond_json(
                                &mut stream,
                                401,
                                &serde_json::json!({
                                    "error": "invalid_token",
                                    "error_description": "invalid or expired token",
                                }),
                            );
                            return;
                        }
                    }
                }
                let Ok(mut guard) = state.lock() else {
                    return;
                };
                let _ = handle(&mut stream, &mut guard, &request);
            });
        }
    });
    format!("http://{addr}")
}

fn parse_form_pairs(body: &[u8]) -> Vec<(String, String)> {
    String::from_utf8_lossy(body)
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((key, value)) => (percent_decode(key), percent_decode(value)),
            None => (percent_decode(pair), String::new()),
        })
        .collect()
}

fn form_value<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

// ---- Mock OAuth token / device-code server ----

struct MockOAuthState {
    requests: Vec<RecordedRequest>,
    fail_next: VecDeque<u16>,
    device_polls_pending: usize,
    device_interval: u64,
    next_access: u64,
    rotate_refresh: bool,
    auth_code: String,
    last_access: Option<String>,
    last_refresh: Option<String>,
}

impl MockHttpState for MockOAuthState {
    fn requests_mut(&mut self) -> &mut Vec<RecordedRequest> {
        &mut self.requests
    }

    fn fail_next_mut(&mut self) -> &mut VecDeque<u16> {
        &mut self.fail_next
    }

    fn token(&self) -> Option<&str> {
        None
    }
}

/// Handle to a local OAuth token/device-code mock server (std TCP only).
#[derive(Clone)]
pub struct MockOAuth {
    base: String,
    state: Arc<Mutex<MockOAuthState>>,
}

impl MockOAuth {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(MockOAuthState {
            requests: Vec::new(),
            fail_next: VecDeque::new(),
            device_polls_pending: 1,
            device_interval: 0,
            next_access: 0,
            rotate_refresh: false,
            auth_code: "auth-code".to_string(),
            last_access: None,
            last_refresh: None,
        }));
        let base = spawn_http_mock(Arc::clone(&state), handle_oauth);
        Self { base, state }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn token_url(&self) -> String {
        format!("{}/token", self.base)
    }

    pub fn device_url(&self) -> String {
        format!("{}/device/code", self.base)
    }

    pub fn auth_url(&self) -> String {
        format!("{}/authorize", self.base)
    }

    pub fn device_polls_pending(&self, count: usize) {
        self.state.lock().expect("oauth state").device_polls_pending = count;
    }

    pub fn set_rotate_refresh(&self, rotate: bool) {
        self.state.lock().expect("oauth state").rotate_refresh = rotate;
    }

    pub fn fail_next(&self, status: u16, count: usize) {
        let mut state = self.state.lock().expect("oauth state");
        for _ in 0..count {
            state.fail_next.push_back(status);
        }
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.state.lock().expect("oauth state").requests.clone()
    }

    pub fn token_request_count(&self) -> usize {
        self.state
            .lock()
            .expect("oauth state")
            .requests
            .iter()
            .filter(|request| request.path == "/token")
            .count()
    }

    pub fn last_access_token(&self) -> Option<String> {
        self.state.lock().expect("oauth state").last_access.clone()
    }

    pub fn last_refresh_token(&self) -> Option<String> {
        self.state.lock().expect("oauth state").last_refresh.clone()
    }
}

fn handle_oauth(
    stream: &mut dyn Write,
    state: &mut MockOAuthState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    match (request.method.as_str(), request.path.as_str()) {
        ("POST", "/device/code") => {
            let pairs = parse_form_pairs(&request.body);
            if form_value(&pairs, "client_id").is_none_or(str::is_empty) {
                return respond_json(
                    stream,
                    400,
                    &serde_json::json!({"error": "invalid_request", "error_description": "client_id required"}),
                );
            }
            respond_json(
                stream,
                200,
                &serde_json::json!({
                    "device_code": "device-code-1",
                    "user_code": "ABCD-1234",
                    "verification_uri": "http://example.invalid/device",
                    "expires_in": 60,
                    "interval": state.device_interval,
                }),
            )
        }
        ("GET", "/authorize") => respond(
            stream,
            200,
            vec![("Content-Type".to_string(), "text/html".to_string())],
            b"mock authorize",
        ),
        ("POST", "/token") => {
            let pairs = parse_form_pairs(&request.body);
            match form_value(&pairs, "grant_type").unwrap_or("") {
                "refresh_token" => {
                    if form_value(&pairs, "refresh_token").is_none_or(str::is_empty)
                        || form_value(&pairs, "client_id").is_none_or(str::is_empty)
                    {
                        return respond_json(
                            stream,
                            400,
                            &serde_json::json!({"error": "invalid_request", "error_description": "missing refresh_token"}),
                        );
                    }
                    let rotate = state.rotate_refresh;
                    issue_mock_token(state, stream, rotate)
                }
                "urn:ietf:params:oauth:grant-type:device_code" => {
                    if form_value(&pairs, "device_code") != Some("device-code-1") {
                        return respond_json(
                            stream,
                            400,
                            &serde_json::json!({"error": "invalid_grant", "error_description": "bad device code"}),
                        );
                    }
                    if state.device_polls_pending > 0 {
                        state.device_polls_pending -= 1;
                        return respond_json(
                            stream,
                            400,
                            &serde_json::json!({"error": "authorization_pending"}),
                        );
                    }
                    issue_mock_token(state, stream, true)
                }
                "authorization_code" => {
                    let code = form_value(&pairs, "code").unwrap_or("");
                    let verifier = form_value(&pairs, "code_verifier").unwrap_or("");
                    if code != state.auth_code || verifier.is_empty() {
                        return respond_json(
                            stream,
                            400,
                            &serde_json::json!({"error": "invalid_grant", "error_description": "bad authorization code"}),
                        );
                    }
                    issue_mock_token(state, stream, true)
                }
                _ => respond_json(
                    stream,
                    400,
                    &serde_json::json!({"error": "unsupported_grant_type"}),
                ),
            }
        }
        _ => respond_json(stream, 404, &serde_json::json!({"error": "not_found"})),
    }
}

fn issue_mock_token(
    state: &mut MockOAuthState,
    stream: &mut dyn Write,
    with_refresh: bool,
) -> std::io::Result<()> {
    state.next_access += 1;
    let access = format!("access-{}", state.next_access);
    let refresh = with_refresh.then(|| match &state.last_refresh {
        Some(previous) => format!("{previous}-rotated"),
        None => "refresh-1".to_string(),
    });
    state.last_access = Some(access.clone());
    if let Some(refresh) = &refresh {
        state.last_refresh = Some(refresh.clone());
    }
    let mut body = serde_json::json!({
        "access_token": access,
        "expires_in": 3600,
        "token_type": "Bearer",
    });
    if let Some(refresh) = refresh {
        body["refresh_token"] = serde_json::json!(refresh);
    }
    respond_json(stream, 200, &body)
}

// ---- Mock Dropbox API server ----

#[derive(Default)]
struct MockDropboxState {
    folders: BTreeSet<String>,
    objects: BTreeMap<String, Vec<u8>>,
    sessions: BTreeMap<String, Vec<u8>>,
    next_session: u64,
    requests: Vec<RecordedRequest>,
    fail_next: VecDeque<u16>,
    token: Option<String>,
}

impl MockHttpState for MockDropboxState {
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

/// Handle to a local Dropbox API mock server (std TCP only).
#[derive(Clone)]
pub struct MockDropbox {
    base: String,
    state: Arc<Mutex<MockDropboxState>>,
}

impl MockDropbox {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(MockDropboxState::default()));
        let base = spawn_http_mock(Arc::clone(&state), handle_dropbox);
        Self { base, state }
    }

    pub fn endpoint(&self) -> &str {
        &self.base
    }

    pub fn put_object(&self, path: &str, bytes: &[u8]) {
        let mut state = self.state.lock().expect("dropbox state");
        let normalized = dropbox_norm(path);
        dropbox_insert_parents(&mut state.folders, &normalized);
        state.objects.insert(normalized, bytes.to_vec());
    }

    pub fn get_object(&self, path: &str) -> Option<Vec<u8>> {
        self.state
            .lock()
            .expect("dropbox state")
            .objects
            .get(&dropbox_norm(path))
            .cloned()
    }

    pub fn object_paths(&self) -> Vec<String> {
        self.state
            .lock()
            .expect("dropbox state")
            .objects
            .keys()
            .cloned()
            .collect()
    }

    pub fn create_folder(&self, path: &str) {
        let mut state = self.state.lock().expect("dropbox state");
        let normalized = dropbox_norm(path);
        state.folders.insert(normalized);
    }

    pub fn require_token(&self, token: &str) {
        self.state.lock().expect("dropbox state").token = Some(token.to_string());
    }

    pub fn fail_next(&self, status: u16, count: usize) {
        let mut state = self.state.lock().expect("dropbox state");
        for _ in 0..count {
            state.fail_next.push_back(status);
        }
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.state.lock().expect("dropbox state").requests.clone()
    }

    pub fn reset_requests(&self) {
        self.state.lock().expect("dropbox state").requests.clear();
    }
}

fn dropbox_norm(path: &str) -> String {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("/{trimmed}")
    }
}

fn dropbox_parent(path: &str) -> String {
    let normalized = dropbox_norm(path);
    match normalized.rsplit_once('/') {
        Some((parent, _)) => parent.to_string(),
        None => String::new(),
    }
}

fn dropbox_basename(path: &str) -> String {
    dropbox_norm(path)
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string()
}

fn dropbox_insert_parents(folders: &mut BTreeSet<String>, path: &str) {
    let mut parent = dropbox_parent(path);
    while !parent.is_empty() {
        if !folders.insert(parent.clone()) {
            break;
        }
        parent = dropbox_parent(&parent);
    }
}

fn dropbox_folder_exists(state: &MockDropboxState, folder: &str) -> bool {
    folder.is_empty() || state.folders.contains(folder)
}

fn dropbox_arg(request: &RecordedRequest) -> serde_json::Value {
    request
        .header("dropbox-api-arg")
        .and_then(|value| serde_json::from_str(value).ok())
        .unwrap_or(serde_json::Value::Null)
}

fn dropbox_not_found(stream: &mut dyn Write, status: u16) -> std::io::Result<()> {
    respond_json(
        stream,
        status,
        &serde_json::json!({
            "error_summary": "path/not_found/...",
            "error": {".tag": "path"},
        }),
    )
}

fn handle_dropbox(
    stream: &mut dyn Write,
    state: &mut MockDropboxState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    match (request.method.as_str(), request.path.as_str()) {
        ("POST", "/2/files/list_folder") => {
            let body: serde_json::Value =
                serde_json::from_slice(&request.body).unwrap_or(serde_json::Value::Null);
            let folder = dropbox_norm(
                body.get("path")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(""),
            );
            if !dropbox_folder_exists(state, &folder) {
                return dropbox_not_found(stream, 409);
            }
            let mut entries = Vec::new();
            for (path, bytes) in &state.objects {
                if dropbox_parent(path) != folder {
                    continue;
                }
                entries.push(serde_json::json!({
                    ".tag": "file",
                    "name": dropbox_basename(path),
                    "path_display": path,
                    "size": bytes.len(),
                }));
            }
            respond_json(
                stream,
                200,
                &serde_json::json!({"entries": entries, "cursor": "", "has_more": false}),
            )
        }
        ("POST", "/2/files/list_folder/continue") => respond_json(
            stream,
            200,
            &serde_json::json!({"entries": [], "cursor": "", "has_more": false}),
        ),
        ("POST", "/2/files/get_metadata") => {
            let body: serde_json::Value =
                serde_json::from_slice(&request.body).unwrap_or(serde_json::Value::Null);
            let path = dropbox_norm(
                body.get("path")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(""),
            );
            match state.objects.get(&path) {
                Some(bytes) => respond_json(
                    stream,
                    200,
                    &serde_json::json!({".tag": "file", "size": bytes.len(), "name": dropbox_basename(&path)}),
                ),
                None => dropbox_not_found(stream, 409),
            }
        }
        ("POST", "/2/files/delete_v2") => {
            let body: serde_json::Value =
                serde_json::from_slice(&request.body).unwrap_or(serde_json::Value::Null);
            let path = dropbox_norm(
                body.get("path")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(""),
            );
            if state.objects.remove(&path).is_some() {
                respond_json(stream, 200, &serde_json::json!({"metadata": {}}))
            } else {
                dropbox_not_found(stream, 409)
            }
        }
        ("POST", "/2/files/create_folder_v2") => {
            let body: serde_json::Value =
                serde_json::from_slice(&request.body).unwrap_or(serde_json::Value::Null);
            let path = dropbox_norm(
                body.get("path")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(""),
            );
            if path.is_empty() {
                return respond_json(
                    stream,
                    400,
                    &serde_json::json!({"error_summary": "path/malformed_path/..."}),
                );
            }
            if state.folders.contains(&path) {
                return respond_json(
                    stream,
                    409,
                    &serde_json::json!({"error_summary": "path/conflict/folder/..."}),
                );
            }
            state.folders.insert(path);
            respond_json(stream, 200, &serde_json::json!({"metadata": {}}))
        }
        ("POST", "/2/files/upload") => {
            let arg = dropbox_arg(request);
            let path = dropbox_norm(
                arg.get("path")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(""),
            );
            if path.is_empty() {
                return respond_json(
                    stream,
                    400,
                    &serde_json::json!({"error_summary": "path/malformed_path/..."}),
                );
            }
            let parent = dropbox_parent(&path);
            if !dropbox_folder_exists(state, &parent) {
                return dropbox_not_found(stream, 409);
            }
            let size = request.body.len();
            state.objects.insert(path.clone(), request.body.clone());
            respond_json(
                stream,
                200,
                &serde_json::json!({"name": dropbox_basename(&path), "size": size}),
            )
        }
        ("POST", "/2/files/download") => {
            let arg = dropbox_arg(request);
            let path = dropbox_norm(
                arg.get("path")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(""),
            );
            match state.objects.get(&path) {
                Some(bytes) => serve_mocked_bytes(stream, bytes, request.range.as_deref()),
                None => dropbox_not_found(stream, 409),
            }
        }
        ("POST", "/2/files/upload_session/start") => {
            state.next_session += 1;
            let id = format!("session-{}", state.next_session);
            state.sessions.insert(id.clone(), request.body.clone());
            respond_json(stream, 200, &serde_json::json!({"session_id": id}))
        }
        ("POST", "/2/files/upload_session/append_v2") => {
            let arg = dropbox_arg(request);
            let session_id = arg
                .get("cursor")
                .and_then(|cursor| cursor.get("session_id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let offset = arg
                .get("cursor")
                .and_then(|cursor| cursor.get("offset"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let Some(buffer) = state.sessions.get_mut(session_id) else {
                return respond_json(
                    stream,
                    409,
                    &serde_json::json!({"error_summary": "incorrect_offset/..."}),
                );
            };
            if buffer.len() as u64 != offset {
                return respond_json(
                    stream,
                    409,
                    &serde_json::json!({"error_summary": "incorrect_offset/..."}),
                );
            }
            buffer.extend_from_slice(&request.body);
            respond_json(stream, 200, &serde_json::json!({}))
        }
        ("POST", "/2/files/upload_session/finish") => {
            let arg = dropbox_arg(request);
            let session_id = arg
                .get("cursor")
                .and_then(|cursor| cursor.get("session_id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let offset = arg
                .get("cursor")
                .and_then(|cursor| cursor.get("offset"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let path = dropbox_norm(
                arg.get("commit")
                    .and_then(|commit| commit.get("path"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(""),
            );
            let Some(mut buffer) = state.sessions.remove(session_id) else {
                return respond_json(
                    stream,
                    409,
                    &serde_json::json!({"error_summary": "incorrect_offset/..."}),
                );
            };
            if buffer.len() as u64 != offset {
                return respond_json(
                    stream,
                    409,
                    &serde_json::json!({"error_summary": "incorrect_offset/..."}),
                );
            }
            buffer.extend_from_slice(&request.body);
            let parent = dropbox_parent(&path);
            if !dropbox_folder_exists(state, &parent) {
                return dropbox_not_found(stream, 409);
            }
            let size = buffer.len();
            state.objects.insert(path.clone(), buffer);
            respond_json(
                stream,
                200,
                &serde_json::json!({"name": dropbox_basename(&path), "size": size}),
            )
        }
        _ => respond_json(
            stream,
            404,
            &serde_json::json!({"error_summary": "not_found"}),
        ),
    }
}

// ---- Mock Google Drive API server ----

struct MockGdriveFile {
    id: String,
    name: String,
    bytes: Vec<u8>,
}

struct MockGdriveSession {
    file_id: String,
    name: String,
    existing: bool,
}

struct MockGdriveState {
    files: BTreeMap<String, MockGdriveFile>,
    next_id: u64,
    sessions: BTreeMap<String, MockGdriveSession>,
    next_session: u64,
    requests: Vec<RecordedRequest>,
    fail_next: VecDeque<u16>,
    token: Option<String>,
    page_size: Option<usize>,
}

impl MockHttpState for MockGdriveState {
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

/// Handle to a local Google Drive API mock server (std TCP only).
#[derive(Clone)]
pub struct MockGdrive {
    base: String,
    state: Arc<Mutex<MockGdriveState>>,
}

impl MockGdrive {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(MockGdriveState {
            files: BTreeMap::new(),
            next_id: 0,
            sessions: BTreeMap::new(),
            next_session: 0,
            requests: Vec::new(),
            fail_next: VecDeque::new(),
            token: None,
            page_size: None,
        }));
        let base = spawn_http_mock(Arc::clone(&state), handle_gdrive);
        Self { base, state }
    }

    pub fn endpoint(&self) -> &str {
        &self.base
    }

    pub fn drive_base(&self) -> String {
        format!("{}/drive/v3", self.base)
    }

    pub fn upload_base(&self) -> String {
        format!("{}/upload/drive/v3", self.base)
    }

    pub fn put_object(&self, name: &str, bytes: &[u8]) {
        let mut state = self.state.lock().expect("gdrive state");
        let id = gdrive_next_id(&mut state);
        state.files.insert(
            id.clone(),
            MockGdriveFile {
                id,
                name: name.to_string(),
                bytes: bytes.to_vec(),
            },
        );
    }

    pub fn get_object(&self, name: &str) -> Option<Vec<u8>> {
        let state = self.state.lock().expect("gdrive state");
        state
            .files
            .values()
            .filter(|file| file.name == name)
            .min_by(|a, b| a.id.cmp(&b.id))
            .map(|file| file.bytes.clone())
    }

    pub fn object_names(&self) -> Vec<String> {
        let state = self.state.lock().expect("gdrive state");
        let mut names: Vec<String> = state.files.values().map(|file| file.name.clone()).collect();
        names.sort();
        names
    }

    pub fn require_token(&self, token: &str) {
        self.state.lock().expect("gdrive state").token = Some(token.to_string());
    }

    pub fn fail_next(&self, status: u16, count: usize) {
        let mut state = self.state.lock().expect("gdrive state");
        for _ in 0..count {
            state.fail_next.push_back(status);
        }
    }

    pub fn set_page_size(&self, page_size: usize) {
        self.state.lock().expect("gdrive state").page_size = Some(page_size);
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.state.lock().expect("gdrive state").requests.clone()
    }

    pub fn reset_requests(&self) {
        self.state.lock().expect("gdrive state").requests.clear();
    }
}

fn gdrive_next_id(state: &mut MockGdriveState) -> String {
    state.next_id += 1;
    format!("file-{}", state.next_id)
}

fn gdrive_error(stream: &mut dyn Write, status: u16, message: &str) -> std::io::Result<()> {
    respond_json(
        stream,
        status,
        &serde_json::json!({"error": {"code": status, "message": message}}),
    )
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn split_on_marker<'a>(body: &'a [u8], marker: &[u8]) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    let mut start = 0usize;
    while let Some(pos) = find_subslice(&body[start..], marker) {
        let absolute = start + pos;
        out.push(&body[start..absolute]);
        start = absolute + marker.len();
    }
    out.push(&body[start..]);
    out
}

fn strip_part_edges(part: &[u8]) -> &[u8] {
    let part = part.strip_prefix(b"\r\n").unwrap_or(part);
    part.strip_suffix(b"\r\n").unwrap_or(part)
}

fn parse_gdrive_multipart(request: &RecordedRequest) -> Option<(serde_json::Value, Vec<u8>)> {
    let content_type = request.header("content-type")?;
    let boundary = content_type
        .split_once("boundary=")
        .map(|(_, value)| value.trim().trim_matches('"'))?;
    let marker = format!("--{boundary}");
    let parts = split_on_marker(&request.body, marker.as_bytes());
    if parts.len() < 3 {
        return None;
    }
    let json_part = strip_part_edges(parts[1]);
    let json_body = json_part
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| &json_part[pos + 4..])?;
    let metadata: serde_json::Value = serde_json::from_slice(json_body).ok()?;
    let bytes_part = strip_part_edges(parts[2]);
    let bytes_start = bytes_part
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos + 4)?;
    Some((metadata, bytes_part[bytes_start..].to_vec()))
}

/// Extract `name = '...'` from a Drive `q` expression (unescaping `\'`/`\\`).
fn gdrive_query_name(query: &str) -> Option<String> {
    let marker = "name = '";
    let start = query.find(marker)? + marker.len();
    let rest = &query[start..];
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                if let Some(escaped) = chars.next() {
                    out.push(escaped);
                }
            }
            '\'' => return Some(out),
            other => out.push(other),
        }
    }
    None
}

fn handle_gdrive(
    stream: &mut dyn Write,
    state: &mut MockGdriveState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    let path = request.path.as_str();
    if request.method == "GET" && path == "/drive/v3/files" {
        let filter = request.query("q").and_then(gdrive_query_name);
        let mut files: Vec<&MockGdriveFile> = state.files.values().collect();
        files.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        if let Some(name) = &filter {
            files.retain(|file| &file.name == name);
        }
        let total = files.len();
        let start = request
            .query("pageToken")
            .and_then(|token| token.parse::<usize>().ok())
            .unwrap_or(0)
            .min(total);
        let page_size = state.page_size.unwrap_or(1000).max(1);
        let end = start.saturating_add(page_size).min(total);
        let values: Vec<serde_json::Value> = files[start..end]
            .iter()
            .map(|file| {
                serde_json::json!({
                    "id": file.id,
                    "name": file.name,
                    "size": file.bytes.len().to_string(),
                })
            })
            .collect();
        let mut body = serde_json::json!({"files": values});
        if end < total {
            body["nextPageToken"] = serde_json::json!(end.to_string());
        }
        return respond_json(stream, 200, &body);
    }
    if let Some(id) = path
        .strip_prefix("/drive/v3/files/")
        .filter(|id| !id.contains('/'))
    {
        let alt_media = request.query("alt") == Some("media");
        match request.method.as_str() {
            "GET" if alt_media => {
                return match state.files.get(id) {
                    Some(file) => {
                        let bytes = file.bytes.clone();
                        serve_mocked_bytes(stream, &bytes, request.range.as_deref())
                    }
                    None => gdrive_error(stream, 404, "File not found"),
                };
            }
            "GET" => {
                return match state.files.get(id) {
                    Some(file) => respond_json(
                        stream,
                        200,
                        &serde_json::json!({
                            "id": file.id,
                            "name": file.name,
                            "size": file.bytes.len().to_string(),
                        }),
                    ),
                    None => gdrive_error(stream, 404, "File not found"),
                };
            }
            "DELETE" => {
                if state.files.remove(id).is_some() {
                    return respond(stream, 204, vec![], b"");
                }
                return gdrive_error(stream, 404, "File not found");
            }
            _ => {}
        }
    }
    if request.method == "POST" && path == "/upload/drive/v3/files" {
        match request.query("uploadType") {
            Some("multipart") => {
                let Some((metadata, bytes)) = parse_gdrive_multipart(request) else {
                    return gdrive_error(stream, 400, "invalid multipart upload");
                };
                let name = metadata
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let id = gdrive_next_id(state);
                state.files.insert(
                    id.clone(),
                    MockGdriveFile {
                        id: id.clone(),
                        name,
                        bytes,
                    },
                );
                return respond_json(stream, 200, &serde_json::json!({"id": id}));
            }
            Some("resumable") => {
                let metadata: serde_json::Value =
                    serde_json::from_slice(&request.body).unwrap_or(serde_json::Value::Null);
                let name = metadata
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let id = gdrive_next_id(state);
                state.next_session += 1;
                let session = format!("session-{}", state.next_session);
                state.sessions.insert(
                    session.clone(),
                    MockGdriveSession {
                        file_id: id,
                        name,
                        existing: false,
                    },
                );
                return respond(
                    stream,
                    200,
                    vec![("Location".to_string(), format!("/upload_session/{session}"))],
                    b"",
                );
            }
            _ => return gdrive_error(stream, 400, "unsupported uploadType"),
        }
    }
    if request.method == "PATCH" && path.starts_with("/upload/drive/v3/files/") {
        let id = path
            .trim_start_matches("/upload/drive/v3/files/")
            .to_string();
        match request.query("uploadType") {
            Some("media") => {
                let Some(file) = state.files.get_mut(&id) else {
                    return gdrive_error(stream, 404, "File not found");
                };
                file.bytes.clone_from(&request.body);
                return respond_json(stream, 200, &serde_json::json!({}));
            }
            Some("resumable") => {
                let Some(file) = state.files.get(&id) else {
                    return gdrive_error(stream, 404, "File not found");
                };
                let name = file.name.clone();
                state.next_session += 1;
                let session = format!("session-{}", state.next_session);
                state.sessions.insert(
                    session.clone(),
                    MockGdriveSession {
                        file_id: id,
                        name,
                        existing: true,
                    },
                );
                return respond(
                    stream,
                    200,
                    vec![("Location".to_string(), format!("/upload_session/{session}"))],
                    b"",
                );
            }
            _ => return gdrive_error(stream, 400, "unsupported uploadType"),
        }
    }
    if let Some(session_id) = path.strip_prefix("/upload_session/") {
        if request.method == "PUT" {
            let Some(session) = state.sessions.remove(session_id) else {
                return gdrive_error(stream, 404, "Upload session not found");
            };
            if session.existing {
                if let Some(file) = state.files.get_mut(&session.file_id) {
                    file.bytes.clone_from(&request.body);
                } else {
                    return gdrive_error(stream, 404, "File not found");
                }
            } else {
                state.files.insert(
                    session.file_id.clone(),
                    MockGdriveFile {
                        id: session.file_id.clone(),
                        name: session.name,
                        bytes: request.body.clone(),
                    },
                );
            }
            return respond_json(stream, 200, &serde_json::json!({"id": session.file_id}));
        }
    }
    gdrive_error(stream, 404, "Not found")
}

// ---- Mock OneDrive / Microsoft Graph API server ----

struct MockOneDriveState {
    folders: BTreeSet<String>,
    objects: BTreeMap<String, Vec<u8>>,
    requests: Vec<RecordedRequest>,
    fail_next: VecDeque<u16>,
    token: Option<String>,
    page_size: Option<usize>,
    redirect_download: bool,
    root_url: String,
}

impl MockHttpState for MockOneDriveState {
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
        path.starts_with("/download/")
    }
}

/// Handle to a local `OneDrive` / Microsoft Graph API mock server.
#[derive(Clone)]
pub struct MockOneDrive {
    base: String,
    state: Arc<Mutex<MockOneDriveState>>,
}

impl MockOneDrive {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(MockOneDriveState {
            folders: BTreeSet::new(),
            objects: BTreeMap::new(),
            requests: Vec::new(),
            fail_next: VecDeque::new(),
            token: None,
            page_size: None,
            redirect_download: false,
            root_url: String::new(),
        }));
        let base = spawn_http_mock(Arc::clone(&state), handle_onedrive);
        state.lock().expect("onedrive state").root_url = format!("{base}/v1.0");
        Self { base, state }
    }

    pub fn endpoint(&self) -> &str {
        &self.base
    }

    pub fn graph_base(&self) -> String {
        format!("{}/v1.0", self.base)
    }

    pub fn put_object(&self, path: &str, bytes: &[u8]) {
        let mut state = self.state.lock().expect("onedrive state");
        let normalized = onedrive_norm(path);
        onedrive_insert_folders(&mut state.folders, &normalized);
        state.objects.insert(normalized, bytes.to_vec());
    }

    pub fn get_object(&self, path: &str) -> Option<Vec<u8>> {
        self.state
            .lock()
            .expect("onedrive state")
            .objects
            .get(&onedrive_norm(path))
            .cloned()
    }

    pub fn object_paths(&self) -> Vec<String> {
        self.state
            .lock()
            .expect("onedrive state")
            .objects
            .keys()
            .cloned()
            .collect()
    }

    pub fn create_folder(&self, path: &str) {
        let mut state = self.state.lock().expect("onedrive state");
        let normalized = onedrive_norm(path);
        if !normalized.is_empty() {
            state.folders.insert(normalized);
        }
    }

    pub fn require_token(&self, token: &str) {
        self.state.lock().expect("onedrive state").token = Some(token.to_string());
    }

    pub fn fail_next(&self, status: u16, count: usize) {
        let mut state = self.state.lock().expect("onedrive state");
        for _ in 0..count {
            state.fail_next.push_back(status);
        }
    }

    pub fn set_page_size(&self, page_size: usize) {
        self.state.lock().expect("onedrive state").page_size = Some(page_size);
    }

    pub fn set_redirect_download(&self, redirect: bool) {
        self.state.lock().expect("onedrive state").redirect_download = redirect;
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.state.lock().expect("onedrive state").requests.clone()
    }

    pub fn reset_requests(&self) {
        self.state.lock().expect("onedrive state").requests.clear();
    }
}

fn onedrive_norm(path: &str) -> String {
    path.trim_matches('/').to_string()
}

fn onedrive_parent(path: &str) -> String {
    onedrive_norm(path)
        .rsplit_once('/')
        .map(|(parent, _)| parent.to_string())
        .unwrap_or_default()
}

fn onedrive_basename(path: &str) -> String {
    onedrive_norm(path)
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string()
}

fn onedrive_insert_folders(folders: &mut BTreeSet<String>, path: &str) {
    let mut parent = onedrive_parent(path);
    while !parent.is_empty() {
        if !folders.insert(parent.clone()) {
            break;
        }
        parent = onedrive_parent(&parent);
    }
}

enum OneDriveRoute {
    RootChildren,
    Children(String),
    Content(String),
    Item(String),
    Download(String),
}

fn onedrive_route(path: &str) -> Option<OneDriveRoute> {
    if let Some(rest) = path.strip_prefix("/v1.0/me/drive/root") {
        if rest == "/children" {
            return Some(OneDriveRoute::RootChildren);
        }
        if let Some(after) = rest.strip_prefix(":/") {
            if let Some(folder) = after.strip_suffix(":/children") {
                return Some(OneDriveRoute::Children(
                    folder.trim_matches('/').to_string(),
                ));
            }
            if let Some(item) = after.strip_suffix(":/content") {
                return Some(OneDriveRoute::Content(item.trim_matches('/').to_string()));
            }
            let item = after.trim_end_matches(':').trim_matches('/');
            if !item.is_empty() {
                return Some(OneDriveRoute::Item(item.to_string()));
            }
        }
    }
    if let Some(rest) = path.strip_prefix("/download/") {
        return Some(OneDriveRoute::Download(rest.trim_matches('/').to_string()));
    }
    None
}

fn onedrive_error(stream: &mut dyn Write, status: u16, message: &str) -> std::io::Result<()> {
    respond_json(
        stream,
        status,
        &serde_json::json!({"error": {"code": status, "message": message}}),
    )
}

fn handle_onedrive(
    stream: &mut dyn Write,
    state: &mut MockOneDriveState,
    request: &RecordedRequest,
) -> std::io::Result<()> {
    let Some(route) = onedrive_route(&request.path) else {
        return onedrive_error(stream, 404, "Not found");
    };
    match &route {
        OneDriveRoute::RootChildren | OneDriveRoute::Children(_) => {
            let folder = match &route {
                OneDriveRoute::Children(folder) => folder.clone(),
                _ => String::new(),
            };
            if request.method == "GET" {
                if !folder.is_empty() && !state.folders.contains(&folder) {
                    return onedrive_error(stream, 404, "Item not found");
                }
                let mut children: Vec<(String, String, Vec<u8>)> = state
                    .objects
                    .iter()
                    .filter(|(path, _)| onedrive_parent(path) == folder)
                    .map(|(path, bytes)| (onedrive_basename(path), path.clone(), bytes.clone()))
                    .collect();
                children.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                let total = children.len();
                let start = request
                    .query("$skiptoken")
                    .and_then(|token| token.parse::<usize>().ok())
                    .unwrap_or(0)
                    .min(total);
                let page_size = state.page_size.unwrap_or(1000).max(1);
                let end = start.saturating_add(page_size).min(total);
                let values: Vec<serde_json::Value> = children[start..end]
                    .iter()
                    .map(|(name, path, bytes)| {
                        serde_json::json!({
                            "id": path,
                            "name": name,
                            "size": bytes.len(),
                            "file": {},
                        })
                    })
                    .collect();
                let mut body = serde_json::json!({"value": values});
                if end < total {
                    let base_url = if folder.is_empty() {
                        format!("{}/me/drive/root/children", state.root_url)
                    } else {
                        format!(
                            "{}/me/drive/root:/{}:/children",
                            state.root_url,
                            dav_encode_path(&folder)
                        )
                    };
                    body["@odata.nextLink"] =
                        serde_json::json!(format!("{base_url}?$skiptoken={end}"));
                }
                return respond_json(stream, 200, &body);
            }
            if request.method == "POST" {
                let body: serde_json::Value =
                    serde_json::from_slice(&request.body).unwrap_or(serde_json::Value::Null);
                let name = body
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if name.is_empty() {
                    return onedrive_error(stream, 400, "name required");
                }
                let full = if folder.is_empty() {
                    name.to_string()
                } else {
                    format!("{folder}/{name}")
                };
                if state.folders.contains(&full) {
                    return onedrive_error(stream, 409, "Name already exists");
                }
                state.folders.insert(full.clone());
                return respond_json(
                    stream,
                    201,
                    &serde_json::json!({"id": full, "name": name, "folder": {}}),
                );
            }
            onedrive_error(stream, 405, "Method not allowed")
        }
        OneDriveRoute::Content(path) => match request.method.as_str() {
            "GET" => {
                if state.redirect_download {
                    return respond(
                        stream,
                        302,
                        vec![(
                            "Location".to_string(),
                            format!("/download/{}", dav_encode_path(path)),
                        )],
                        b"",
                    );
                }
                match state.objects.get(path) {
                    Some(bytes) => serve_mocked_bytes(stream, bytes, request.range.as_deref()),
                    None => onedrive_error(stream, 404, "Item not found"),
                }
            }
            "PUT" => {
                let parent = onedrive_parent(path);
                if !parent.is_empty() && !state.folders.contains(&parent) {
                    return onedrive_error(stream, 404, "Parent folder not found");
                }
                let size = request.body.len();
                state.objects.insert(path.clone(), request.body.clone());
                respond_json(
                    stream,
                    201,
                    &serde_json::json!({
                        "id": path,
                        "name": onedrive_basename(path),
                        "size": size,
                        "file": {},
                    }),
                )
            }
            _ => onedrive_error(stream, 405, "Method not allowed"),
        },
        OneDriveRoute::Item(path) => match request.method.as_str() {
            "GET" => {
                if let Some(bytes) = state.objects.get(path) {
                    return respond_json(
                        stream,
                        200,
                        &serde_json::json!({
                            "id": path,
                            "name": onedrive_basename(path),
                            "size": bytes.len(),
                            "file": {},
                        }),
                    );
                }
                if state.folders.contains(path) {
                    return respond_json(
                        stream,
                        200,
                        &serde_json::json!({
                            "id": path,
                            "name": onedrive_basename(path),
                            "folder": {},
                        }),
                    );
                }
                onedrive_error(stream, 404, "Item not found")
            }
            "DELETE" => {
                if state.objects.remove(path).is_some() {
                    respond(stream, 204, vec![], b"")
                } else {
                    onedrive_error(stream, 404, "Item not found")
                }
            }
            _ => onedrive_error(stream, 405, "Method not allowed"),
        },
        OneDriveRoute::Download(path) => match state.objects.get(path) {
            Some(bytes) if request.method == "GET" => {
                serve_mocked_bytes(stream, bytes, request.range.as_deref())
            }
            Some(_) => onedrive_error(stream, 405, "Method not allowed"),
            None => onedrive_error(stream, 404, "Item not found"),
        },
    }
}
