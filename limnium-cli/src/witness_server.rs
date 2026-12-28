//! `limnium-witness`: append-only transparency witness server (#216).
//!
//! Wraps [`limnium_core::witness::WitnessLog`] behind a small pure-Rust
//! HTTP/1.1 JSON API — no new dependencies, no async runtime:
//!
//! * `POST /submit` with `{"anchor_digest": "<64 hex>"}` → signed
//!   [`limnium_core::witness::WitnessReceipt`] (leaf index, signed tree
//!   head, inclusion proof);
//! * `GET /sth` → the current signed tree head;
//! * `GET /consistency?first=N&second=M` → RFC 6962 consistency proof;
//! * `GET /` and `GET /info` → [`limnium_core::witness::WitnessInfo`].
//!
//! Everything else is refused (`404`/`405`), bodies are capped, and the
//! log only ever appends. Bind to loopback and terminate TLS in front
//! (or restrict the listener to a private network) when deploying it
//! remotely.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use limnium_core::witness::{WitnessLog, WITNESS_VERSION};
use serde_json::{json, Value};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const ACCEPT_POLL: Duration = Duration::from_millis(20);
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// A running witness HTTP server.
pub struct WitnessServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl WitnessServer {
    /// Open (or create) the witness data directory at `dir` and serve
    /// it on `bind` in a background thread.
    ///
    /// # Errors
    ///
    /// Returns an error string when the witness directory cannot be
    /// opened or the listener cannot bind.
    pub fn start(dir: &Path, bind: &str) -> Result<Self, String> {
        let log = WitnessLog::open(dir).map_err(|error| error.to_string())?;
        let listener =
            TcpListener::bind(bind).map_err(|error| format!("cannot bind {bind}: {error}"))?;
        let addr = listener
            .local_addr()
            .map_err(|error| format!("local address: {error}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|error| format!("non-blocking listener: {error}"))?;
        let shared = Arc::new(Mutex::new(log));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("limnium-witness".to_string())
            .spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = handle_connection(stream, &shared);
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(ACCEPT_POLL);
                        }
                        Err(_) => thread::sleep(Duration::from_millis(100)),
                    }
                }
            })
            .map_err(|error| format!("spawn witness thread: {error}"))?;
        Ok(Self {
            addr,
            stop,
            handle: Some(handle),
        })
    }

    /// The bound socket address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Base URL of the server (`http://<addr>`).
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Stop the accept loop and wait for the thread.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for WitnessServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Serve `dir` on `bind` in the foreground until the process is
/// terminated.
///
/// # Errors
///
/// Returns an error string when the server cannot start.
pub fn serve_blocking(dir: &Path, bind: &str) -> Result<(), String> {
    let server = WitnessServer::start(dir, bind)?;
    eprintln!(
        "limnium-witness v{} listening on {} (data {})",
        env!("CARGO_PKG_VERSION"),
        server.url(),
        dir.display()
    );
    loop {
        thread::park();
    }
}

fn handle_connection(stream: TcpStream, shared: &Arc<Mutex<WitnessLog>>) -> std::io::Result<()> {
    // On macOS a socket accepted from a non-blocking listener inherits
    // non-blocking mode: force blocking before reading the request.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let mut reader = BufReader::new(stream);
    let (method, target, headers) = match read_request_head(&mut reader) {
        Ok(Some(head)) => head,
        Ok(None) => return Ok(()),
        Err(error) => {
            return write_json(
                reader.get_mut(),
                400,
                &json!({ "error": error.to_string() }),
            );
        }
    };
    let content_length = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > MAX_BODY_BYTES {
        return write_json(
            reader.get_mut(),
            413,
            &json!({ "error": format!("request body exceeds {MAX_BODY_BYTES} bytes") }),
        );
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }
    let (status, value) = route(shared, &method, &target, &body);
    write_json(reader.get_mut(), status, &value)
}

type RequestHead = (String, String, Vec<(String, String)>);

fn read_request_head<R: BufRead>(reader: &mut R) -> std::io::Result<Option<RequestHead>> {
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let mut consumed = line.len();
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    if method.is_empty() || target.is_empty() {
        return Err(std::io::Error::other("malformed request line"));
    }
    let mut headers = Vec::new();
    loop {
        line.clear();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            break;
        }
        consumed += read;
        if consumed > MAX_HEADER_BYTES {
            // Drain is not needed: the caller answers and closes.
            return Err(std::io::Error::other("request headers too large"));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    Ok(Some((method, target, headers)))
}

fn write_json(stream: &mut TcpStream, status: u16, value: &Value) -> std::io::Result<()> {
    let body =
        serde_json::to_string(value).unwrap_or_else(|_| "{\"error\":\"internal\"}".to_string());
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

fn route(shared: &Arc<Mutex<WitnessLog>>, method: &str, target: &str, body: &[u8]) -> (u16, Value) {
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    };
    match (method, path) {
        ("GET", "/" | "/info") => with_log(shared, |log| {
            log.info()
                .map(|info| serde_json::to_value(info).unwrap_or(Value::Null))
        }),
        ("GET", "/sth") => with_log(shared, |log| {
            log.signed_tree_head(limnium_core::now_ms())
                .map(|sth| serde_json::to_value(sth).unwrap_or(Value::Null))
        }),
        ("GET", "/consistency") => {
            let Some(first) = query_param(query, "first").and_then(|v| v.parse::<u64>().ok())
            else {
                return (
                    400,
                    json!({ "error": "GET /consistency requires ?first=N&second=M" }),
                );
            };
            let Some(second) = query_param(query, "second").and_then(|v| v.parse::<u64>().ok())
            else {
                return (
                    400,
                    json!({ "error": "GET /consistency requires ?first=N&second=M" }),
                );
            };
            with_log(shared, |log| {
                log.consistency(first, second)
                    .map(|proof| serde_json::to_value(proof).unwrap_or(Value::Null))
            })
        }
        ("POST", "/submit") => {
            let parsed: Value = match serde_json::from_slice(body) {
                Ok(value) => value,
                Err(error) => {
                    return (
                        400,
                        json!({ "error": format!("invalid JSON body: {error}") }),
                    );
                }
            };
            let Some(digest) = parsed.get("anchor_digest").and_then(Value::as_str) else {
                return (
                    400,
                    json!({ "error": "POST /submit requires {\"anchor_digest\": \"<hex>\"}" }),
                );
            };
            let digest = digest.to_string();
            let Ok(mut log) = shared.lock() else {
                return (500, json!({ "error": "witness state poisoned" }));
            };
            match log.append(&digest, limnium_core::now_ms()) {
                Ok(receipt) => (200, serde_json::to_value(receipt).unwrap_or(Value::Null)),
                Err(error) => (400, json!({ "error": error.to_string() })),
            }
        }
        (_, "/" | "/info" | "/sth" | "/consistency" | "/submit") => (
            405,
            json!({ "error": format!("method {method} not allowed on {path}") }),
        ),
        _ => (404, json!({ "error": format!("unknown endpoint {path}") })),
    }
}

fn with_log(
    shared: &Arc<Mutex<WitnessLog>>,
    f: impl FnOnce(&WitnessLog) -> limnium_core::Result<Value>,
) -> (u16, Value) {
    let Ok(log) = shared.lock() else {
        return (500, json!({ "error": "witness state poisoned" }));
    };
    match f(&log) {
        Ok(value) => (200, value),
        Err(error) => (400, json!({ "error": error.to_string() })),
    }
}

fn query_param(query: Option<&str>, key: &str) -> Option<String> {
    query?
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(name, _)| *name == key)
        .map(|(_, value)| value.to_string())
}

/// Protocol version reported from the binary as a sanity constant.
#[must_use]
pub const fn protocol_version() -> u32 {
    WITNESS_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;
    use limnium_core::http::HttpClient;
    use limnium_core::witness::{verify_consistency, verify_receipt, verify_tree_head};

    fn temp_dir(name: &str) -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-witness-server-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn in_process_witness_serves_submit_sth_and_consistency() {
        let dir = temp_dir("http");
        let mut server = WitnessServer::start(&dir, "127.0.0.1:0").expect("start");
        let base = server.url();
        let client = HttpClient::new(&base, None).expect("client");

        let info_resp = client.get("/info").expect("info");
        assert_eq!(info_resp.status, 200);
        let info: Value = serde_json::from_slice(&info_resp.body).expect("info json");
        assert_eq!(info["name"], "limnium-witness");
        assert_eq!(info["tree_size"], 0);

        let digest_a = "ab".repeat(32);
        let submit = client
            .post_json(
                "/submit",
                &serde_json::to_vec(&json!({ "anchor_digest": digest_a })).expect("body"),
            )
            .expect("submit");
        assert_eq!(submit.status, 200);
        let receipt: limnium_core::witness::WitnessReceipt =
            serde_json::from_slice(&submit.body).expect("receipt json");
        assert_eq!(receipt.leaf_index, 0);
        assert_eq!(receipt.tree_size, 1);
        let signer = verify_receipt(&receipt).expect("receipt verifies");
        assert_eq!(
            vaultkeys_hex(&signer),
            info["public_key"].as_str().expect("public key")
        );

        // Duplicate submission dedups to the same leaf.
        let again = client
            .post_json(
                "/submit",
                &serde_json::to_vec(&json!({ "anchor_digest": digest_a })).expect("body"),
            )
            .expect("submit again");
        let again_receipt: limnium_core::witness::WitnessReceipt =
            serde_json::from_slice(&again.body).expect("receipt json");
        assert_eq!(again_receipt.leaf_index, 0);
        assert_eq!(again_receipt.tree_size, 1);

        let digest_b = "cd".repeat(32);
        let submit_b = client
            .post_json(
                "/submit",
                &serde_json::to_vec(&json!({ "anchor_digest": digest_b })).expect("body"),
            )
            .expect("submit b");
        let receipt_b: limnium_core::witness::WitnessReceipt =
            serde_json::from_slice(&submit_b.body).expect("receipt b");
        assert_eq!(receipt_b.leaf_index, 1);
        assert_eq!(receipt_b.tree_size, 2);

        let sth_resp = client.get("/sth").expect("sth");
        let sth: limnium_core::witness::SignedTreeHead =
            serde_json::from_slice(&sth_resp.body).expect("sth json");
        assert_eq!(sth.tree_size, 2);
        assert_eq!(verify_tree_head(&sth).expect("sth verifies"), signer);

        let proof_resp = client.get("/consistency?first=1&second=2").expect("proof");
        assert_eq!(proof_resp.status, 200);
        let proof: limnium_core::witness::ConsistencyProof =
            serde_json::from_slice(&proof_resp.body).expect("proof json");
        let first_root = limnium_core::witness::leaf_hash(
            &limnium_core::vaultkeys::hex_decode(&"ab".repeat(32)).expect("hex"),
        );
        let second_root = limnium_core::witness::merkle_root(&[
            first_root,
            limnium_core::witness::leaf_hash(
                &limnium_core::vaultkeys::hex_decode(&"cd".repeat(32)).expect("hex"),
            ),
        ]);
        let hashes: Vec<[u8; 32]> = proof
            .proof
            .iter()
            .map(|item| {
                let bytes = limnium_core::vaultkeys::hex_decode(item).expect("hex");
                let mut out = [0u8; 32];
                out.copy_from_slice(&bytes);
                out
            })
            .collect();
        assert!(verify_consistency(1, 2, &first_root, &second_root, &hashes));

        // Bad requests are refused, not executed.
        let bad = client
            .post_json("/submit", b"not json")
            .expect("bad submit");
        assert_eq!(bad.status, 400);
        let missing = client.post_json("/submit", b"{}").expect("missing digest");
        assert_eq!(missing.status, 400);
        let wrong_method = client.get("/submit").expect("wrong method");
        assert_eq!(wrong_method.status, 405);
        let unknown = client.get("/nope").expect("unknown");
        assert_eq!(unknown.status, 404);
        let bad_proof = client
            .get("/consistency?first=2&second=1")
            .expect("bad proof");
        assert_eq!(bad_proof.status, 400);

        server.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn vaultkeys_hex(hash: &[u8; 32]) -> String {
        limnium_core::vaultkeys::hex_encode(hash)
    }
}
