//! HTTPS webhook delivery over the in-process pure-Rust TLS client.
//!
//! Uses the shared local TLS mock certificate fixtures (`tests/common`)
//! and the doc-hidden test root anchor hook; certificate verification
//! stays enabled.

mod common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use limnium_core::notify::{
    validate_webhook_url, webhook_body, AlertEvent, AlertKind, HttpWebhookTransport,
    WebhookTransport,
};
use serde_json::Value;

fn test_tls_server_config() -> Arc<rustls::ServerConfig> {
    let provider = rustls_rustcrypto::provider();
    let cert = rustls::pki_types::CertificateDer::from(common::TEST_TLS_LEAF_DER.to_vec());
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        common::TEST_TLS_LEAF_KEY_DER.to_vec(),
    ));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("test TLS protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("test TLS server config");
    Arc::new(config)
}

#[test]
fn https_webhook_delivers_json_over_verified_tls() {
    common::trust_test_tls_ca();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS mock");
    let port = listener.local_addr().expect("addr").port();
    let captured = Arc::new(Mutex::new(String::new()));
    let sink = Arc::clone(&captured);
    let server_config = test_tls_server_config();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .expect("read timeout");
        stream
            .set_write_timeout(Some(std::time::Duration::from_secs(10)))
            .expect("write timeout");
        let conn = rustls::ServerConnection::new(server_config).expect("server conn");
        let mut tls = rustls::StreamOwned::new(conn, stream);
        let mut data = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = tls.read(&mut buf).expect("read");
            if n == 0 {
                break;
            }
            data.extend_from_slice(&buf[..n]);
            if let Ok(text) = String::from_utf8(data.clone()) {
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len = head
                        .lines()
                        .find_map(|line| {
                            line.strip_prefix("Content-Length: ")
                                .and_then(|value| value.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if body.len() >= len {
                        break;
                    }
                }
            }
        }
        *sink.lock().expect("lock") = String::from_utf8_lossy(&data).to_string();
        tls.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .expect("write response");
        tls.flush().expect("flush");
        tls.conn.send_close_notify();
        while tls.conn.wants_write() {
            if tls.conn.write_tls(&mut tls.sock).is_err() {
                break;
            }
        }
        let _ = tls.sock.flush();
    });

    let url = format!("https://127.0.0.1:{port}/hook/path?token=SECRET");
    validate_webhook_url(&url).expect("https webhook URL is valid");
    let record = AlertEvent::new(AlertKind::Test, "hello tls webhook").to_record(11);
    let status = HttpWebhookTransport
        .post_json(&url, &webhook_body(&record))
        .expect("deliver over https");
    assert_eq!(status, 204);
    server.join().expect("server thread");

    let request = captured.lock().expect("lock").clone();
    let lower = request.to_ascii_lowercase();
    assert!(
        lower.starts_with("post /hook/path?token=secret http/1.1"),
        "{request}"
    );
    assert!(
        lower.contains("host: 127.0.0.1:"),
        "host header carries the explicit port: {request}"
    );
    assert!(
        lower.contains("content-type: application/json"),
        "{request}"
    );
    let (_, body) = request.split_once("\r\n\r\n").expect("body split");
    let payload: Value = serde_json::from_str(body).expect("json body");
    assert_eq!(payload["event"], "test");
    assert_eq!(payload["message"], "hello tls webhook");
}
