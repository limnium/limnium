//! TLS certificate verification is never disabled by `limnium serve`:
//! an HTTPS client that has not installed the test CA must reject the
//! local test certificate. Kept in its own integration-test binary so no
//! other test in the process has installed the test root first.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use limnium_core::http::HttpClient;
use limnium_core::serve::{ServeConfig, Server};

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn workdir(name: &str) -> TempDir {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-serve-tls-untrusted-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    TempDir(dir)
}

fn pem_block(label: &str, der: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ascii"));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

fn write_pem_fixtures(dir: &Path) -> (PathBuf, PathBuf) {
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    fs::write(
        &cert_path,
        pem_block("CERTIFICATE", common::TEST_TLS_LEAF_DER),
    )
    .expect("cert pem");
    fs::write(
        &key_path,
        pem_block("PRIVATE KEY", common::TEST_TLS_LEAF_KEY_DER),
    )
    .expect("key pem");
    (cert_path, key_path)
}

#[test]
fn tls_serve_certificate_is_rejected_without_the_test_root() {
    let work = workdir("verification");
    let (cert, key) = write_pem_fixtures(&work.0);
    let config = ServeConfig {
        tls_cert: Some(cert),
        tls_key: Some(key),
        ..ServeConfig::default()
    };
    let vault_dir = work.0.join("vault");
    let mut server = Server::start(&vault_dir, "127.0.0.1:0", config).expect("start TLS server");
    let url = server.url();
    assert!(url.starts_with("https://"), "{url}");

    // This test binary never calls `install_test_root_certificate`, so
    // the self-signed test CA is not trusted by the OS store.
    match HttpClient::new(&url, None) {
        Ok(client) => {
            let error = client
                .get("/health")
                .expect_err("untrusted certificate must be refused");
            let message = error.to_string();
            assert!(
                message.contains("TLS handshake")
                    || message.contains("certificate")
                    || message.contains("Certificate"),
                "expected a TLS verification error, got: {message}"
            );
        }
        Err(error) => {
            // A host with an empty/unusable OS trust store fails closed
            // before the handshake too; either way verification is not
            // bypassed.
            let message = error.to_string();
            assert!(
                message.contains("native TLS root")
                    || message.contains("certificate")
                    || message.contains("TLS"),
                "expected a TLS trust-store error, got: {message}"
            );
        }
    }
    server.stop();
}
