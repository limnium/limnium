//! TLS certificate verification is never disabled by `limnium serve`:
//! an HTTPS client that has not installed the test CA must reject the
//! local test certificate. Kept in its own integration-test binary so no
//! other test in the process has installed the test root first.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use limnium_core::cost::PriceBook;
use limnium_core::http::{ClientTlsOptions, HttpClient};
use limnium_core::provider_route::{
    ProviderConfig, ProviderEndpoint, ProviderRouter, ProviderTransport,
};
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

fn write_ca_pem(dir: &Path) -> PathBuf {
    let path = dir.join("ca.pem");
    fs::write(&path, pem_block("CERTIFICATE", common::TEST_TLS_CA_DER)).expect("ca pem");
    path
}

fn write_client_fixtures(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let ca = dir.join("client-ca.pem");
    let cert = dir.join("client.pem");
    let key = dir.join("client-key.pem");
    fs::write(&ca, common::TEST_TLS_CLIENT_CA_PEM).expect("client ca");
    fs::write(&cert, common::TEST_TLS_CLIENT_CERT_PEM).expect("client cert");
    fs::write(&key, common::TEST_TLS_CLIENT_KEY_PEM).expect("client key");
    (ca, cert, key)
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

#[test]
fn custom_ca_file_trusts_private_ca_without_the_os_store() {
    let work = workdir("custom-ca");
    let (cert, key) = write_pem_fixtures(&work.0);
    let config = ServeConfig {
        tls_cert: Some(cert),
        tls_key: Some(key),
        ..ServeConfig::default()
    };
    let vault_dir = work.0.join("vault");
    let mut server = Server::start(&vault_dir, "127.0.0.1:0", config).expect("start TLS server");
    let url = server.url();

    // The test CA is not in the OS trust store in this binary; trusting
    // it through `ca_file` makes the private-CA server verify.
    let ca_pem = write_ca_pem(&work.0);
    let tls = ClientTlsOptions {
        ca_file: Some(ca_pem),
        ..ClientTlsOptions::default()
    };
    let client =
        HttpClient::new_with_tls(&url, None, &tls).expect("client with custom CA trust anchor");
    assert_eq!(
        client.get("/health").expect("health with custom CA").status,
        200,
        "custom CA file verifies the private-CA server"
    );

    // A different CA file does not trust the server certificate.
    let wrong_ca = work.0.join("wrong-ca.pem");
    fs::write(&wrong_ca, common::TEST_TLS_CLIENT_CA_PEM).expect("wrong ca");
    let wrong_tls = ClientTlsOptions {
        ca_file: Some(wrong_ca),
        ..ClientTlsOptions::default()
    };
    let wrong = HttpClient::new_with_tls(&url, None, &wrong_tls).expect("wrong-CA client");
    let error = wrong
        .get("/health")
        .expect_err("wrong custom CA must still reject the server");
    let message = error.to_string();
    assert!(
        message.contains("TLS handshake")
            || message.contains("certificate")
            || message.contains("Certificate"),
        "expected a TLS verification error, got: {message}"
    );

    let missing = ClientTlsOptions {
        ca_file: Some(work.0.join("missing-ca.pem")),
        ..ClientTlsOptions::default()
    };
    let error = HttpClient::new_with_tls(&url, None, &missing)
        .expect_err("missing CA file rejected")
        .to_string();
    assert!(
        error.contains("cannot read TLS CA file"),
        "missing CA error: {error}"
    );
    server.stop();
}

#[test]
#[allow(clippy::too_many_lines)]
fn provider_http_custom_ca_and_client_auth_work_without_os_store() {
    let work = workdir("provider-mtls");
    let (cert, key) = write_pem_fixtures(&work.0);
    let (client_ca, client_cert, client_key) = write_client_fixtures(&work.0);
    let ca_pem = write_ca_pem(&work.0);
    let other_key = work.0.join("client-2-key.pem");
    fs::write(&other_key, common::TEST_TLS_CLIENT2_KEY_PEM).expect("other key");

    let mut serve_config = ServeConfig {
        tls_cert: Some(cert),
        tls_key: Some(key),
        tls_client_ca: Some(client_ca),
        require_client_cert: true,
        ..ServeConfig::default()
    };
    serve_config.hosts.clear();
    let serve_vault = work.0.join("serve-vault");
    let mut server =
        Server::start(&serve_vault, "127.0.0.1:0", serve_config).expect("start mTLS server");
    let url = server.url();
    assert!(url.starts_with("https://"), "{url}");

    let http_endpoint = |ca_file: Option<PathBuf>,
                         cert: Option<PathBuf>,
                         key: Option<PathBuf>,
                         base: String| ProviderEndpoint {
        id: "r2".to_string(),
        transport: ProviderTransport::Http {
            base_url: base,
            ca_file,
            client_cert: cert,
            client_key: key,
        },
        latency_ms: 0,
        storage_class: None,
    };
    let config = ProviderConfig {
        providers: vec![http_endpoint(
            Some(ca_pem.clone()),
            Some(client_cert.clone()),
            Some(client_key.clone()),
            url.clone(),
        )],
        allow_archive: false,
        limits: limnium_core::RateLimitConfig::default(),
    };
    config
        .validate()
        .expect("HTTP provider TLS config validates");
    let encoded = serde_json::to_string(&config).expect("serialize provider config");
    assert!(
        encoded.contains("ca_file")
            && encoded.contains("client_cert")
            && encoded.contains("client_key"),
        "TLS option fields serialized: {encoded}"
    );
    let decoded: ProviderConfig = serde_json::from_str(&encoded).expect("parse provider config");
    assert_eq!(decoded, config, "provider config TLS options roundtrip");

    let vault_dir = work.0.join("provider-vault");
    fs::create_dir_all(&vault_dir).expect("provider vault");
    let book = PriceBook::default_2026();
    let router = ProviderRouter::from_config(&vault_dir, &config, &book).expect("router");
    let fetched = router
        .fetch(&["provider:r2/health".to_string()], None, None, false)
        .expect("mTLS HTTP provider fetch")
        .expect("route");
    assert_eq!(fetched.provider, "r2");
    assert!(
        String::from_utf8_lossy(&fetched.bytes).contains("limnium-serve"),
        "fetched /health body: {}",
        String::from_utf8_lossy(&fetched.bytes)
    );

    // Trusting the CA but presenting no client certificate fails the
    // mTLS handshake.
    let no_identity = ProviderConfig {
        providers: vec![http_endpoint(Some(ca_pem.clone()), None, None, url.clone())],
        ..ProviderConfig::default()
    };
    no_identity.validate().expect("CA-only config validates");
    let router = ProviderRouter::from_config(&vault_dir, &no_identity, &book).expect("router");
    assert!(
        router
            .fetch(&["provider:r2/health".to_string()], None, None, false)
            .is_err(),
        "provider HTTP read without client certificate must fail"
    );

    // Pairing, file, key-match, and scheme validation.
    let unpaired = ProviderConfig {
        providers: vec![http_endpoint(
            Some(ca_pem.clone()),
            Some(client_cert.clone()),
            None,
            url.clone(),
        )],
        ..ProviderConfig::default()
    };
    let error = unpaired
        .validate()
        .expect_err("unpaired client cert rejected")
        .to_string();
    assert!(
        error.contains("must be set together"),
        "pairing error: {error}"
    );
    let missing_ca = ProviderConfig {
        providers: vec![http_endpoint(
            Some(work.0.join("missing-ca.pem")),
            Some(client_cert.clone()),
            Some(client_key.clone()),
            url.clone(),
        )],
        ..ProviderConfig::default()
    };
    let error = missing_ca
        .validate()
        .expect_err("missing CA file rejected")
        .to_string();
    assert!(
        error.contains("cannot read TLS CA file"),
        "missing CA error: {error}"
    );
    let mismatched = ProviderConfig {
        providers: vec![http_endpoint(
            Some(ca_pem.clone()),
            Some(client_cert),
            Some(other_key),
            url.clone(),
        )],
        ..ProviderConfig::default()
    };
    let error = mismatched
        .validate()
        .expect_err("mismatched client key rejected")
        .to_string();
    assert!(
        error.contains("does not match the certificate"),
        "mismatched key error: {error}"
    );
    let plain_http = ProviderConfig {
        providers: vec![http_endpoint(
            Some(ca_pem),
            None,
            None,
            "http://127.0.0.1:1/slabs".to_string(),
        )],
        ..ProviderConfig::default()
    };
    let error = plain_http
        .validate()
        .expect_err("http base URL with TLS options rejected")
        .to_string();
    assert!(
        error.contains("require an https:// base_url"),
        "http TLS error: {error}"
    );

    server.stop();
}
