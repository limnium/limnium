//! CLI smoke tests for `limnium serve --tls-cert/--tls-key` (in-process
//! HTTPS) and the `serve.json` TLS fields. Uses the static test-only
//! localhost TLS fixtures; both servers bind `127.0.0.1:0`.

use std::io::{BufRead, BufReader, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use limnium_core::http::{install_test_root_certificate, HttpClient};
use limnium_core::serve::ServeConfig;

const TEST_TLS_CA_DER: &[u8] = include_bytes!("../../limnium-core/tests/fixtures/tls/ca.der");
const TEST_TLS_LEAF_DER: &[u8] = include_bytes!("../../limnium-core/tests/fixtures/tls/leaf.der");
const TEST_TLS_LEAF_KEY_DER: &[u8] =
    include_bytes!("../../limnium-core/tests/fixtures/tls/leaf-key.der");

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn workdir(name: &str) -> TempDir {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-serve-tls-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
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
    let cert = format!(
        "{}{}",
        pem_block("CERTIFICATE", TEST_TLS_LEAF_DER),
        pem_block("CERTIFICATE", TEST_TLS_CA_DER)
    );
    let key = pem_block("PRIVATE KEY", TEST_TLS_LEAF_KEY_DER);
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert).expect("write cert");
    std::fs::write(&key_path, key).expect("write key");
    (cert_path, key_path)
}

struct ServerProc {
    child: Child,
    url: String,
    tls: bool,
}

impl Drop for ServerProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_serve(vault: &Path, extra: &[&str]) -> ServerProc {
    std::fs::create_dir_all(vault).expect("serve vault dir");
    let mut child = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .arg("--json")
        .arg("--vault")
        .arg(vault)
        .arg("serve")
        .args(["--bind", "127.0.0.1:0"])
        .args(extra)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn limnium serve");
    let stdout = child.stdout.take().expect("serve stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read serve line");
    if n == 0 {
        let mut err = String::new();
        if let Some(mut stderr) = child.stderr.take() {
            let _ = stderr.read_to_string(&mut err);
        }
        panic!("limnium serve exited before listening: {err}");
    }
    let value: serde_json::Value = serde_json::from_str(line.trim()).expect("serve json line");
    let url = value["url"].as_str().expect("url field").to_string();
    let tls = value["tls"].as_bool().expect("tls field");
    ServerProc { child, url, tls }
}

#[test]
fn cli_serve_tls_flags_start_an_https_endpoint() {
    install_test_root_certificate(TEST_TLS_CA_DER).expect("install test root CA");
    let work = workdir("flags");
    let (cert, key) = write_pem_fixtures(&work.0);
    let vault = work.0.join("vault");
    let server = start_serve(
        &vault,
        &[
            "--token",
            "laptop=tok-laptop",
            "--tls-cert",
            cert.to_str().expect("cert path"),
            "--tls-key",
            key.to_str().expect("key path"),
        ],
    );
    assert!(server.tls, "serve JSON reports tls: true");
    assert!(
        server.url.starts_with("https://"),
        "TLS serve URL must be https://: {}",
        server.url
    );

    let anon = HttpClient::new(&server.url, None).expect("anonymous HTTPS client");
    assert_eq!(anon.get("/health").expect("HTTPS health").status, 200);
    assert_eq!(
        anon.get("/catalog")
            .expect("HTTPS catalog without token")
            .status,
        401
    );
    let client =
        HttpClient::new(&server.url, Some("tok-laptop".to_string())).expect("HTTPS client");
    let catalog = client.get("/catalog").expect("HTTPS catalog");
    assert_eq!(catalog.status, 200);
    let body: serde_json::Value = serde_json::from_slice(&catalog.body).expect("catalog JSON");
    assert_eq!(body["manifests"].as_array().map(Vec::len), Some(0));
}

#[test]
fn cli_serve_loads_tls_paths_from_serve_json() {
    install_test_root_certificate(TEST_TLS_CA_DER).expect("install test root CA");
    let work = workdir("config");
    let (cert, key) = write_pem_fixtures(&work.0);
    let vault = work.0.join("vault");
    std::fs::create_dir_all(&vault).expect("vault dir");
    let mut config = ServeConfig {
        tls_cert: Some(cert),
        tls_key: Some(key),
        ..ServeConfig::default()
    };
    config.hosts.insert(
        "laptop".to_string(),
        limnium_core::serve::HostConfig {
            token: "tok-laptop".to_string(),
            quota_bytes: None,
        },
    );
    config.save(&vault).expect("save serve.json");

    let server = start_serve(&vault, &[]);
    assert!(server.tls, "serve JSON reports tls: true from config");
    assert!(server.url.starts_with("https://"), "{}", server.url);
    let client =
        HttpClient::new(&server.url, Some("tok-laptop".to_string())).expect("HTTPS client");
    assert_eq!(client.get("/health").expect("HTTPS health").status, 200);
    assert_eq!(client.get("/catalog").expect("HTTPS catalog").status, 200);
}

#[test]
fn cli_serve_rejects_incomplete_or_invalid_tls_configuration() {
    let work = workdir("errors");
    let (cert, key) = write_pem_fixtures(&work.0);
    let vault = work.0.join("vault");
    std::fs::create_dir_all(&vault).expect("vault dir");

    // Cert without key: exit non-zero with a clear error naming --tls-key.
    let output = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .arg("--vault")
        .arg(&vault)
        .args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--token",
            "laptop=tok-laptop",
        ])
        .args(["--tls-cert", cert.to_str().expect("cert path")])
        .output()
        .expect("run serve with cert only");
    assert!(
        !output.status.success(),
        "cert without key must fail: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--tls-key") || stderr.contains("tls_key"),
        "expected clear missing-key error, got: {stderr}"
    );

    // Invalid private key contents (the public certificate file passed as
    // the key): exit non-zero naming the key file problem.
    let output = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .arg("--vault")
        .arg(&vault)
        .args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--token",
            "laptop=tok-laptop",
        ])
        .args(["--tls-cert", cert.to_str().expect("cert path")])
        .args(["--tls-key", cert.to_str().expect("cert path")])
        .output()
        .expect("run serve with invalid key");
    assert!(!output.status.success(), "invalid key must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("no private key PEM block found"),
        "expected clear invalid-key error, got: {stderr}"
    );

    // Key without cert also fails before binding.
    let output = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .arg("--vault")
        .arg(&vault)
        .args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--token",
            "laptop=tok-laptop",
        ])
        .args(["--tls-key", key.to_str().expect("key path")])
        .output()
        .expect("run serve with key only");
    assert!(!output.status.success(), "key without cert must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--tls-cert") || stderr.contains("tls_cert"),
        "expected clear missing-cert error, got: {stderr}"
    );
}
