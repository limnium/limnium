//! CLI smoke tests for `limnium serve --tls-cert/--tls-key` (in-process
//! HTTPS) and the `serve.json` TLS fields. Uses the static test-only
//! localhost TLS fixtures; both servers bind `127.0.0.1:0`.

use std::io::{BufRead, BufReader, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use limnium_core::http::{install_test_root_certificate, HttpClient};
use limnium_core::serve::ServeConfig;

const TEST_TLS_CA_DER: &[u8] = include_bytes!("../../limnium-core/tests/fixtures/tls/ca.der");
const TEST_TLS_LEAF_DER: &[u8] = include_bytes!("../../limnium-core/tests/fixtures/tls/leaf.der");
const TEST_TLS_LEAF_KEY_DER: &[u8] =
    include_bytes!("../../limnium-core/tests/fixtures/tls/leaf-key.der");
const TEST_TLS_CLIENT_CA_PEM: &str =
    include_str!("../../limnium-core/tests/fixtures/tls/client-ca.pem");
const TEST_TLS_CLIENT_CERT_PEM: &str =
    include_str!("../../limnium-core/tests/fixtures/tls/client.pem");
const TEST_TLS_CLIENT_KEY_PEM: &str =
    include_str!("../../limnium-core/tests/fixtures/tls/client-key.pem");
const TEST_TLS_CLIENT2_KEY_PEM: &str =
    include_str!("../../limnium-core/tests/fixtures/tls/client-2-key.pem");

fn write_ca_pem(dir: &Path) -> PathBuf {
    let path = dir.join("ca.pem");
    std::fs::write(&path, pem_block("CERTIFICATE", TEST_TLS_CA_DER)).expect("ca pem");
    path
}

fn write_client_fixtures(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let ca = dir.join("client-ca.pem");
    let cert = dir.join("client.pem");
    let key = dir.join("client-key.pem");
    std::fs::write(&ca, TEST_TLS_CLIENT_CA_PEM).expect("client ca");
    std::fs::write(&cert, TEST_TLS_CLIENT_CERT_PEM).expect("client cert");
    std::fs::write(&key, TEST_TLS_CLIENT_KEY_PEM).expect("client key");
    (ca, cert, key)
}

fn run_cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .output()
        .expect("run limnium")
}

fn run_cli_owned(args: &[String]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .output()
        .expect("run limnium")
}

fn combined_output(output: &std::process::Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn parse_json(output: &std::process::Output) -> serde_json::Value {
    serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim()).unwrap_or_else(|error| {
        panic!(
            "stdout is not JSON ({error}): {:?}",
            combined_output(output)
        )
    })
}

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
    json: serde_json::Value,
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
    ServerProc {
        child,
        url,
        tls,
        json: value,
    }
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
#[allow(clippy::too_many_lines)]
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

    // Client CA without TLS cert/key fails before binding.
    let ca_pem = work.0.join("client-ca.pem");
    std::fs::write(&ca_pem, TEST_TLS_CLIENT_CA_PEM).expect("client ca");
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
        .args(["--tls-client-ca", ca_pem.to_str().expect("ca path")])
        .output()
        .expect("run serve with client CA only");
    assert!(
        !output.status.success(),
        "client CA without TLS server cert/key must fail"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("without TLS"),
        "expected clear client-CA-without-TLS error, got: {stderr}"
    );

    // --tls-require-client-cert without a CA fails.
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
        .args(["--tls-key", key.to_str().expect("key path")])
        .arg("--tls-require-client-cert")
        .output()
        .expect("run serve with require-client-cert only");
    assert!(
        !output.status.success(),
        "--tls-require-client-cert without --tls-client-ca must fail"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("require_client_cert") || stderr.contains("tls_client_ca"),
        "expected clear require-without-CA error, got: {stderr}"
    );

    // Missing client CA file fails before binding.
    let missing_ca = work.0.join("missing-client-ca.pem");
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
        .args(["--tls-key", key.to_str().expect("key path")])
        .args(["--tls-client-ca", missing_ca.to_str().expect("ca path")])
        .output()
        .expect("run serve with missing client CA");
    assert!(
        !output.status.success(),
        "missing client CA must fail before binding"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot read TLS client CA file")
            && stderr.contains("missing-client-ca.pem"),
        "expected clear missing-client-CA error, got: {stderr}"
    );
}

#[test]
fn cli_serve_mtls_flags_and_json_diagnostics() {
    install_test_root_certificate(TEST_TLS_CA_DER).expect("install test root CA");
    let work = workdir("mtls");
    let (cert, key) = write_pem_fixtures(&work.0);
    let ca_path = work.0.join("client-ca.pem");
    std::fs::write(&ca_path, TEST_TLS_CLIENT_CA_PEM).expect("client ca");
    let client_cert = work.0.join("client.pem");
    let client_key = work.0.join("client-key.pem");
    std::fs::write(&client_cert, TEST_TLS_CLIENT_CERT_PEM).expect("client cert");
    std::fs::write(&client_key, TEST_TLS_CLIENT_KEY_PEM).expect("client key");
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
            "--tls-client-ca",
            ca_path.to_str().expect("ca path"),
            "--tls-require-client-cert",
        ],
    );
    assert!(server.tls, "serve JSON reports tls: true");
    assert_eq!(
        server.json["mtls"].as_bool(),
        Some(true),
        "serve JSON reports mtls: true: {}",
        server.json
    );
    let info = &server.json["tls_info"];
    assert_eq!(info["enabled"].as_bool(), Some(true), "{info}");
    assert_eq!(info["mtls"].as_bool(), Some(true), "{info}");
    assert_eq!(info["require_client_cert"].as_bool(), Some(true), "{info}");
    assert_eq!(info["cert_chain_len"].as_u64(), Some(2), "{info}");
    assert_eq!(info["client_ca_count"].as_u64(), Some(1), "{info}");
    assert!(
        info["protocols"]
            .as_array()
            .is_some_and(|list| list.iter().any(|value| value.as_str() == Some("TLSv1.3"))),
        "protocols reported: {info}"
    );
    assert!(
        info["cipher_suites"]
            .as_array()
            .is_some_and(|list| !list.is_empty()),
        "cipher suites reported: {info}"
    );
    assert_eq!(info["alpn"], serde_json::json!(["http/1.1"]), "{info}");

    let client = HttpClient::new(&server.url, Some("tok-laptop".to_string()))
        .expect("HTTPS client")
        .with_timeout(Duration::from_secs(10))
        .with_client_auth(&client_cert, &client_key)
        .expect("client auth");
    assert_eq!(
        client.get("/health").expect("mTLS health").status,
        200,
        "health over mTLS"
    );
    assert_eq!(
        client.get("/catalog").expect("mTLS catalog").status,
        200,
        "catalog over mTLS with token"
    );
    let no_cert = HttpClient::new(&server.url, Some("tok-laptop".to_string()))
        .expect("HTTPS client")
        .with_timeout(Duration::from_secs(10));
    assert!(
        no_cert.get("/health").is_err(),
        "client without a certificate must be rejected"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_mtls_clients_agent_restore_and_target_use_client_cert_and_ca() {
    install_test_root_certificate(TEST_TLS_CA_DER).expect("install test root CA");
    let work = workdir("mtls-clients");
    let (cert, key) = write_pem_fixtures(&work.0);
    let (client_ca, client_cert, client_key) = write_client_fixtures(&work.0);
    let ca_pem = write_ca_pem(&work.0);
    let vault = work.0.join("serve-vault");
    let server = start_serve(
        &vault,
        &[
            "--token",
            "laptop=tok-laptop",
            "--tls-cert",
            cert.to_str().expect("cert path"),
            "--tls-key",
            key.to_str().expect("key path"),
            "--tls-client-ca",
            client_ca.to_str().expect("client ca path"),
        ],
    );
    assert_eq!(server.json["mtls"].as_bool(), Some(true), "{}", server.json);

    let src = work.0.join("src");
    std::fs::create_dir_all(&src).expect("src dir");
    std::fs::write(src.join("hello.txt"), b"hello over mTLS\n").expect("source file");
    let big: Vec<u8> = (0..200_000usize)
        .map(|i| u8::try_from((i * 31 + 7) % 251).expect("byte"))
        .collect();
    std::fs::write(src.join("big.bin"), &big).expect("large source file");
    let staging = work.0.join("staging");

    // Agent push over mTLS with client cert + private CA file.
    let out = run_cli(&[
        "--json",
        "--vault",
        &server.url,
        "agent",
        "--source",
        src.to_str().expect("src"),
        "--token",
        "tok-laptop",
        "--tag",
        "tls-agent",
        "--staging",
        staging.to_str().expect("staging"),
        "--tls-ca",
        ca_pem.to_str().expect("ca"),
        "--tls-client-cert",
        client_cert.to_str().expect("client cert"),
        "--tls-client-key",
        client_key.to_str().expect("client key"),
    ]);
    assert!(
        out.status.success(),
        "CLI mTLS agent failed: {}",
        combined_output(&out)
    );
    let report = parse_json(&out);
    assert_eq!(report["latest_seq"].as_u64(), Some(1), "{report}");
    assert_eq!(report["pushed_manifests"].as_u64(), Some(1), "{report}");
    assert!(
        report["uploaded_slabs"].as_u64().is_some_and(|n| n >= 1),
        "{report}"
    );

    // Without a client certificate the mTLS handshake fails.
    let out = run_cli(&[
        "--json",
        "--vault",
        &server.url,
        "agent",
        "--source",
        src.to_str().expect("src"),
        "--token",
        "tok-laptop",
        "--staging",
        staging.to_str().expect("staging"),
        "--tls-ca",
        ca_pem.to_str().expect("ca"),
    ]);
    assert!(
        !out.status.success(),
        "CLI agent without a client certificate must fail: {}",
        combined_output(&out)
    );

    // Remote restore over mTLS.
    let restored = work.0.join("restored");
    let restore_vault = work.0.join("restore-vault");
    let out = run_cli(&[
        "--json",
        "--vault",
        restore_vault.to_str().expect("restore vault"),
        "restore",
        "1",
        "--from",
        &server.url,
        "--token",
        "tok-laptop",
        "--path",
        "hello.txt",
        "--to",
        restored.to_str().expect("dest"),
        "--tls-ca",
        ca_pem.to_str().expect("ca"),
        "--tls-client-cert",
        client_cert.to_str().expect("client cert"),
        "--tls-client-key",
        client_key.to_str().expect("client key"),
    ]);
    assert!(
        out.status.success(),
        "CLI mTLS remote restore failed: {}",
        combined_output(&out)
    );
    let report = parse_json(&out);
    assert_eq!(report["files"].as_u64(), Some(1), "{report}");
    assert_eq!(
        std::fs::read(restored.join("hello.txt")).expect("restored hello.txt"),
        b"hello over mTLS\n"
    );

    // TLS flags without --from are rejected for local restores.
    let out = run_cli(&[
        "--json",
        "--vault",
        restore_vault.to_str().expect("restore vault"),
        "restore",
        "1",
        "--to",
        work.0.join("local-dest").to_str().expect("local dest"),
        "--tls-ca",
        ca_pem.to_str().expect("ca"),
    ]);
    assert!(
        !out.status.success(),
        "local restore with TLS flags must fail: {}",
        combined_output(&out)
    );
    assert!(
        combined_output(&out).contains("only apply to remote restores"),
        "unexpected local-restore TLS error: {}",
        combined_output(&out)
    );

    // Target pairing over mTLS: probe uses flags and stores paths.
    let token_file = work.0.join("token");
    std::fs::write(&token_file, "tok-laptop\n").expect("token file");
    let targets_vault = work.0.join("targets-vault");
    std::fs::create_dir_all(&targets_vault).expect("targets vault dir");
    let out = run_cli(&[
        "--json",
        "--vault",
        targets_vault.to_str().expect("targets vault"),
        "target",
        "add",
        "nas",
        "--serve-url",
        &server.url,
        "--token-file",
        token_file.to_str().expect("token file"),
        "--tls-ca",
        ca_pem.to_str().expect("ca"),
        "--tls-client-cert",
        client_cert.to_str().expect("client cert"),
        "--tls-client-key",
        client_key.to_str().expect("client key"),
    ]);
    assert!(
        out.status.success(),
        "CLI mTLS target add failed: {}",
        combined_output(&out)
    );
    let added = parse_json(&out);
    assert_eq!(added["probe"]["ok"].as_bool(), Some(true), "{added}");
    assert_eq!(
        added["probe"]["authenticated"].as_bool(),
        Some(true),
        "{added}"
    );
    assert_eq!(added["target"]["kind"].as_str(), Some("serve"), "{added}");
    let targets_text =
        std::fs::read_to_string(targets_vault.join("targets.json")).expect("targets.json");
    assert!(
        targets_text.contains("ca_file")
            && targets_text.contains("client_cert")
            && targets_text.contains("client_key"),
        "stored TLS option paths: {targets_text}"
    );
    assert!(
        !targets_text.contains("BEGIN PRIVATE KEY"),
        "client key contents must never be stored: {targets_text}"
    );
    assert!(
        !targets_text.contains("tok-laptop"),
        "token value must never be stored: {targets_text}"
    );

    // `target test` uses the stored TLS option paths (fresh process, no
    // test root installed).
    let out = run_cli(&[
        "--json",
        "--vault",
        targets_vault.to_str().expect("targets vault"),
        "target",
        "test",
        "nas",
    ]);
    assert!(
        out.status.success(),
        "CLI stored mTLS target test failed: {}",
        combined_output(&out)
    );
    let tested = parse_json(&out);
    assert_eq!(tested["ok"].as_bool(), Some(true), "{tested}");

    // TLS flags on a local target are rejected.
    let out = run_cli(&[
        "--json",
        "--vault",
        targets_vault.to_str().expect("targets vault"),
        "target",
        "add",
        "local",
        "--path",
        work.0.join("local").to_str().expect("local"),
        "--tls-ca",
        ca_pem.to_str().expect("ca"),
    ]);
    assert!(
        !out.status.success(),
        "local target with TLS flags must fail: {}",
        combined_output(&out)
    );
    assert!(
        combined_output(&out).contains("apply to --serve-url targets"),
        "unexpected local-target TLS error: {}",
        combined_output(&out)
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_client_tls_flags_reject_missing_invalid_mismatched_files_and_provider_config() {
    let work = workdir("mtls-errors");
    let (client_ca, client_cert, client_key) = write_client_fixtures(&work.0);
    let _ = client_ca;
    let ca_pem = write_ca_pem(&work.0);
    let other_key = work.0.join("client-2-key.pem");
    std::fs::write(&other_key, TEST_TLS_CLIENT2_KEY_PEM).expect("other key");
    let missing_cert = work.0.join("missing-client.pem");
    let missing_key = work.0.join("missing-client-key.pem");
    let missing_ca = work.0.join("missing-ca.pem");
    let fake_url = "https://127.0.0.1:1";
    let restore_vault = work.0.join("restore-vault");
    let dest = work.0.join("dest");

    let restore_args = |extra: &[&str]| -> Vec<String> {
        let mut args: Vec<String> = [
            "--json",
            "--vault",
            restore_vault.to_str().expect("restore vault"),
            "restore",
            "1",
            "--from",
            fake_url,
            "--token",
            "tok",
            "--to",
            dest.to_str().expect("dest"),
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        for value in extra {
            args.push((*value).to_string());
        }
        args
    };

    let out = run_cli_owned(&restore_args(&[
        "--tls-ca",
        ca_pem.to_str().expect("ca"),
        "--tls-client-cert",
        client_cert.to_str().expect("cert"),
    ]));
    assert!(
        !out.status.success(),
        "restore with unpaired client cert must fail"
    );
    assert!(
        combined_output(&out).contains("must be set together"),
        "unpaired cert error: {}",
        combined_output(&out)
    );

    let out = run_cli_owned(&restore_args(&[
        "--tls-ca",
        ca_pem.to_str().expect("ca"),
        "--tls-client-cert",
        missing_cert.to_str().expect("missing cert"),
        "--tls-client-key",
        missing_key.to_str().expect("missing key"),
    ]));
    assert!(
        !out.status.success(),
        "restore with missing client cert/key must fail"
    );
    let message = combined_output(&out);
    assert!(
        message.contains("cannot read TLS client certificate file")
            && message.contains("missing-client.pem"),
        "missing cert error: {message}"
    );
    assert!(
        !message.contains("BEGIN PRIVATE KEY"),
        "error output must not echo key material: {message}"
    );

    let out = run_cli_owned(&restore_args(&[
        "--tls-ca",
        ca_pem.to_str().expect("ca"),
        "--tls-client-cert",
        client_cert.to_str().expect("cert"),
        "--tls-client-key",
        other_key.to_str().expect("other key"),
    ]));
    assert!(
        !out.status.success(),
        "restore with mismatched client key must fail"
    );
    assert!(
        combined_output(&out).contains("does not match the certificate"),
        "mismatched key error: {}",
        combined_output(&out)
    );

    // Agent also validates TLS options before any network call succeeds.
    let src = work.0.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("agent.txt"), b"agent source\n").expect("agent source file");
    let staging = work.0.join("staging");
    let out = run_cli(&[
        "--json",
        "--vault",
        fake_url,
        "agent",
        "--source",
        src.to_str().expect("src"),
        "--token",
        "tok",
        "--staging",
        staging.to_str().expect("staging"),
        "--tls-client-cert",
        client_cert.to_str().expect("cert"),
    ]);
    assert!(!out.status.success(), "agent with unpaired cert must fail");
    assert!(
        combined_output(&out).contains("must be set together"),
        "agent pairing error: {}",
        combined_output(&out)
    );

    // Target add validates TLS files before persisting.
    let targets_vault = work.0.join("targets-vault");
    std::fs::create_dir_all(&targets_vault).expect("targets vault dir");
    let out = run_cli(&[
        "--json",
        "--vault",
        targets_vault.to_str().expect("targets vault"),
        "target",
        "add",
        "nas",
        "--serve-url",
        fake_url,
        "--no-test",
        "--tls-ca",
        missing_ca.to_str().expect("missing ca"),
        "--tls-client-cert",
        client_cert.to_str().expect("cert"),
        "--tls-client-key",
        client_key.to_str().expect("key"),
    ]);
    assert!(
        !out.status.success(),
        "target add with missing CA must fail"
    );
    assert!(
        combined_output(&out).contains("cannot read TLS CA file")
            && combined_output(&out).contains("missing-ca.pem"),
        "target missing CA error: {}",
        combined_output(&out)
    );

    // Provider HTTP endpoint config via CLI: valid persistence and
    // rejected invalid configurations.
    let provider_vault = work.0.join("provider-vault");
    let out = run_cli(&[
        "--vault",
        provider_vault.to_str().expect("provider vault"),
        "init",
    ]);
    assert!(
        out.status.success(),
        "init failed: {}",
        combined_output(&out)
    );
    let out = run_cli(&[
        "--json",
        "--vault",
        provider_vault.to_str().expect("provider vault"),
        "provider",
        "add",
        "--id",
        "r2",
        "--url",
        "https://127.0.0.1:1/slabs",
        "--tls-ca",
        ca_pem.to_str().expect("ca"),
        "--tls-client-cert",
        client_cert.to_str().expect("cert"),
        "--tls-client-key",
        client_key.to_str().expect("key"),
    ]);
    assert!(
        out.status.success(),
        "CLI provider add with HTTP TLS options failed: {}",
        combined_output(&out)
    );
    let providers_text =
        std::fs::read_to_string(provider_vault.join("providers.json")).expect("providers.json");
    assert!(
        providers_text.contains("ca_file")
            && providers_text.contains("client_cert")
            && providers_text.contains("client_key"),
        "providers.json stores TLS option paths: {providers_text}"
    );
    assert!(
        !providers_text.contains("BEGIN PRIVATE KEY"),
        "providers.json must not store key contents: {providers_text}"
    );

    let out = run_cli(&[
        "--json",
        "--vault",
        provider_vault.to_str().expect("provider vault"),
        "provider",
        "add",
        "--id",
        "r2",
        "--url",
        "https://127.0.0.1:1/slabs",
        "--tls-client-cert",
        client_cert.to_str().expect("cert"),
    ]);
    assert!(
        !out.status.success(),
        "provider add with unpaired TLS options must fail"
    );
    assert!(
        combined_output(&out).contains("must be set together"),
        "provider pairing error: {}",
        combined_output(&out)
    );

    let out = run_cli(&[
        "--json",
        "--vault",
        provider_vault.to_str().expect("provider vault"),
        "provider",
        "add",
        "--id",
        "r2",
        "--url",
        "http://127.0.0.1:1/slabs",
        "--tls-ca",
        ca_pem.to_str().expect("ca"),
    ]);
    assert!(
        !out.status.success(),
        "provider add with http URL and TLS options must fail"
    );
    assert!(
        combined_output(&out).contains("require an https://"),
        "provider http TLS error: {}",
        combined_output(&out)
    );

    let out = run_cli(&[
        "--json",
        "--vault",
        provider_vault.to_str().expect("provider vault"),
        "provider",
        "add",
        "--id",
        "r2",
        "--dir",
        work.0.join("dir").to_str().expect("dir"),
        "--tls-ca",
        ca_pem.to_str().expect("ca"),
    ]);
    assert!(
        !out.status.success(),
        "provider add with dir and TLS options must fail"
    );
    assert!(
        combined_output(&out).contains("apply only to an --url"),
        "provider non-http TLS error: {}",
        combined_output(&out)
    );
}

#[test]
fn cli_serve_loads_mtls_fields_from_serve_json() {
    install_test_root_certificate(TEST_TLS_CA_DER).expect("install test root CA");
    let work = workdir("mtls-config");
    let (cert, key) = write_pem_fixtures(&work.0);
    let ca_path = work.0.join("client-ca.pem");
    std::fs::write(&ca_path, TEST_TLS_CLIENT_CA_PEM).expect("client ca");
    let client_cert = work.0.join("client.pem");
    let client_key = work.0.join("client-key.pem");
    std::fs::write(&client_cert, TEST_TLS_CLIENT_CERT_PEM).expect("client cert");
    std::fs::write(&client_key, TEST_TLS_CLIENT_KEY_PEM).expect("client key");
    let vault = work.0.join("vault");
    std::fs::create_dir_all(&vault).expect("vault dir");
    let mut config = ServeConfig {
        tls_cert: Some(cert),
        tls_key: Some(key),
        tls_client_ca: Some(ca_path),
        require_client_cert: true,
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
    assert_eq!(
        server.json["mtls"].as_bool(),
        Some(true),
        "serve.json tls_client_ca enables mTLS: {}",
        server.json
    );
    let info = &server.json["tls_info"];
    assert_eq!(info["require_client_cert"].as_bool(), Some(true), "{info}");
    assert_eq!(info["client_ca_count"].as_u64(), Some(1), "{info}");
    let client = HttpClient::new(&server.url, Some("tok-laptop".to_string()))
        .expect("HTTPS client")
        .with_timeout(Duration::from_secs(10))
        .with_client_auth(&client_cert, &client_key)
        .expect("client auth");
    assert_eq!(
        client.get("/catalog").expect("mTLS catalog").status,
        200,
        "serve.json mTLS config accepts trusted client cert"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_serve_hybrid_x25519mlkem768_negotiation_and_downgrade_policy() {
    use limnium_core::http::ClientTlsOptions;
    use limnium_core::tls_pq::TlsKxPolicy;

    install_test_root_certificate(TEST_TLS_CA_DER).expect("install test root CA");
    let work = workdir("pq-kx");
    let (cert, key) = write_pem_fixtures(&work.0);
    let cert_s = cert.to_str().expect("cert path");
    let key_s = key.to_str().expect("key path");

    // Hybrid-preferred server + hybrid-preferred client negotiate
    // X25519MLKEM768 and report the negotiated group.
    let vault = work.0.join("vault");
    let server = start_serve(
        &vault,
        &[
            "--token",
            "laptop=tok-laptop",
            "--tls-cert",
            cert_s,
            "--tls-key",
            key_s,
            "--tls-kx",
            "hybrid-preferred",
        ],
    );
    assert!(server.tls);
    assert_eq!(
        server.json["tls_kx_policy"].as_str(),
        Some("hybrid-preferred")
    );
    let groups: Vec<&str> = server.json["tls_kx_groups"]
        .as_array()
        .expect("kx groups")
        .iter()
        .filter_map(|g| g.as_str())
        .collect();
    assert_eq!(
        groups.first().copied(),
        Some("X25519MLKEM768"),
        "{groups:?}"
    );
    let client = HttpClient::new_with_tls(
        &server.url,
        Some("tok-laptop".to_string()),
        &ClientTlsOptions {
            kx_policy: Some(TlsKxPolicy::HybridPreferred),
            ..ClientTlsOptions::default()
        },
    )
    .expect("hybrid HTTPS client");
    assert_eq!(client.get("/health").expect("health").status, 200);
    assert_eq!(client.negotiated_kx().as_deref(), Some("X25519MLKEM768"));

    // Hybrid-preferred client against a classical-only server falls
    // back to X25519 (compatible opt-in).
    let vault_plain = work.0.join("vault-plain");
    let server_plain = start_serve(
        &vault_plain,
        &[
            "--token",
            "laptop=tok-laptop",
            "--tls-cert",
            cert_s,
            "--tls-key",
            key_s,
        ],
    );
    assert_eq!(server_plain.json["tls_kx_policy"].as_str(), Some("compat"));
    let client_plain = HttpClient::new_with_tls(
        &server_plain.url,
        Some("tok-laptop".to_string()),
        &ClientTlsOptions {
            kx_policy: Some(TlsKxPolicy::HybridPreferred),
            ..ClientTlsOptions::default()
        },
    )
    .expect("fallback client");
    assert_eq!(client_plain.get("/health").expect("health").status, 200);
    let fallback = client_plain.negotiated_kx().expect("negotiated group");
    assert_ne!(fallback, "X25519MLKEM768");
    assert!(
        matches!(fallback.as_str(), "X25519" | "secp256r1" | "secp384r1"),
        "{fallback}"
    );

    // hybrid-required refuses the classical-only server (fail closed).
    let required = HttpClient::new_with_tls(
        &server_plain.url,
        Some("tok-laptop".to_string()),
        &ClientTlsOptions {
            kx_policy: Some(TlsKxPolicy::HybridRequired),
            ..ClientTlsOptions::default()
        },
    )
    .expect("config builds");
    let error = required.get("/health").expect_err("downgrade refused");
    let text = error.to_string();
    assert!(
        text.contains("TLS") || text.contains("handshake") || text.contains("key"),
        "{text}"
    );

    // Server hybrid-required + hybrid client negotiates the hybrid group.
    let vault_req = work.0.join("vault-req");
    let server_req = start_serve(
        &vault_req,
        &[
            "--token",
            "laptop=tok-laptop",
            "--tls-cert",
            cert_s,
            "--tls-key",
            key_s,
            "--tls-kx",
            "hybrid-required",
        ],
    );
    assert_eq!(
        server_req.json["tls_kx_policy"].as_str(),
        Some("hybrid-required")
    );
    let client_req = HttpClient::new_with_tls(
        &server_req.url,
        Some("tok-laptop".to_string()),
        &ClientTlsOptions {
            kx_policy: Some(TlsKxPolicy::HybridPreferred),
            ..ClientTlsOptions::default()
        },
    )
    .expect("required client");
    assert_eq!(client_req.get("/health").expect("health").status, 200);
    assert_eq!(
        client_req.negotiated_kx().as_deref(),
        Some("X25519MLKEM768")
    );

    // A classical-only client is refused by the hybrid-required server.
    let classical = HttpClient::new(&server_req.url, Some("tok-laptop".to_string()))
        .expect("classical client config");
    assert!(
        classical.get("/health").is_err(),
        "downgrade must fail closed"
    );
    let _ = vault;
}
