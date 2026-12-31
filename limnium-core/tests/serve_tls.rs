//! End-to-end in-process TLS (`limnium serve --tls-cert/--tls-key`)
//! tests against the static test-only localhost certificate fixtures.
//! Every server binds `127.0.0.1:0`; no external network or real
//! certificates are used.

mod common;

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use limnium_core::agent::push_vault_to_serve;
use limnium_core::http::{ClientTlsOptions, HttpClient};
use limnium_core::serve::{
    CatalogReply, HostConfig, LocateReply, LocateRequest, ServeConfig, Server,
};
use limnium_core::target::probe_serve_endpoint;
use limnium_core::{RateLimitConfig, SnapshotOptions, Vault};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};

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
        "limnium-serve-tls-test-{}-{name}-{n}",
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

/// Write a PEM chain (leaf + test CA, exercising multi-block parsing)
/// and the matching PKCS#8 key from the existing DER fixtures.
fn write_pem_fixtures(dir: &Path) -> (PathBuf, PathBuf) {
    let cert = format!(
        "{}{}",
        pem_block("CERTIFICATE", common::TEST_TLS_LEAF_DER),
        pem_block("CERTIFICATE", common::TEST_TLS_CA_DER)
    );
    let key = pem_block("PRIVATE KEY", common::TEST_TLS_LEAF_KEY_DER);
    let cert_path = dir.join("server-cert.pem");
    let key_path = dir.join("server-key.pem");
    fs::write(&cert_path, cert).expect("write cert pem");
    fs::write(&key_path, key).expect("write key pem");
    (cert_path, key_path)
}

fn tls_config(cert: Option<PathBuf>, key: Option<PathBuf>) -> ServeConfig {
    let mut config = ServeConfig {
        tls_cert: cert,
        tls_key: key,
        ..ServeConfig::default()
    };
    config.hosts.insert(
        "laptop".to_string(),
        HostConfig {
            token: "tok-tls".to_string(),
            quota_bytes: None,
        },
    );
    config
}

fn start_error(vault: &Path, config: ServeConfig) -> String {
    match Server::start(vault, "127.0.0.1:0", config) {
        Ok(_) => panic!("server start unexpectedly succeeded"),
        Err(error) => error.to_string(),
    }
}

/// Decode one single-block PEM fixture (test-only).
fn pem_to_der(pem: &str, label: &str) -> Vec<u8> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let body: String = pem
        .lines()
        .map(str::trim)
        .skip_while(|line| *line != begin)
        .skip(1)
        .take_while(|line| *line != end)
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .expect("fixture PEM base64")
}

/// Write a client identity (PEM cert chain + key) into `dir`.
fn write_client_identity(
    dir: &Path,
    stem: &str,
    cert_pem: &str,
    key_pem: &str,
) -> (PathBuf, PathBuf) {
    let cert = dir.join(format!("{stem}-cert.pem"));
    let key = dir.join(format!("{stem}-key.pem"));
    fs::write(&cert, cert_pem).expect("client cert pem");
    fs::write(&key, key_pem).expect("client key pem");
    (cert, key)
}

/// Force a file's mtime forward so reload tests do not depend on
/// filesystem timestamp granularity.
fn bump_mtime(path: &Path) {
    let file = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open for mtime");
    let when = SystemTime::now() + Duration::from_secs(5);
    file.set_times(fs::FileTimes::new().set_modified(when))
        .expect("set future mtime");
}

#[derive(Debug)]
struct AcceptAnyServerCert;

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let provider = rustls_rustcrypto::provider();
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let provider = rustls_rustcrypto::provider();
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls_rustcrypto::provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct RawTlsResponse {
    peer_cert: Option<Vec<u8>>,
    status: u16,
    body: Vec<u8>,
}

/// Minimal raw rustls HTTP/1.1 client (test harness): accepts any
/// server certificate so tests can inspect the exact leaf DER served,
/// and optionally presents a client certificate. Returns `Err` for any
/// handshake/transport failure.
fn raw_tls_request(
    addr: SocketAddr,
    host: &str,
    path: &str,
    client_identity: Option<(&[u8], &[u8])>,
) -> std::result::Result<RawTlsResponse, String> {
    let provider = Arc::new(rustls_rustcrypto::provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("client config: {error}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert));
    let config = match client_identity {
        Some((cert_der, key_der)) => builder
            .with_client_auth_cert(
                vec![CertificateDer::from(cert_der.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec())),
            )
            .map_err(|error| format!("client auth config: {error}"))?,
        None => builder.with_no_client_auth(),
    };
    let mut tcp = TcpStream::connect(addr).map_err(|error| format!("connect: {error}"))?;
    tcp.set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|error| format!("read timeout: {error}"))?;
    tcp.set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|error| format!("write timeout: {error}"))?;
    let server_name =
        ServerName::try_from(host.to_string()).map_err(|error| format!("server name: {error}"))?;
    let mut conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|error| format!("client connection: {error}"))?;
    conn.complete_io(&mut tcp)
        .map_err(|error| format!("TLS handshake: {error}"))?;
    let peer_cert = conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|cert| cert.as_ref().to_vec());
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let mut stream = rustls::StreamOwned::new(conn, tcp);
    stream
        .write_all(request.as_bytes())
        .map_err(|error| format!("request write: {error}"))?;
    stream
        .flush()
        .map_err(|error| format!("request flush: {error}"))?;
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .map_err(|error| format!("response read: {error}"))?;
    let boundary = b"\r\n\r\n";
    let pos = response
        .windows(boundary.len())
        .position(|window| window == boundary)
        .ok_or_else(|| {
            format!(
                "no HTTP header terminator in response ({} bytes)",
                response.len()
            )
        })?;
    let head = String::from_utf8_lossy(&response[..pos]);
    let first_line = head.lines().next().unwrap_or("");
    let status = first_line
        .split_whitespace()
        .nth(1)
        .and_then(|text| text.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line: {first_line:?}"))?;
    Ok(RawTlsResponse {
        peer_cert,
        status,
        body: response[pos + boundary.len()..].to_vec(),
    })
}

fn build_vault(vault_dir: &Path, src: &Path) -> (Vec<u8>, Vec<u8>) {
    fs::create_dir_all(src).expect("src dir");
    let hello = b"hello over https\n".to_vec();
    let big: Vec<u8> = (0..200_000usize)
        .map(|i| u8::try_from((i * 31 + 7) % 251).expect("byte"))
        .collect();
    fs::write(src.join("hello.txt"), &hello).expect("hello");
    fs::write(src.join("big.bin"), &big).expect("big");
    let mut vault = Vault::open(vault_dir).expect("open vault");
    vault
        .snapshot(src, "tls", &SnapshotOptions::default())
        .expect("snapshot");
    vault.checkpoint().expect("checkpoint");
    drop(vault);
    (hello, big)
}

#[allow(clippy::too_many_lines)]
#[test]
fn tls_serve_routes_catalog_locate_ranges_and_webdav() {
    common::trust_test_tls_ca();
    let work = workdir("routes");
    let vault_dir = work.0.join("vault");
    let src = work.0.join("src");
    let (hello, big) = build_vault(&vault_dir, &src);
    let (cert, key) = write_pem_fixtures(&work.0);
    let mut config = tls_config(Some(cert), Some(key));
    config.webdav = true;
    let mut server = Server::start(&vault_dir, "127.0.0.1:0", config).expect("start TLS server");
    assert!(server.is_tls(), "server reports TLS enabled");
    let url = server.url();
    assert!(
        url.starts_with("https://"),
        "TLS server URL must be https://: {url}"
    );
    let addr = server.local_addr();
    let tls_info = server.tls_info();
    assert!(tls_info.enabled, "TLS info reports enabled: {tls_info:?}");
    assert!(!tls_info.mtls, "mTLS off without a client CA");
    assert!(
        !tls_info.require_client_cert,
        "client certificate not required without a client CA"
    );
    assert_eq!(
        tls_info.cert_chain_len, 2,
        "served PEM chain has leaf + test CA: {tls_info:?}"
    );
    assert_eq!(tls_info.client_ca_count, 0, "no client CAs loaded");
    assert!(
        tls_info.protocols.iter().any(|name| name == "TLSv1.3"),
        "TLS 1.3 offered: {:?}",
        tls_info.protocols
    );
    assert!(
        tls_info.protocols.iter().any(|name| name == "TLSv1.2"),
        "TLS 1.2 offered: {:?}",
        tls_info.protocols
    );
    assert!(
        tls_info
            .cipher_suites
            .iter()
            .any(|name| name.contains("AES")),
        "cipher suites reported: {:?}",
        tls_info.cipher_suites
    );
    assert_eq!(
        tls_info.alpn,
        vec!["http/1.1".to_string()],
        "ALPN advertises only HTTP/1.1"
    );
    assert_eq!(tls_info.reloads, 0, "no reloads before rotation");
    assert_eq!(tls_info.reload_failures, 0, "no reload failures");

    // TLS does not bypass bearer authentication.
    let anon = HttpClient::new(&url, None).expect("anonymous client");
    assert_eq!(
        anon.get("/catalog").expect("anon catalog").status,
        401,
        "TLS listener still requires bearer auth"
    );
    assert_eq!(
        anon.get("/health").expect("health over HTTPS").status,
        200,
        "health probe over HTTPS"
    );

    let client = HttpClient::new(&url, Some("tok-tls".to_string())).expect("TLS client");
    let catalog_resp = client.get("/catalog").expect("catalog over HTTPS");
    assert_eq!(catalog_resp.status, 200);
    let catalog: CatalogReply = serde_json::from_slice(&catalog_resp.body).expect("catalog json");
    assert_eq!(catalog.manifests.len(), 1, "{catalog:?}");
    let manifest_name = catalog.manifests[0].name.clone();
    let manifest = client
        .get(&format!("/manifests/{manifest_name}"))
        .expect("manifest over HTTPS");
    assert_eq!(manifest.status, 200);
    assert!(!manifest.body.is_empty(), "manifest bytes served over TLS");

    // Discover a drop -> slab mapping through /index, then exercise
    // GET and POST /locate over HTTPS.
    let index_resp = client.get("/index").expect("index over HTTPS");
    assert_eq!(index_resp.status, 200);
    let index_json: serde_json::Value =
        serde_json::from_slice(&index_resp.body).expect("index json");
    let drops = index_json["drops"].as_object().expect("drops map");
    assert!(!drops.is_empty(), "served vault has drops: {index_json}");
    let (drop_hex, slab_name) = drops
        .iter()
        .next()
        .map(|(drop, slab)| {
            (
                drop.clone(),
                slab.as_str().expect("slab file name").to_string(),
            )
        })
        .expect("a drop mapping");
    let locate_get = client
        .get(&format!("/locate?drop={drop_hex}"))
        .expect("locate GET over HTTPS");
    assert_eq!(locate_get.status, 200);
    let locate: LocateReply = serde_json::from_slice(&locate_get.body).expect("locate reply");
    assert_eq!(
        locate.drops.get(&drop_hex).map(String::as_str),
        Some(slab_name.as_str())
    );

    let missing_drop = "0".repeat(64);
    let locate_body = serde_json::to_vec(&LocateRequest {
        drops: vec![drop_hex.clone(), missing_drop.clone()],
    })
    .expect("locate request json");
    let locate_post = client
        .post_json("/locate", &locate_body)
        .expect("locate POST over HTTPS");
    assert_eq!(locate_post.status, 200);
    let posted: LocateReply = serde_json::from_slice(&locate_post.body).expect("locate POST reply");
    assert_eq!(
        posted.drops.get(&drop_hex).map(String::as_str),
        Some(slab_name.as_str())
    );
    assert_eq!(posted.missing, vec![missing_drop]);

    // Full and ranged slab GETs over HTTPS.
    let slab_bytes = fs::read(vault_dir.join(&slab_name)).expect("local slab bytes");
    let full = client
        .get(&format!("/slabs/{slab_name}"))
        .expect("slab GET over HTTPS");
    assert_eq!(full.status, 200);
    assert_eq!(full.body, slab_bytes);
    let part = client
        .get_range(&format!("/slabs/{slab_name}"), 0, 3)
        .expect("ranged slab GET over HTTPS");
    assert_eq!(part.status, 206);
    assert_eq!(part.body, slab_bytes[..4]);
    let expected_range = format!("bytes 0-3/{}", slab_bytes.len());
    assert_eq!(part.header("content-range"), Some(expected_range.as_str()));

    // Read-only WebDAV bridge over HTTPS.
    let propfind = client
        .request_raw(
            "PROPFIND",
            "/dav/snapshots/",
            &[("Depth".to_string(), "1".to_string())],
            None,
        )
        .expect("PROPFIND over HTTPS");
    assert_eq!(
        propfind.status,
        207,
        "PROPFIND over HTTPS: {}",
        propfind.body_text()
    );
    let dav_get = client
        .get("/dav/snapshots/00000001/hello.txt")
        .expect("WebDAV GET over HTTPS");
    assert_eq!(dav_get.status, 200);
    assert_eq!(dav_get.body, hello);
    let dav_range = client
        .get_range("/dav/snapshots/00000001/big.bin", 100, 199)
        .expect("WebDAV ranged GET over HTTPS");
    assert_eq!(dav_range.status, 206);
    assert_eq!(dav_range.body, big[100..=199]);

    // A plain HTTP client hitting the TLS port gets no HTTP response:
    // the TLS handshake fails/connection closes before HTTP parsing.
    let plain_url = format!("http://{addr}");
    let plain = HttpClient::new(&plain_url, Some("tok-tls".to_string())).expect("plain client");
    match plain.get("/health") {
        Ok(response) => assert_ne!(
            response.status, 200,
            "plain HTTP must not succeed on a TLS port"
        ),
        Err(error) => assert!(
            !error.to_string().is_empty(),
            "plain client against TLS port must report an error"
        ),
    }

    server.stop();
}

#[test]
fn https_serve_clients_push_probe_and_remote_restore() {
    common::trust_test_tls_ca();
    let work = workdir("clients");
    let vault_dir = work.0.join("local-vault");
    let src = work.0.join("src");
    let (hello, _big) = build_vault(&vault_dir, &src);
    let (cert, key) = write_pem_fixtures(&work.0);

    let mut config = ServeConfig {
        tls_cert: Some(cert),
        tls_key: Some(key),
        ..ServeConfig::default()
    };
    config.hosts.insert(
        "writer".to_string(),
        HostConfig {
            token: "tok-writer".to_string(),
            quota_bytes: None,
        },
    );
    config.hosts.insert(
        "reader".to_string(),
        HostConfig {
            token: "tok-reader".to_string(),
            quota_bytes: None,
        },
    );
    let serve_vault = work.0.join("serve-vault");
    let mut server = Server::start(&serve_vault, "127.0.0.1:0", config).expect("start TLS server");
    let url = server.url();
    assert!(url.starts_with("https://"), "{url}");

    // Agent push client over HTTPS.
    let report = push_vault_to_serve(
        &vault_dir,
        &url,
        Some("tok-writer"),
        &RateLimitConfig::default(),
    )
    .expect("HTTPS push");
    assert_eq!(report.latest_seq, Some(1));
    assert_eq!(report.pushed_manifests, 1);
    assert!(report.uploaded_slabs >= 1, "{report:?}");

    // Serve-target probe client over HTTPS.
    let probe = probe_serve_endpoint(&url, Some("tok-writer")).expect("HTTPS probe");
    assert!(probe.ok, "{probe:?}");
    assert_eq!(probe.service.as_deref(), Some("limnium-serve"));
    assert_eq!(probe.manifests, 1, "{probe:?}");

    // Remote restore client over HTTPS (manifest, locate, ranged slabs).
    let dest = work.0.join("restored");
    let restored = limnium_core::restore_remote(
        &url,
        Some("tok-reader"),
        Some(1),
        None,
        Some("hello.txt"),
        &dest,
        false,
    )
    .expect("HTTPS remote restore");
    assert_eq!(restored.restore.files, 1);
    assert_eq!(restored.restore.bytes, hello.len() as u64);
    assert_eq!(
        fs::read(dest.join("hello.txt")).expect("restored hello.txt"),
        hello
    );
    assert!(restored.bytes_fetched > 0, "{restored:?}");
    assert!(restored.requests > 0, "{restored:?}");

    server.stop();
}

#[test]
#[allow(clippy::too_many_lines)]
fn mtls_clients_push_probe_and_remote_restore_with_client_auth() {
    common::trust_test_tls_ca();
    let work = workdir("mtls-clients");
    let vault_dir = work.0.join("local-vault");
    let src = work.0.join("src");
    let (hello, _big) = build_vault(&vault_dir, &src);
    let (cert, key) = write_pem_fixtures(&work.0);
    let ca_path = work.0.join("client-ca.pem");
    fs::write(&ca_path, common::TEST_TLS_CLIENT_CA_PEM).expect("client ca");
    let (client_cert, client_key) = write_client_identity(
        &work.0,
        "client",
        common::TEST_TLS_CLIENT_CERT_PEM,
        common::TEST_TLS_CLIENT_KEY_PEM,
    );
    let (other_cert, _other_key) = write_client_identity(
        &work.0,
        "client-2",
        common::TEST_TLS_CLIENT2_CERT_PEM,
        common::TEST_TLS_CLIENT2_KEY_PEM,
    );

    let mut config = tls_config(Some(cert), Some(key));
    config.tls_client_ca = Some(ca_path);
    config.hosts.insert(
        "reader".to_string(),
        HostConfig {
            token: "tok-reader".to_string(),
            quota_bytes: None,
        },
    );
    let serve_vault = work.0.join("serve-vault");
    let mut server = Server::start(&serve_vault, "127.0.0.1:0", config).expect("start mTLS server");
    let url = server.url();
    assert!(url.starts_with("https://"), "{url}");

    let tls = ClientTlsOptions {
        ca_file: None,
        client_cert: Some(client_cert.clone()),
        client_key: Some(client_key.clone()),
        kx_policy: None,
    };

    // Agent push with client auth succeeds; without it the handshake fails.
    let report = limnium_core::agent::push_vault_to_serve_with_tls(
        &vault_dir,
        &url,
        Some("tok-tls"),
        &tls,
        &RateLimitConfig::default(),
    )
    .expect("mTLS push");
    assert_eq!(report.latest_seq, Some(1));
    assert_eq!(report.pushed_manifests, 1);
    assert!(report.uploaded_slabs >= 1, "{report:?}");
    let no_auth = limnium_core::agent::push_vault_to_serve(
        &vault_dir,
        &url,
        Some("tok-tls"),
        &RateLimitConfig::default(),
    );
    assert!(
        no_auth.is_err(),
        "push without a client certificate must fail the handshake"
    );

    // Serve-target probe with client auth.
    let probe = limnium_core::target::probe_serve_endpoint_with_tls(&url, Some("tok-tls"), &tls)
        .expect("mTLS probe");
    assert!(probe.ok, "{probe:?}");
    assert_eq!(probe.service.as_deref(), Some("limnium-serve"));
    assert_eq!(probe.manifests, 1, "{probe:?}");
    assert!(
        limnium_core::target::probe_serve_endpoint(&url, Some("tok-tls")).is_err(),
        "probe without a client certificate must fail"
    );

    // Remote restore with client auth.
    let dest = work.0.join("restored");
    let restored = limnium_core::restore_remote_with_tls(
        &url,
        Some("tok-reader"),
        Some(1),
        None,
        Some("hello.txt"),
        &dest,
        false,
        &tls,
    )
    .expect("mTLS remote restore");
    assert_eq!(restored.restore.files, 1);
    assert_eq!(
        fs::read(dest.join("hello.txt")).expect("restored hello.txt"),
        hello
    );
    let dest_plain = work.0.join("restored-plain");
    assert!(
        limnium_core::restore_remote(
            &url,
            Some("tok-reader"),
            Some(1),
            None,
            Some("hello.txt"),
            &dest_plain,
            false,
        )
        .is_err(),
        "restore without a client certificate must fail"
    );

    // Client option validation: unpaired cert, mismatched key, missing CA.
    let unpaired = ClientTlsOptions {
        ca_file: None,
        client_cert: Some(client_cert.clone()),
        client_key: None,
        kx_policy: None,
    };
    let error = limnium_core::http::HttpClient::new_with_tls(&url, None, &unpaired)
        .expect_err("unpaired client cert rejected")
        .to_string();
    assert!(
        error.contains("must be set together"),
        "unpaired options error: {error}"
    );
    let mismatched = ClientTlsOptions {
        ca_file: None,
        client_cert: Some(other_cert),
        client_key: Some(client_key.clone()),
        kx_policy: None,
    };
    let error = limnium_core::http::HttpClient::new_with_tls(&url, None, &mismatched)
        .expect_err("mismatched client key rejected")
        .to_string();
    assert!(
        error.contains("does not match the certificate"),
        "mismatched key error: {error}"
    );
    let missing = ClientTlsOptions {
        ca_file: Some(work.0.join("missing-ca.pem")),
        client_cert: Some(client_cert),
        client_key: Some(client_key),
        kx_policy: None,
    };
    let error = limnium_core::http::HttpClient::new_with_tls(&url, None, &missing)
        .expect_err("missing CA file rejected")
        .to_string();
    assert!(
        error.contains("cannot read TLS CA file"),
        "missing CA error: {error}"
    );

    server.stop();
}

#[test]
fn tls_serve_errors_are_clear_for_missing_invalid_and_mismatched_files() {
    let work = workdir("errors");
    let vault_dir = work.0.join("vault");
    let (cert, key) = write_pem_fixtures(&work.0);

    let error = start_error(&vault_dir, tls_config(Some(cert.clone()), None));
    assert!(
        error.contains("tls_key") || error.contains("--tls-key"),
        "cert-only error must name tls_key: {error}"
    );
    let error = start_error(&vault_dir, tls_config(None, Some(key.clone())));
    assert!(
        error.contains("tls_cert") || error.contains("--tls-cert"),
        "key-only error must name tls_cert: {error}"
    );

    let missing_cert = work.0.join("missing-cert.pem");
    let error = start_error(
        &vault_dir,
        tls_config(Some(missing_cert.clone()), Some(key.clone())),
    );
    assert!(
        error.contains("cannot read TLS certificate file") && error.contains("missing-cert.pem"),
        "missing cert error: {error}"
    );
    let missing_key = work.0.join("missing-key.pem");
    let error = start_error(
        &vault_dir,
        tls_config(Some(cert.clone()), Some(missing_key.clone())),
    );
    assert!(
        error.contains("cannot read TLS private key file") && error.contains("missing-key.pem"),
        "missing key error: {error}"
    );

    let bad_pem = work.0.join("not-a-cert.pem");
    fs::write(&bad_pem, "not a pem file\n").expect("bad pem");
    let error = start_error(&vault_dir, tls_config(Some(bad_pem), Some(key.clone())));
    assert!(
        error.contains("no CERTIFICATE PEM block found"),
        "invalid cert error: {error}"
    );
    let bad_key = work.0.join("not-a-key.pem");
    fs::write(&bad_key, "not a pem file\n").expect("bad key");
    let error = start_error(&vault_dir, tls_config(Some(cert.clone()), Some(bad_key)));
    assert!(
        error.contains("no private key PEM block found"),
        "invalid key error: {error}"
    );

    let encrypted = work.0.join("encrypted-key.pem");
    fs::write(
        &encrypted,
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
    )
    .expect("encrypted key");
    let error = start_error(&vault_dir, tls_config(Some(cert.clone()), Some(encrypted)));
    assert!(
        error.contains("encrypted private keys are not supported"),
        "encrypted key error: {error}"
    );

    // CA certificate paired with the leaf's different P-256 key.
    let ca_pem = work.0.join("ca-cert.pem");
    fs::write(&ca_pem, pem_block("CERTIFICATE", common::TEST_TLS_CA_DER)).expect("ca pem");
    let error = start_error(&vault_dir, tls_config(Some(ca_pem), Some(key.clone())));
    assert!(
        error.contains("does not match the certificate"),
        "mismatched key/cert error: {error}"
    );

    // Missing/invalid client CA is validated before the socket binds.
    let mut mtls_config = tls_config(Some(cert.clone()), Some(key.clone()));
    mtls_config.tls_client_ca = Some(work.0.join("missing-client-ca.pem"));
    let error = start_error(&vault_dir, mtls_config);
    assert!(
        error.contains("cannot read TLS client CA file") && error.contains("missing-client-ca.pem"),
        "missing client CA error: {error}"
    );
    let bad_ca = work.0.join("bad-client-ca.pem");
    fs::write(&bad_ca, "not a pem file\n").expect("bad client ca");
    let mut mtls_config = tls_config(Some(cert.clone()), Some(key.clone()));
    mtls_config.tls_client_ca = Some(bad_ca);
    let error = start_error(&vault_dir, mtls_config);
    assert!(
        error.contains("no CERTIFICATE PEM block found"),
        "invalid client CA error: {error}"
    );

    // A client CA requires TLS server cert/key; the require flag requires a CA.
    let mut ca_only = tls_config(None, None);
    ca_only.tls_client_ca = Some(work.0.join("client-ca.pem"));
    let error = start_error(&vault_dir, ca_only);
    assert!(
        error.contains("client CA") && error.contains("without TLS"),
        "client CA without TLS error: {error}"
    );
    let mut require_only = tls_config(Some(cert), Some(key));
    require_only.require_client_cert = true;
    let error = start_error(&vault_dir, require_only);
    assert!(
        error.contains("require_client_cert") && error.contains("tls_client_ca"),
        "require_client_cert without CA error: {error}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn mtls_serve_requires_trusted_client_certificate() {
    common::trust_test_tls_ca();
    let work = workdir("mtls");
    let vault_dir = work.0.join("vault");
    let src = work.0.join("src");
    build_vault(&vault_dir, &src);
    let (cert, key) = write_pem_fixtures(&work.0);
    let ca_path = work.0.join("client-ca.pem");
    fs::write(&ca_path, common::TEST_TLS_CLIENT_CA_PEM).expect("client ca");
    let (client_cert, client_key) = write_client_identity(
        &work.0,
        "client",
        common::TEST_TLS_CLIENT_CERT_PEM,
        common::TEST_TLS_CLIENT_KEY_PEM,
    );
    let (other_cert, other_key) = write_client_identity(
        &work.0,
        "client-2",
        common::TEST_TLS_CLIENT2_CERT_PEM,
        common::TEST_TLS_CLIENT2_KEY_PEM,
    );

    let mut config = tls_config(Some(cert), Some(key));
    config.tls_client_ca = Some(ca_path);
    let mut server = Server::start(&vault_dir, "127.0.0.1:0", config).expect("start mTLS server");
    let info = server.tls_info();
    assert!(info.enabled, "TLS enabled: {info:?}");
    assert!(info.mtls, "mTLS enabled: {info:?}");
    assert!(
        info.require_client_cert,
        "client certificate required whenever a client CA is configured: {info:?}"
    );
    assert_eq!(info.client_ca_count, 1, "one client CA loaded: {info:?}");
    assert_eq!(info.cert_chain_len, 2, "leaf + test CA chain: {info:?}");
    let url = server.url();

    // A valid client certificate plus bearer token works end to end.
    let client = HttpClient::new(&url, Some("tok-tls".to_string()))
        .expect("HTTPS client")
        .with_timeout(Duration::from_secs(10))
        .with_client_auth(&client_cert, &client_key)
        .expect("client auth files");
    assert_eq!(
        client.get("/health").expect("mTLS health").status,
        200,
        "health over mTLS"
    );
    assert_eq!(
        client.get("/catalog").expect("mTLS catalog").status,
        200,
        "catalog with valid client cert + token"
    );

    // mTLS is an additional gate: bearer authentication is still required.
    let no_token = HttpClient::new(&url, None)
        .expect("anonymous HTTPS client")
        .with_timeout(Duration::from_secs(10))
        .with_client_auth(&client_cert, &client_key)
        .expect("anonymous client auth");
    assert_eq!(
        no_token.get("/catalog").expect("anon catalog").status,
        401,
        "valid client certificate does not replace the bearer token"
    );
    assert_eq!(
        no_token.get("/health").expect("anon health").status,
        200,
        "health stays unauthenticated behind mTLS"
    );

    // No client certificate: handshake rejected, no HTTP response.
    let no_cert = HttpClient::new(&url, Some("tok-tls".to_string()))
        .expect("HTTPS client")
        .with_timeout(Duration::from_secs(10));
    let error = no_cert
        .get("/health")
        .expect_err("client without a certificate must fail");
    let message = error.to_string();
    assert!(
        !message.is_empty(),
        "missing client certificate error must not be empty"
    );

    // Client certificate signed by an untrusted CA: rejected.
    let untrusted = HttpClient::new(&url, Some("tok-tls".to_string()))
        .expect("HTTPS client")
        .with_timeout(Duration::from_secs(10))
        .with_client_auth(&other_cert, &other_key)
        .expect("untrusted client identity files are well-formed");
    let error = untrusted
        .get("/health")
        .expect_err("untrusted client certificate must fail");
    assert!(
        !error.to_string().is_empty(),
        "untrusted client certificate error must not be empty"
    );

    // Raw rustls client harness: handshake-level checks with no HTTP
    // abstraction. Valid client cert succeeds; missing cert fails.
    let client_cert_der = pem_to_der(common::TEST_TLS_CLIENT_CERT_PEM, "CERTIFICATE");
    let client_key_der = pem_to_der(common::TEST_TLS_CLIENT_KEY_PEM, "PRIVATE KEY");
    let raw_ok = raw_tls_request(
        server.local_addr(),
        "localhost",
        "/health",
        Some((&client_cert_der, &client_key_der)),
    )
    .expect("raw mTLS request with client cert");
    assert_eq!(raw_ok.status, 200, "raw mTLS health status");
    assert!(
        raw_ok.peer_cert.is_some(),
        "server presented its certificate"
    );
    assert!(
        String::from_utf8_lossy(&raw_ok.body).contains("limnium-serve"),
        "raw mTLS health body: {}",
        String::from_utf8_lossy(&raw_ok.body)
    );
    let raw_err = raw_tls_request(server.local_addr(), "localhost", "/health", None)
        .expect_err("raw client without certificate must fail");
    assert!(
        !raw_err.is_empty(),
        "raw handshake failure should explain the failure"
    );
    server.stop();
}

#[test]
fn mtls_client_ca_reload_rotates_trust_anchor() {
    common::trust_test_tls_ca();
    let work = workdir("mtls-reload");
    let vault_dir = work.0.join("vault");
    let (cert, key) = write_pem_fixtures(&work.0);
    let ca_path = work.0.join("client-ca.pem");
    fs::write(&ca_path, common::TEST_TLS_CLIENT_CA_PEM).expect("client ca 1");
    let (client1_cert, client1_key) = write_client_identity(
        &work.0,
        "client-1",
        common::TEST_TLS_CLIENT_CERT_PEM,
        common::TEST_TLS_CLIENT_KEY_PEM,
    );
    let (client2_cert, client2_key) = write_client_identity(
        &work.0,
        "client-2",
        common::TEST_TLS_CLIENT2_CERT_PEM,
        common::TEST_TLS_CLIENT2_KEY_PEM,
    );
    let mut config = tls_config(Some(cert), Some(key));
    config.tls_client_ca = Some(ca_path.clone());
    let mut server = Server::start(&vault_dir, "127.0.0.1:0", config).expect("start mTLS server");
    let url = server.url();

    let client1 = HttpClient::new(&url, Some("tok-tls".to_string()))
        .expect("client 1")
        .with_timeout(Duration::from_secs(10))
        .with_client_auth(&client1_cert, &client1_key)
        .expect("client 1 auth");
    assert_eq!(
        client1.get("/health").expect("client 1 health").status,
        200,
        "client cert from trusted CA 1 accepted"
    );
    let client2 = HttpClient::new(&url, Some("tok-tls".to_string()))
        .expect("client 2")
        .with_timeout(Duration::from_secs(10))
        .with_client_auth(&client2_cert, &client2_key)
        .expect("client 2 auth");
    assert!(
        client2.get("/health").is_err(),
        "client cert from untrusted CA 2 rejected before rotation"
    );

    // Rewrite the client CA file to CA 2 and bump mtime.
    fs::write(&ca_path, common::TEST_TLS_CLIENT_CA2_PEM).expect("client ca 2");
    bump_mtime(&ca_path);

    let client2_after = HttpClient::new(&url, Some("tok-tls".to_string()))
        .expect("client 2 after")
        .with_timeout(Duration::from_secs(10))
        .with_client_auth(&client2_cert, &client2_key)
        .expect("client 2 auth after");
    assert_eq!(
        client2_after
            .get("/health")
            .expect("client 2 health after rotation")
            .status,
        200,
        "client CA reload accepts the new CA without restart"
    );
    let client1_after = HttpClient::new(&url, Some("tok-tls".to_string()))
        .expect("client 1 after")
        .with_timeout(Duration::from_secs(10))
        .with_client_auth(&client1_cert, &client1_key)
        .expect("client 1 auth after");
    assert!(
        client1_after.get("/health").is_err(),
        "old CA client is rejected after client CA rotation"
    );
    let info = server.tls_info();
    assert_eq!(info.reloads, 1, "one successful client CA reload: {info:?}");
    assert_eq!(info.reload_failures, 0, "no reload failures: {info:?}");
    assert_eq!(info.client_ca_count, 1, "one client CA anchor: {info:?}");
    server.stop();
}

#[test]
fn tls_reload_serves_new_certificate_and_keeps_old_on_error() {
    common::trust_test_tls_ca();
    let work = workdir("reload");
    let vault_dir = work.0.join("vault");
    let (cert, key) = write_pem_fixtures(&work.0);
    let config = tls_config(Some(cert.clone()), Some(key.clone()));
    let mut server = Server::start(&vault_dir, "127.0.0.1:0", config).expect("start TLS server");
    let addr = server.local_addr();
    let url = server.url();

    // Baseline: leaf cert presented.
    let client = HttpClient::new(&url, Some("tok-tls".to_string())).expect("TLS client");
    assert_eq!(client.get("/health").expect("health").status, 200);
    let before = server.tls_info();
    assert_eq!(before.reloads, 0, "no reloads before files change");
    assert_eq!(before.cert_chain_len, 2, "leaf + test CA chain initially");
    let initial = raw_tls_request(addr, "localhost", "/health", None).expect("raw baseline");
    assert_eq!(initial.status, 200, "baseline raw health status");
    assert_eq!(
        initial.peer_cert.as_deref(),
        Some(common::TEST_TLS_LEAF_DER),
        "initial leaf certificate served"
    );

    // Rotate to the second test server cert/key (distinct certificate,
    // different size and key material).
    let rotated_cert_pem = common::TEST_TLS_LEAF2_PEM;
    let rotated_key_pem = common::TEST_TLS_LEAF2_KEY_PEM;
    fs::write(&cert, rotated_cert_pem).expect("write rotated cert");
    fs::write(&key, rotated_key_pem).expect("write rotated key");
    bump_mtime(&cert);
    bump_mtime(&key);
    let expected_rotated_der = pem_to_der(rotated_cert_pem, "CERTIFICATE");
    let rotated = raw_tls_request(addr, "localhost", "/health", None).expect("raw after rotation");
    assert_eq!(rotated.status, 200, "rotated raw health status");
    assert_eq!(
        rotated.peer_cert.as_deref(),
        Some(expected_rotated_der.as_slice()),
        "new certificate served after file change without restart"
    );
    let after = server.tls_info();
    assert_eq!(after.reloads, 1, "one successful reload: {after:?}");
    assert_eq!(after.reload_failures, 0, "no failed reloads: {after:?}");
    assert_eq!(
        after.cert_chain_len, 1,
        "reloaded single-cert chain reflected in info: {after:?}"
    );
    assert!(
        after.last_reload_error.is_none(),
        "no error after successful reload: {after:?}"
    );

    // Invalid update (rotated cert + leaf key mismatch): keep the old
    // configuration, surface the warning, do not crash.
    fs::write(
        &key,
        pem_block("PRIVATE KEY", common::TEST_TLS_LEAF_KEY_DER),
    )
    .expect("write mismatched key");
    bump_mtime(&key);
    let still_old =
        raw_tls_request(addr, "localhost", "/health", None).expect("raw with failed reload");
    assert_eq!(still_old.status, 200, "old config keeps serving");
    assert_eq!(
        still_old.peer_cert.as_deref(),
        Some(expected_rotated_der.as_slice()),
        "previous certificate kept after failed reload"
    );
    let after_error = server.tls_info();
    assert_eq!(
        after_error.reload_failures, 1,
        "failed reload recorded: {after_error:?}"
    );
    assert_eq!(
        after_error.reloads, 1,
        "failed reload does not count as success: {after_error:?}"
    );
    assert!(
        after_error
            .last_reload_error
            .as_deref()
            .is_some_and(|message| message.contains("does not match the certificate")),
        "reload warning surfaced: {after_error:?}"
    );
    server.stop();
}
