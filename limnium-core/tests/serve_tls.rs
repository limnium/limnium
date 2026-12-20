//! End-to-end in-process TLS (`limnium serve --tls-cert/--tls-key`)
//! tests against the static test-only localhost certificate fixtures.
//! Every server binds `127.0.0.1:0`; no external network or real
//! certificates are used.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use limnium_core::agent::push_vault_to_serve;
use limnium_core::http::HttpClient;
use limnium_core::serve::{
    CatalogReply, HostConfig, LocateReply, LocateRequest, ServeConfig, Server,
};
use limnium_core::target::probe_serve_endpoint;
use limnium_core::{RateLimitConfig, SnapshotOptions, Vault};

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
    let error = start_error(&vault_dir, tls_config(Some(ca_pem), Some(key)));
    assert!(
        error.contains("does not match the certificate"),
        "mismatched key/cert error: {error}"
    );
}
