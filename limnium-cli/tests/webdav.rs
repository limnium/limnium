//! End-to-end `WebDAV` snapshot-bridge + bandwidth-limit tests (#97):
//! PROPFIND depth 0/1, GET/HEAD with ranges, auth (bearer + basic +
//! anonymous loopback), read-only refusal, snapshot/version path
//! mapping, traversal rejection, and measured throttling.

use std::io::{BufRead, BufReader};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use limnium_core::http::{HttpClient, HttpResponse};
use limnium_core::serve::{HostConfig, ServeConfig};
use limnium_core::{RateLimitConfig, SnapshotOptions, Vault};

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
        "limnium-webdav-test-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    TempDir(dir)
}

/// Incompressible pseudo-random payload (xorshift).
fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push((state & 0xFF) as u8);
    }
    out
}

struct Fixture {
    notes_v1: Vec<u8>,
    notes_v2: Vec<u8>,
    nested: Vec<u8>,
    big: Vec<u8>,
}

fn build_vault(vault: &Path, work: &Path) -> Fixture {
    let src = work.join("src");
    std::fs::create_dir_all(src.join("dir")).expect("src dir");
    let notes_v1 = b"hello world\n".to_vec();
    let notes_v2 = b"hello brave new world\n".to_vec();
    let nested = b"nested content\n".to_vec();
    let big = pattern(200_000, 7);
    std::fs::write(src.join("notes.txt"), &notes_v1).expect("write v1");
    std::fs::write(src.join("dir/nested.txt"), &nested).expect("write nested");
    std::fs::write(src.join("big.bin"), &big).expect("write big");
    std::fs::write(src.join("empty.txt"), b"").expect("write empty");

    let mut vault_obj = Vault::open(vault).expect("open vault");
    vault_obj
        .snapshot(&src, "t1", &SnapshotOptions::default())
        .expect("snap 1");
    vault_obj.checkpoint().expect("checkpoint 1");
    std::fs::write(src.join("notes.txt"), &notes_v2).expect("write v2");
    std::fs::write(src.join("added.txt"), b"added later\n").expect("write added");
    vault_obj
        .snapshot(&src, "t1", &SnapshotOptions::default())
        .expect("snap 2");
    vault_obj.checkpoint().expect("checkpoint 2");
    Fixture {
        notes_v1,
        notes_v2,
        nested,
        big,
    }
}

struct ServerProc {
    child: Child,
    url: String,
}

impl Drop for ServerProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_server_with(vault: &Path, config: &ServeConfig, extra: &[&str]) -> ServerProc {
    std::fs::create_dir_all(vault).expect("serve vault dir");
    config.save(vault).expect("save serve.json");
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
        if let Some(mut se) = child.stderr.take() {
            use std::io::Read as _;
            let _ = se.read_to_string(&mut err);
        }
        panic!("limnium serve exited before listening: {err}");
    }
    let value: serde_json::Value = serde_json::from_str(line.trim()).expect("serve json line");
    let url = value["url"].as_str().expect("url field").to_string();
    ServerProc { child, url }
}

fn token_config() -> ServeConfig {
    let mut config = ServeConfig::default();
    config.hosts.insert(
        "laptop".to_string(),
        HostConfig {
            token: "tok-laptop".to_string(),
            quota_bytes: None,
        },
    );
    config
}

fn client(url: &str, token: Option<&str>) -> HttpClient {
    HttpClient::new(url, token.map(str::to_string)).expect("client")
}

fn propfind(client: &HttpClient, path: &str, depth: Option<&str>) -> HttpResponse {
    let headers = depth
        .map(|d| vec![("Depth".to_string(), d.to_string())])
        .unwrap_or_default();
    client
        .request_raw("PROPFIND", path, &headers, None)
        .expect("PROPFIND")
}

fn body_text(resp: &HttpResponse) -> String {
    resp.body_text()
}

fn http_request(addr: &str, request: &str, body: &[u8]) -> std::io::Result<(u16, String)> {
    use std::io::{Read as _, Write as _};
    let mut stream = TcpStream::connect(addr)?;
    stream.write_all(request.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line)?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = vec![0u8; content_length];
    reader.read_exact(&mut body)?;
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

fn vault_file_count(vault: &Path) -> usize {
    fn walk(dir: &Path, count: &mut usize) {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    if path.file_name().and_then(|n| n.to_str()) == Some("hydration") {
                        continue;
                    }
                    walk(&path, count);
                } else {
                    *count += 1;
                }
            }
        }
    }
    let mut count = 0;
    walk(vault, &mut count);
    count
}

#[test]
#[allow(clippy::too_many_lines)]
fn webdav_listing_get_head_ranges_and_readonly() {
    let work = workdir("core");
    let vault = work.0.join("vault");
    let fx = build_vault(&vault, &work.0);
    let server = start_server_with(&vault, &token_config(), &["--webdav"]);
    let client = client(&server.url, Some("tok-laptop"));

    // OPTIONS advertises DAV 1 and the read-only method set.
    let options = client.request_raw("OPTIONS", "/dav/", &[], None).unwrap();
    assert_eq!(options.status, 200);
    assert_eq!(options.header("dav"), Some("1"));
    let allow = options.header("allow").unwrap_or_default();
    for method in ["OPTIONS", "GET", "HEAD", "PROPFIND"] {
        assert!(allow.contains(method), "Allow missing {method}: {allow}");
    }

    // PROPFIND depth 0 on the root: only the root resource.
    let root0 = propfind(&client, "/dav/", Some("0"));
    assert_eq!(root0.status, 207);
    assert_eq!(
        root0.header("content-type").map(str::to_string).as_deref(),
        Some("application/xml; charset=utf-8")
    );
    let root0_body = body_text(&root0);
    assert!(
        root0_body.contains("<D:href>/dav/</D:href>"),
        "{root0_body}"
    );
    assert!(root0_body.contains("<D:collection/>"), "{root0_body}");
    assert!(!root0_body.contains("/dav/snapshots/"));

    // PROPFIND depth 1 on the root lists snapshots/, latest/, versions/.
    let root1 = body_text(&propfind(&client, "/dav/", Some("1")));
    for href in ["/dav/snapshots/", "/dav/latest/", "/dav/versions/"] {
        assert!(
            root1.contains(&format!("<D:href>{href}</D:href>")),
            "{root1}"
        );
    }

    // Snapshot listing maps seq 1 and 2 to zero-padded collection names.
    let snapshot_listing = body_text(&propfind(&client, "/dav/snapshots/", Some("1")));
    assert!(
        snapshot_listing.contains("<D:href>/dav/snapshots/00000001/</D:href>"),
        "{snapshot_listing}"
    );
    assert!(
        snapshot_listing.contains("<D:href>/dav/snapshots/00000002/</D:href>"),
        "{snapshot_listing}"
    );

    // Depth 1 on a snapshot root lists its children with sizes.
    let first_listing = body_text(&propfind(&client, "/dav/snapshots/00000001/", Some("1")));
    for href in [
        "/dav/snapshots/00000001/notes.txt",
        "/dav/snapshots/00000001/big.bin",
        "/dav/snapshots/00000001/dir/",
        "/dav/snapshots/00000001/empty.txt",
    ] {
        assert!(
            first_listing.contains(&format!("<D:href>{href}</D:href>")),
            "{href} missing: {first_listing}"
        );
    }
    assert!(
        first_listing.contains(&format!(
            "<D:getcontentlength>{}</D:getcontentlength>",
            fx.big.len()
        )),
        "{first_listing}"
    );
    // Snapshot 2 has the extra file; snapshot 1 does not.
    let second_listing = body_text(&propfind(&client, "/dav/snapshots/00000002/", Some("1")));
    assert!(
        second_listing.contains("/dav/snapshots/00000002/added.txt"),
        "{second_listing}"
    );
    assert!(!first_listing.contains("added.txt"));

    // Nested directory listing.
    let nested = body_text(&propfind(
        &client,
        "/dav/snapshots/00000001/dir/",
        Some("1"),
    ));
    assert!(
        nested.contains("<D:href>/dav/snapshots/00000001/dir/nested.txt</D:href>"),
        "{nested}"
    );

    // Depth 0 on a file reports its size and content type.
    let notes_prop = body_text(&propfind(
        &client,
        "/dav/snapshots/00000001/notes.txt",
        Some("0"),
    ));
    assert!(
        notes_prop.contains("<D:href>/dav/snapshots/00000001/notes.txt</D:href>"),
        "{notes_prop}"
    );
    assert!(
        notes_prop.contains(&format!(
            "<D:getcontentlength>{}</D:getcontentlength>",
            fx.notes_v1.len()
        )),
        "{notes_prop}"
    );

    // GET returns exact bytes from snapshot 1 and snapshot 2.
    let get1 = client.get("/dav/snapshots/00000001/notes.txt").unwrap();
    assert_eq!(get1.status, 200);
    assert_eq!(get1.body, fx.notes_v1);
    assert_eq!(get1.header("accept-ranges"), Some("bytes"));
    let get2 = client.get("/dav/snapshots/00000002/notes.txt").unwrap();
    assert_eq!(get2.body, fx.notes_v2);
    let nested_get = client
        .get("/dav/snapshots/00000001/dir/nested.txt")
        .unwrap();
    assert_eq!(nested_get.body, fx.nested);
    let empty_get = client.get("/dav/snapshots/00000001/empty.txt").unwrap();
    assert_eq!(empty_get.status, 200);
    assert_eq!(empty_get.body, Vec::<u8>::new());
    assert_eq!(empty_get.header("content-length"), Some("0"));

    // latest/ aliases the newest snapshot.
    let latest = client.get("/dav/latest/notes.txt").unwrap();
    assert_eq!(latest.status, 200);
    assert_eq!(latest.body, fx.notes_v2);
    assert!(body_text(&propfind(&client, "/dav/latest/", Some("0")))
        .contains("<D:href>/dav/latest/</D:href>"));

    // Full GET of the big file, then ranges.
    let full = client.get("/dav/snapshots/00000001/big.bin").unwrap();
    assert_eq!(full.status, 200);
    assert_eq!(full.body, fx.big);
    let ranged = client
        .request_raw(
            "GET",
            "/dav/snapshots/00000001/big.bin",
            &[("Range".to_string(), "bytes=100-199".to_string())],
            None,
        )
        .unwrap();
    assert_eq!(ranged.status, 206);
    assert_eq!(ranged.body, &fx.big[100..=199]);
    assert_eq!(
        ranged.header("content-range"),
        Some(format!("bytes 100-199/{}", fx.big.len()).as_str())
    );
    assert_eq!(ranged.header("content-length"), Some("100"));

    let suffix = client
        .request_raw(
            "GET",
            "/dav/snapshots/00000001/big.bin",
            &[("Range".to_string(), "bytes=-16".to_string())],
            None,
        )
        .unwrap();
    assert_eq!(suffix.status, 206);
    assert_eq!(suffix.body, &fx.big[fx.big.len() - 16..]);

    let unsat = client
        .request_raw(
            "GET",
            "/dav/snapshots/00000001/big.bin",
            &[("Range".to_string(), "bytes=999999-".to_string())],
            None,
        )
        .unwrap();
    assert_eq!(unsat.status, 416);
    assert_eq!(
        unsat.header("content-range"),
        Some(format!("bytes */{}", fx.big.len()).as_str())
    );

    // HEAD reports the logical length without a body.
    let head = client
        .request_raw("HEAD", "/dav/snapshots/00000001/big.bin", &[], None)
        .unwrap();
    assert_eq!(head.status, 200);
    assert!(head.body.is_empty(), "expected empty");
    assert_eq!(
        head.header("content-length"),
        Some(fx.big.len().to_string().as_str())
    );
    let head_range = client
        .request_raw(
            "HEAD",
            "/dav/snapshots/00000001/big.bin",
            &[("Range".to_string(), "bytes=50-99".to_string())],
            None,
        )
        .unwrap();
    assert_eq!(head_range.status, 206);
    assert!(head_range.body.is_empty(), "expected empty");
    assert_eq!(head_range.header("content-length"), Some("50"));
    assert_eq!(
        head_range.header("content-range"),
        Some(format!("bytes 50-99/{}", fx.big.len()).as_str())
    );

    // GET on a directory returns an HTML listing.
    let dir_get = client.get("/dav/snapshots/00000001/dir/").unwrap();
    assert_eq!(dir_get.status, 200);
    assert!(dir_get
        .header("content-type")
        .unwrap_or_default()
        .contains("text/html"));
    assert!(body_text(&dir_get).contains("nested.txt"));

    // Depth infinity is refused with a DAV error body.
    let infinite = propfind(&client, "/dav/", Some("infinity"));
    assert_eq!(infinite.status, 403);
    assert!(body_text(&infinite).contains("propfind-finite-depth"));

    // Read-only: every mutating method is refused and nothing changes.
    let before = vault_file_count(&vault);
    let addr = server
        .url
        .strip_prefix("http://")
        .unwrap_or(&server.url)
        .to_string();
    for method in [
        "PUT",
        "DELETE",
        "MKCOL",
        "MOVE",
        "COPY",
        "PROPPATCH",
        "LOCK",
        "UNLOCK",
        "POST",
        "PATCH",
    ] {
        let resp = client
            .request_raw(
                method,
                "/dav/snapshots/00000001/notes.txt",
                &[("Destination".to_string(), "/dav/x".to_string())],
                Some(b"overwrite attempt"),
            )
            .unwrap();
        assert_eq!(
            resp.status,
            405,
            "{method} must be refused: {}",
            resp.body_text()
        );
        assert_eq!(
            resp.header("allow"),
            Some("OPTIONS, GET, HEAD, PROPFIND"),
            "{method}"
        );
        assert!(
            resp.body_text().contains("read-only"),
            "{method}: {}",
            resp.body_text()
        );
    }
    // Raw socket attempt (bypasses HttpClient header defaults).
    let raw_put = format!(
        "PUT /dav/snapshots/00000001/injected.txt HTTP/1.1\r\nHost: {addr}\r\n\
         Authorization: Bearer tok-laptop\r\nContent-Length: 4\r\nConnection: close\r\n\r\n"
    );
    let (code, _) = http_request(&addr, &raw_put, b"evil").unwrap();
    assert_eq!(code, 405);
    assert_eq!(
        vault_file_count(&vault),
        before,
        "no vault files created or removed"
    );
    let after_get = client.get("/dav/snapshots/00000001/notes.txt").unwrap();
    assert_eq!(after_get.body, fx.notes_v1, "snapshot content unchanged");
    let after_snap = body_text(&propfind(&client, "/dav/snapshots/", Some("1")));
    assert!(
        after_snap.contains("/dav/snapshots/00000002/"),
        "{after_snap}"
    );
    assert!(!after_snap.contains("00000003"), "{after_snap}");
}

#[test]
fn webdav_versions_and_path_traversal() {
    let work = workdir("versions");
    let vault = work.0.join("vault");
    let fx = build_vault(&vault, &work.0);
    let server = start_server_with(&vault, &token_config(), &["--webdav"]);
    let client = client(&server.url, Some("tok-laptop"));

    // Versions root lists the path namespace.
    let vroot = body_text(&propfind(&client, "/dav/versions/", Some("1")));
    for href in [
        "/dav/versions/notes.txt/",
        "/dav/versions/big.bin/",
        "/dav/versions/dir/",
        "/dav/versions/added.txt/",
    ] {
        assert!(
            vroot.contains(&format!("<D:href>{href}</D:href>")),
            "{href} missing: {vroot}"
        );
    }
    let dir_versions = body_text(&propfind(&client, "/dav/versions/dir/", Some("1")));
    assert!(
        dir_versions.contains("<D:href>/dav/versions/dir/nested.txt/</D:href>"),
        "{dir_versions}"
    );

    // A file-version collection lists every snapshot sequence.
    let notes_versions = body_text(&propfind(&client, "/dav/versions/notes.txt/", Some("1")));
    assert!(
        notes_versions.contains("<D:href>/dav/versions/notes.txt/00000001</D:href>"),
        "{notes_versions}"
    );
    assert!(
        notes_versions.contains("<D:href>/dav/versions/notes.txt/00000002</D:href>"),
        "{notes_versions}"
    );
    assert!(
        notes_versions.contains(&format!(
            "<D:getcontentlength>{}</D:getcontentlength>",
            fx.notes_v1.len()
        )),
        "{notes_versions}"
    );

    // Version files return the historical bytes.
    let old = client.get("/dav/versions/notes.txt/00000001").unwrap();
    assert_eq!(old.status, 200);
    assert_eq!(old.body, fx.notes_v1);
    let new = client.get("/dav/versions/notes.txt/00000002").unwrap();
    assert_eq!(new.body, fx.notes_v2);
    let nested = client.get("/dav/versions/dir/nested.txt/00000001").unwrap();
    assert_eq!(nested.body, fx.nested);
    // A snapshot that does not contain the path is a 404.
    let missing = client.get("/dav/versions/added.txt/00000001").unwrap();
    assert_eq!(missing.status, 404);
    assert_eq!(
        client
            .get("/dav/versions/notes.txt/00000099")
            .unwrap()
            .status,
        404
    );
    assert_eq!(
        client.get("/dav/versions/no-such-file/").unwrap().status,
        404
    );

    // Path traversal and malformed paths never reach the filesystem.
    for path in [
        "/dav/snapshots/00000001/../../etc/passwd",
        "/dav/snapshots/00000001/%2e%2e/%2e%2e/etc/passwd",
        "/dav/snapshots/00000001/dir/../notes.txt",
        "/dav/versions/../snapshots/00000001/notes.txt",
        "/dav/snapshots/00000001/a%2fb",
        "/dav/snapshots/00000001/a\\b",
    ] {
        let resp = client.get(path).unwrap();
        assert!(
            resp.status == 400 || resp.status == 404,
            "{path} returned {}",
            resp.status
        );
    }
    assert_eq!(client.get("/dav/snapshots/00000999/").unwrap().status, 404);
    assert_eq!(client.get("/dav/nope").unwrap().status, 404);
    // Range on an empty file is unsatisfiable.
    let empty_range = client
        .request_raw(
            "GET",
            "/dav/snapshots/00000001/empty.txt",
            &[("Range".to_string(), "bytes=0-0".to_string())],
            None,
        )
        .unwrap();
    assert_eq!(empty_range.status, 416);
}

#[test]
fn webdav_auth_bearer_basic_and_anonymous_loopback() {
    let work = workdir("auth");
    let vault = work.0.join("vault");
    build_vault(&vault, &work.0);
    let server = start_server_with(&vault, &token_config(), &["--webdav"]);

    // Unauthenticated reads are refused.
    let anon = client(&server.url, None);
    assert_eq!(propfind(&anon, "/dav/", Some("1")).status, 401);
    assert_eq!(
        anon.get("/dav/snapshots/00000001/notes.txt")
            .unwrap()
            .status,
        401
    );
    assert_eq!(
        propfind(&client(&server.url, Some("wrong")), "/dav/", Some("0")).status,
        401
    );
    let challenge = propfind(&anon, "/dav/", Some("0"));
    assert!(challenge
        .headers
        .iter()
        .any(|(k, v)| k == "www-authenticate" && v.starts_with("Bearer")));
    assert!(challenge
        .headers
        .iter()
        .any(|(k, v)| k == "www-authenticate" && v.starts_with("Basic")));

    // Bearer token works.
    let bearer = client(&server.url, Some("tok-laptop"));
    assert_eq!(propfind(&bearer, "/dav/", Some("1")).status, 207);

    // Basic auth with the token as password works (Finder/curl style).
    let basic = client(&server.url, None);
    let encoded = limnium_cli::ipc::base64_encode(b"dav:tok-laptop");
    let auth_header = vec![("Authorization".to_string(), format!("Basic {encoded}"))];
    let resp = basic
        .request_raw("PROPFIND", "/dav/", &auth_header, None)
        .unwrap();
    assert_eq!(resp.status, 207, "{}", resp.body_text());
    let wrong_basic = limnium_cli::ipc::base64_encode(b"dav:not-a-token");
    let resp = basic
        .request_raw(
            "GET",
            "/dav/snapshots/00000001/notes.txt",
            &[("Authorization".to_string(), format!("Basic {wrong_basic}"))],
            None,
        )
        .unwrap();
    assert_eq!(resp.status, 401);

    // The default (no --webdav) server has no /dav tree.
    let plain = start_server_with(&vault, &token_config(), &[]);
    let plain_client = client(&plain.url, Some("tok-laptop"));
    assert_eq!(plain_client.get("/dav/").unwrap().status, 404);

    // Anonymous WebDAV without tokens works on loopback.
    let anon_vault = work.0.join("anon-vault");
    build_vault(&anon_vault, &work.0.join("anon"));
    let anon_server = start_server_with(&anon_vault, &ServeConfig::default(), &["--webdav"]);
    let anon_client = client(&anon_server.url, None);
    assert_eq!(
        anon_client
            .get("/dav/snapshots/00000001/notes.txt")
            .unwrap()
            .status,
        200
    );
    // Anonymous mode covers the read-only /dav tree only; the mutating
    // serve API still requires a token.
    assert_eq!(anon_client.get("/catalog").unwrap().status, 401);
    assert_eq!(
        anon_client
            .put("/slabs/slab-0-anon.bin", b"x", &[])
            .unwrap()
            .status,
        401
    );

    // Anonymous WebDAV on a non-loopback bind is refused at startup.
    let refused = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .arg("--vault")
        .arg(&anon_vault)
        .arg("serve")
        .args(["--webdav", "--bind", "0.0.0.0:0"])
        .output()
        .expect("spawn serve");
    assert!(
        !refused.status.success(),
        "non-loopback anonymous serve must fail"
    );
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("loopback"), "stderr: {stderr}");
}

#[test]
fn webdav_download_throttle_measured() {
    let work = workdir("throttle");
    let vault = work.0.join("vault");
    let src = work.0.join("src");
    std::fs::create_dir_all(&src).unwrap();
    let payload = pattern(65_536, 42);
    std::fs::write(src.join("data.bin"), &payload).unwrap();
    let mut vault_obj = Vault::open(&vault).unwrap();
    vault_obj
        .snapshot(&src, "t", &SnapshotOptions::default())
        .unwrap();
    vault_obj.checkpoint().unwrap();
    drop(vault_obj);

    // 64 KiB at 256 KiB/s with an 8 KiB burst: (65536 - 8192) / 262144 ≈ 219 ms.
    let mut config = token_config();
    config.limits = RateLimitConfig {
        download_bps: Some(262_144),
        burst_bytes: Some(8_192),
        ..RateLimitConfig::default()
    };
    let server = start_server_with(&vault, &config, &["--webdav"]);
    let slow = client(&server.url, Some("tok-laptop"));
    let started = Instant::now();
    let resp = slow.get("/dav/snapshots/00000001/data.bin").unwrap();
    let elapsed = started.elapsed();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, payload);
    assert!(
        elapsed >= Duration::from_millis(150),
        "download throttle not applied: {elapsed:?}"
    );
    // A small ranged read after the budget is paid still respects pacing;
    // just verify the range works on the throttled server.
    let ranged = slow
        .request_raw(
            "GET",
            "/dav/snapshots/00000001/data.bin",
            &[("Range".to_string(), "bytes=0-15".to_string())],
            None,
        )
        .unwrap();
    assert_eq!(ranged.status, 206);
    assert_eq!(ranged.body, &payload[..16]);

    // Unlimited server serves the same object promptly (sanity bound).
    let fast_server = start_server_with(&vault, &token_config(), &["--webdav"]);
    let fast_client = client(&fast_server.url, Some("tok-laptop"));
    let started = Instant::now();
    let fast = fast_client.get("/dav/snapshots/00000001/data.bin").unwrap();
    assert_eq!(fast.body, payload);
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn serve_and_agent_bandwidth_flags_throttle() {
    let work = workdir("agent-throttle");
    let vault = work.0.join("vault");
    let server = start_server_with(
        &vault,
        &token_config(),
        &["--upload-bps", "262144", "--burst-bytes", "8192"],
    );
    let url = server.url.clone();
    let client = client(&url, Some("tok-laptop"));

    // Server-side upload throttle: a 64 KiB PUT is paced while reading.
    let payload = pattern(65_536, 9);
    let started = Instant::now();
    let resp = client
        .put("/slabs/slab-0-throttled.bin", &payload, &[])
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(resp.status, 201, "{}", resp.body_text());
    assert!(
        elapsed >= Duration::from_millis(150),
        "serve upload throttle not applied: {elapsed:?}"
    );
    assert_eq!(
        client.get("/slabs/slab-0-throttled.bin").unwrap().body,
        payload
    );

    // Agent-side upload throttle (`--upload-bps`): the push is paced.
    let src = work.0.join("src");
    std::fs::create_dir_all(&src).unwrap();
    let big = pattern(65_536, 11);
    std::fs::write(src.join("big.bin"), &big).unwrap();
    let started = Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .env_remove("LIMNIUM_VAULT")
        .args(["--json", "--vault", &url, "agent"])
        .arg("--source")
        .arg(&src)
        .arg("--token")
        .arg("tok-laptop")
        .arg("--tag")
        .arg("slow")
        .arg("--staging")
        .arg(work.0.join("staging"))
        .args(["--upload-bps", "262144", "--burst-bytes", "8192"])
        .output()
        .expect("run agent");
    let elapsed = started.elapsed();
    assert!(
        out.status.success(),
        "agent failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("agent json");
    assert!(
        report["uploaded_bytes"].as_u64().unwrap_or(0) > 0,
        "{report}"
    );
    assert!(
        elapsed >= Duration::from_millis(150),
        "agent upload throttle not applied: {elapsed:?}"
    );
}
