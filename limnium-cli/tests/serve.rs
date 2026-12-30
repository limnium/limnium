//! End-to-end serve/agent/remote-restore tests (#30): append-only
//! enforcement, ranged reads, quotas and stats persistence, concurrent
//! agents, and a bounded-bytes remote single-file restore.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use limnium_core::http::HttpClient;
use limnium_core::serve::{CatalogReply, HostConfig, ServeConfig, ServeStats, STATS_FILE};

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
        "limnium-serve-test-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    TempDir(dir)
}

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

struct ServerProc {
    child: Child,
    url: String,
}

impl ServerProc {
    fn addr(&self) -> &str {
        self.url.strip_prefix("http://").unwrap_or(&self.url)
    }
}

impl Drop for ServerProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_server(vault: &Path, config: &ServeConfig) -> ServerProc {
    std::fs::create_dir_all(vault).expect("serve vault dir");
    config.save(vault).expect("save serve.json");
    let mut child = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .arg("--json")
        .arg("--vault")
        .arg(vault)
        .arg("serve")
        .args(["--bind", "127.0.0.1:0"])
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
            let _ = se.read_to_string(&mut err);
        }
        panic!("limnium serve exited before listening: {err}");
    }
    let value: serde_json::Value = serde_json::from_str(line.trim()).expect("serve json line");
    let url = value["url"].as_str().expect("url field").to_string();
    ServerProc { child, url }
}

fn agent_command(url: &str, src: &Path, token: &str, tag: &str, staging: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_limnium"));
    cmd.env_remove("LIMNIUM_VAULT")
        .arg("--vault")
        .arg(url)
        .arg("agent")
        .arg("--source")
        .arg(src)
        .arg("--token")
        .arg(token)
        .arg("--tag")
        .arg(tag)
        .arg("--staging")
        .arg(staging);
    cmd
}

fn agent_json_command(url: &str, src: &Path, token: &str, tag: &str, staging: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_limnium"));
    cmd.env_remove("LIMNIUM_VAULT")
        .arg("--json")
        .arg("--vault")
        .arg(url)
        .arg("agent")
        .arg("--source")
        .arg(src)
        .arg("--token")
        .arg(token)
        .arg("--tag")
        .arg(tag)
        .arg("--staging")
        .arg(staging);
    cmd
}

fn restore_command(url: &str, token: &str, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_limnium"));
    cmd.env_remove("LIMNIUM_VAULT")
        .arg("--json")
        .arg("restore")
        .arg("1")
        .arg("--from")
        .arg(url)
        .arg("--token")
        .arg(token)
        .args(args);
    cmd
}

fn read_stats(vault: &Path) -> ServeStats {
    let text = std::fs::read_to_string(vault.join(STATS_FILE)).unwrap_or_default();
    serde_json::from_str(&text).unwrap_or_default()
}

fn raw_http(addr: &str, request: &str, body: &[u8]) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect raw");
    stream.write_all(request.as_bytes()).expect("write head");
    stream.write_all(body).expect("write body");
    stream.flush().expect("flush");
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim_end();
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
    reader
        .read_exact(&mut body)
        .expect("read generated response");
    (status, body)
}

fn base_config() -> ServeConfig {
    let mut config = ServeConfig::default();
    config.hosts.insert(
        "laptop".to_string(),
        HostConfig {
            token: "tok-laptop".to_string(),
            quota_bytes: Some(1_000_000),
        },
    );
    config.hosts.insert(
        "tiny".to_string(),
        HostConfig {
            token: "tok-tiny".to_string(),
            quota_bytes: Some(8),
        },
    );
    config.hosts.insert(
        "reader".to_string(),
        HostConfig {
            token: "tok-reader".to_string(),
            quota_bytes: None,
        },
    );
    config
}

fn check_auth(server: &ServerProc, vault: &Path) -> HttpClient {
    let url = server.url.clone();
    let addr = server.addr().to_string();
    // Fresh stats: every configured host is seeded at zero requests.
    let initial_stats = read_stats(vault);
    assert_eq!(
        initial_stats.hosts.len(),
        3,
        "configured hosts are seeded: {initial_stats:?}"
    );
    assert!(initial_stats.hosts.values().all(|host| host.requests == 0));
    // Unauthenticated / unknown-token requests are refused.
    let anon = HttpClient::new(&url, None).unwrap();
    assert_eq!(anon.get("/catalog").unwrap().status, 401);
    assert_eq!(
        anon.get("/health").unwrap().status,
        200,
        "health probe is unauthenticated"
    );
    let bad = HttpClient::new(&url, Some("not-a-token".to_string())).unwrap();
    assert_eq!(bad.get("/catalog").unwrap().status, 401);

    // Wrong schemes, near-miss tokens, and tokens in the query string
    // never authenticate; 401 bodies never echo the credential.
    for header in [
        "Authorization: Basic tok-laptop",
        "Authorization: Bearer not-a-token",
        "Authorization: Bearer tok-laptop-extra",
        "Authorization: Bearer TOK-LAPTOP",
        "Authorization: tok-laptop",
    ] {
        let request = format!(
            "GET /catalog HTTP/1.1\r\nHost: {addr}\r\n{header}\r\nConnection: close\r\n\r\n"
        );
        let (status, body) = raw_http(&addr, &request, &[]);
        assert_eq!(status, 401, "header {header:?}");
        let text = String::from_utf8_lossy(&body);
        assert!(
            !text.contains("tok-"),
            "401 must not echo credentials: {text}"
        );
    }
    let query_token = format!(
        "GET /catalog?token=tok-laptop HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    );
    let (status, _) = raw_http(&addr, &query_token, &[]);
    assert_eq!(status, 401, "query-string tokens must not authenticate");

    // Every protected route requires auth, including read, write, and
    // DELETE (auth is checked before routing, so DELETE is 401 not 405).
    for (line, body) in [
        ("GET /index", &b""[..]),
        ("GET /locate?drop=abc", &b""[..]),
        ("POST /locate", &b"{}"[..]),
        ("PUT /slabs/slab-0-auth.bin", &b"x"[..]),
        ("DELETE /slabs/slab-0-auth.bin", &b""[..]),
    ] {
        let headers = if body.is_empty() {
            String::new()
        } else {
            format!("Content-Length: {}\r\n", body.len())
        };
        let request =
            format!("{line} HTTP/1.1\r\nHost: {addr}\r\n{headers}Connection: close\r\n\r\n");
        let (status, _) = raw_http(&addr, &request, body);
        assert_eq!(status, 401, "{line} must require authentication");
    }

    // Refused credentials never reach routing or host stats: before any
    // authenticated request, every host's request count is still zero
    // and no unknown-token host exists.
    let rejected_stats = read_stats(vault);
    assert!(
        rejected_stats.hosts.values().all(|host| host.requests == 0),
        "rejected credentials must not be recorded: {rejected_stats:?}"
    );
    assert!(!rejected_stats.hosts.contains_key("not-a-token"));

    // The scheme is case-insensitive for a valid token; traversal and
    // reserved names stay unreachable even when authenticated.
    let lower_scheme = format!(
        "GET /index HTTP/1.1\r\nHost: {addr}\r\nAuthorization: bearer tok-laptop\r\n\
         Connection: close\r\n\r\n"
    );
    let (status, _) = raw_http(&addr, &lower_scheme, &[]);
    assert_eq!(status, 200, "bearer scheme is case-insensitive");
    for target in [
        "/slabs/..%2Fserve.json",
        "/slabs/serve.json",
        "/slabs/.hidden",
    ] {
        let request = format!(
            "GET {target} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer tok-laptop\r\n\
             Connection: close\r\n\r\n"
        );
        let (status, _) = raw_http(&addr, &request, &[]);
        assert_eq!(status, 404, "{target} must not be served");
    }

    // Authenticated requests are recorded against the resolved host,
    // and no other host appears.
    let host_stats = read_stats(vault);
    assert_eq!(
        host_stats.hosts.len(),
        3,
        "only configured hosts appear: {host_stats:?}"
    );
    assert!(
        host_stats
            .hosts
            .get("laptop")
            .is_some_and(|host| host.requests >= 1),
        "authenticated requests are counted: {host_stats:?}"
    );

    HttpClient::new(&url, Some("tok-laptop".to_string())).unwrap()
}

fn check_slab_api(server: &ServerProc, client: &HttpClient, url: &str) {
    let payload: &[u8] = b"0123456789abcdef";
    let resp = client.put("/slabs/slab-0-test.bin", payload, &[]).unwrap();
    assert_eq!(resp.status, 201);
    let resp = client.put("/slabs/slab-0-test.bin", payload, &[]).unwrap();
    assert_eq!(resp.status, 200, "same bytes are idempotent");
    let resp = client
        .put("/slabs/slab-0-test.bin", b"different-bytes", &[])
        .unwrap();
    assert_eq!(
        resp.status, 409,
        "overwrite with different bytes is refused"
    );

    let full = client.get("/slabs/slab-0-test.bin").unwrap();
    assert_eq!(full.status, 200);
    assert_eq!(full.body, payload);
    assert_eq!(full.header("accept-ranges"), Some("bytes"));

    let part = client.get_range("/slabs/slab-0-test.bin", 2, 5).unwrap();
    assert_eq!(part.status, 206);
    assert_eq!(part.body, &payload[2..=5]);
    assert_eq!(part.header("content-range"), Some("bytes 2-5/16"));
    assert_eq!(part.header("content-length"), Some("4"));

    let clamped = client.get_range("/slabs/slab-0-test.bin", 12, 999).unwrap();
    assert_eq!(clamped.status, 206);
    assert_eq!(clamped.body, &payload[12..]);
    assert_eq!(clamped.header("content-range"), Some("bytes 12-15/16"));

    let beyond_eof = client
        .get_range("/slabs/slab-0-test.bin", 100, 200)
        .unwrap();
    assert_eq!(beyond_eof.status, 416);
    assert_eq!(beyond_eof.header("content-range"), Some("bytes */16"));

    // Chunked PUT request body.
    let addr = server.addr().to_string();
    let chunked_req = format!(
        "PUT /slabs/slab-0-chunked.bin HTTP/1.1\r\nHost: {addr}\r\n\
         Authorization: Bearer tok-laptop\r\nTransfer-Encoding: chunked\r\n\
         Connection: close\r\n\r\n"
    );
    let (code, _) = raw_http(
        &addr,
        &chunked_req,
        b"6\r\nhello \r\n5\r\nworld\r\n0\r\n\r\n",
    );
    assert_eq!(code, 201);
    let chunked = client.get("/slabs/slab-0-chunked.bin").unwrap();
    assert_eq!(chunked.body, b"hello world");

    // Quota enforcement on direct upload.
    let tiny = HttpClient::new(url, Some("tok-tiny".to_string())).unwrap();
    let resp = tiny.put("/slabs/slab-tiny.bin", payload, &[]).unwrap();
    assert_eq!(resp.status, 403, "quota refusal: {}", resp.body_text());
    assert!(resp.body_text().contains("quota"), "{}", resp.body_text());
    assert_eq!(client.get("/slabs/slab-tiny.bin").unwrap().status, 404);
}

fn check_manifest_cas_and_delete(server: &ServerProc, client: &HttpClient) {
    let cas_headers = vec![("If-None-Match".to_string(), "*".to_string())];
    let resp = client
        .put("/manifests/test-manifest.lim", b"manifest-a", &cas_headers)
        .unwrap();
    assert_eq!(resp.status, 201);
    let resp = client
        .put("/manifests/test-manifest.lim", b"manifest-a", &cas_headers)
        .unwrap();
    assert_eq!(resp.status, 200);
    let resp = client
        .put("/manifests/test-manifest.lim", b"manifest-b", &cas_headers)
        .unwrap();
    assert_eq!(resp.status, 409);
    assert_eq!(
        client.get("/manifests/test-manifest.lim").unwrap().body,
        b"manifest-a"
    );

    // Append-only: DELETE is refused and nothing is removed.
    let addr = server.addr().to_string();
    let delete_req = format!(
        "DELETE /slabs/slab-0-test.bin HTTP/1.1\r\nHost: {addr}\r\n\
         Authorization: Bearer tok-laptop\r\nConnection: close\r\n\r\n"
    );
    let (code, _) = raw_http(&addr, &delete_req, &[]);
    assert_eq!(code, 405);
    assert_eq!(
        client.get("/slabs/slab-0-test.bin").unwrap().body,
        b"0123456789abcdef"
    );
    let delete_manifest = format!(
        "DELETE /manifests/test-manifest.lim HTTP/1.1\r\nHost: {addr}\r\n\
         Authorization: Bearer tok-laptop\r\nConnection: close\r\n\r\n"
    );
    let (code, _) = raw_http(&addr, &delete_manifest, &[]);
    assert_eq!(code, 405);
    assert_eq!(
        client.get("/manifests/test-manifest.lim").unwrap().status,
        200
    );
}

fn check_stats_and_restart(vault: &Path, config: &ServeConfig) {
    let stats = read_stats(vault);
    let laptop = stats.hosts.get("laptop").expect("laptop stats");
    // 16-byte slab + 11-byte chunked slab + 10-byte manifest.
    assert_eq!(laptop.stored_bytes, 16 + 11 + 10);
    assert_ne!(laptop.requests, 0);
    assert_ne!(laptop.bytes_served, 0);
    assert_ne!(laptop.last_seen_ms, 0);
    let tiny_stats = stats.hosts.get("tiny").expect("tiny stats");
    assert_eq!(tiny_stats.stored_bytes, 0);

    // Stats and objects survive a restart; idempotent PUT still succeeds.
    let server = start_server(vault, config);
    let client = HttpClient::new(&server.url, Some("tok-laptop".to_string())).unwrap();
    let again = client.get("/slabs/slab-0-test.bin").unwrap();
    assert_eq!(again.status, 200);
    assert_eq!(again.body, b"0123456789abcdef");
    let resp = client
        .put("/slabs/slab-0-test.bin", b"0123456789abcdef", &[])
        .unwrap();
    assert_eq!(resp.status, 200);
    let stats = read_stats(vault);
    let laptop = stats
        .hosts
        .get("laptop")
        .expect("laptop stats after restart");
    assert_eq!(laptop.stored_bytes, 16 + 11 + 10);
    assert!(laptop.requests > 0, "requests persisted: {laptop:?}");
}

#[test]
fn serve_auth_append_only_range_and_persistence() {
    let work = workdir("append-only");
    let vault = work.0.join("served-vault");
    let config = base_config();
    let server = start_server(&vault, &config);
    let url = server.url.clone();
    let client = check_auth(&server, &vault);
    check_slab_api(&server, &client, &url);
    check_manifest_cas_and_delete(&server, &client);
    drop(server);
    check_stats_and_restart(&vault, &config);
}

fn assert_agents_and_quotas(work: &Path) {
    let vault = work.join("vault");
    let mut config = ServeConfig::default();
    for name in ["agent1", "agent2"] {
        config.hosts.insert(
            name.to_string(),
            HostConfig {
                token: format!("tok-{name}"),
                quota_bytes: Some(4_000_000),
            },
        );
    }
    config.hosts.insert(
        "tight".to_string(),
        HostConfig {
            token: "tok-tight".to_string(),
            quota_bytes: Some(2048),
        },
    );
    let server = start_server(&vault, &config);
    let url = server.url.clone();

    let src1 = work.join("src1");
    let src2 = work.join("src2");
    std::fs::create_dir_all(&src1).unwrap();
    std::fs::create_dir_all(&src2).unwrap();
    std::fs::write(src1.join("big.bin"), pattern(1_000_000, 11)).unwrap();
    std::fs::write(src1.join("small.txt"), b"hello from one").unwrap();
    std::fs::write(src2.join("big.bin"), pattern(1_000_000, 22)).unwrap();
    std::fs::write(src2.join("small.txt"), b"hello from two").unwrap();

    let mut cmd1 = agent_command(
        &url,
        &src1,
        "tok-agent1",
        "laptop-one",
        &work.join("staging1"),
    );
    let mut cmd2 = agent_command(
        &url,
        &src2,
        "tok-agent2",
        "laptop-two",
        &work.join("staging2"),
    );
    let child1 = cmd1
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agent 1");
    let child2 = cmd2
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agent 2");
    let out1 = child1.wait_with_output().expect("wait agent 1");
    let out2 = child2.wait_with_output().expect("wait agent 2");
    assert!(
        out1.status.success(),
        "agent 1 failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(
        out2.status.success(),
        "agent 2 failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );

    let client = HttpClient::new(&url, Some("tok-agent1".to_string())).unwrap();
    let catalog: CatalogReply =
        serde_json::from_slice(&client.get("/catalog").unwrap().body).expect("catalog json");
    assert_eq!(catalog.manifests.len(), 2);
    let names: std::collections::BTreeSet<&str> =
        catalog.manifests.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names.len(), 2);

    let stats = read_stats(&vault);
    for host in ["agent1", "agent2"] {
        let s = stats.hosts.get(host).expect("host stats");
        assert!(s.stored_bytes > 0, "{host} stored bytes: {s:?}");
        assert!(s.stored_bytes <= 4_000_000, "{host} quota respected: {s:?}");
        assert!(s.requests > 0, "{host} requests: {s:?}");
        assert!(s.last_seen_ms > 0, "{host} last_seen: {s:?}");
    }

    assert_tight_quota_refused(work, &vault, &url, &client);
}

fn assert_tight_quota_refused(work: &Path, vault: &Path, url: &str, client: &HttpClient) {
    // A third agent under a tiny quota is refused and leaves nothing.
    let src3 = work.join("src3");
    std::fs::create_dir_all(&src3).unwrap();
    std::fs::write(src3.join("data.bin"), pattern(100_000, 33)).unwrap();
    let slab_count_before = count_bin_files(vault);
    let out3 = agent_command(
        url,
        &src3,
        "tok-tight",
        "tight-host",
        &work.join("staging3"),
    )
    .output()
    .expect("run tight agent");
    assert!(!out3.status.success(), "tight quota agent must fail");
    let stderr = String::from_utf8_lossy(&out3.stderr);
    assert!(
        stderr.contains("403") || stderr.contains("quota"),
        "expected quota refusal, got: {stderr}"
    );
    let stats = read_stats(vault);
    assert_eq!(
        stats.hosts.get("tight").expect("tight stats").stored_bytes,
        0
    );
    assert_eq!(count_bin_files(vault), slab_count_before, "nothing stored");
    let catalog: CatalogReply =
        serde_json::from_slice(&client.get("/catalog").unwrap().body).expect("catalog json");
    assert_eq!(catalog.manifests.len(), 2);
}

fn count_bin_files(vault: &Path) -> usize {
    std::fs::read_dir(vault).map_or(0, |entries| {
        entries
            .flatten()
            .filter(|e| {
                e.file_type().is_ok_and(|t| t.is_file())
                    && e.path()
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("bin"))
            })
            .count()
    })
}

fn count_slab_files(dir: &Path) -> usize {
    std::fs::read_dir(dir).map_or(0, |entries| {
        entries
            .flatten()
            .filter(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                e.file_type().is_ok_and(|t| t.is_file())
                    && name.starts_with("slab-")
                    && Path::new(&name)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("bin"))
            })
            .count()
    })
}

fn run_agent_json(
    url: &str,
    src: &Path,
    token: &str,
    tag: &str,
    staging: &Path,
) -> serde_json::Value {
    let out = agent_json_command(url, src, token, tag, staging)
        .output()
        .expect("run agent");
    assert!(
        out.status.success(),
        "agent {tag} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("agent json")
}

fn assert_both_snapshots_restore(work: &Path, url: &str, shared: &[u8], extra: &[u8]) {
    let client = HttpClient::new(url, Some("tok-agent1".to_string())).unwrap();
    let catalog: CatalogReply =
        serde_json::from_slice(&client.get("/catalog").unwrap().body).expect("catalog json");
    assert_eq!(catalog.manifests.len(), 2);
    let mut saw_full = false;
    let mut saw_shared_only = false;
    for (index, entry) in catalog.manifests.iter().enumerate() {
        let dest = work.join(format!("restore-{index}"));
        let out = Command::new(env!("CARGO_BIN_EXE_limnium"))
            .env_remove("LIMNIUM_VAULT")
            .arg("--json")
            .arg("restore")
            .arg("--from")
            .arg(url)
            .arg("--token")
            .arg("tok-agent1")
            .arg("--manifest")
            .arg(&entry.name)
            .arg("--to")
            .arg(&dest)
            .output()
            .expect("run restore");
        assert!(
            out.status.success(),
            "restore {} failed: {}",
            entry.name,
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(std::fs::read(dest.join("shared.bin")).unwrap(), shared);
        if dest.join("extra.bin").exists() {
            assert_eq!(std::fs::read(dest.join("extra.bin")).unwrap(), extra);
            saw_full = true;
        } else {
            saw_shared_only = true;
        }
    }
    assert!(saw_full && saw_shared_only, "both snapshots restored");
}

#[test]
fn agent_push_reports_deduped_slabs_for_shared_content() {
    let work = workdir("dedup-agents");
    let vault = work.0.join("vault");
    let mut config = ServeConfig::default();
    for name in ["agent1", "agent2"] {
        config.hosts.insert(
            name.to_string(),
            HostConfig {
                token: format!("tok-{name}"),
                quota_bytes: None,
            },
        );
    }
    let server = start_server(&vault, &config);
    let url = server.url.clone();

    let shared = pattern(400_000, 41);
    let extra = pattern(120_000, 43);
    let src1 = work.0.join("src1");
    let src2 = work.0.join("src2");
    std::fs::create_dir_all(&src1).unwrap();
    std::fs::create_dir_all(&src2).unwrap();
    std::fs::write(src1.join("shared.bin"), &shared).unwrap();
    std::fs::write(src1.join("extra.bin"), &extra).unwrap();
    std::fs::write(src2.join("shared.bin"), &shared).unwrap();
    let staging1 = work.0.join("staging1");
    let staging2 = work.0.join("staging2");

    let report1 = run_agent_json(&url, &src1, "tok-agent1", "host-one", &staging1);
    assert!(
        report1["uploaded_slabs"].as_u64().is_some_and(|n| n >= 1),
        "{report1}"
    );
    assert_eq!(report1["deduped_slabs"].as_u64(), Some(0), "{report1}");
    assert_eq!(report1["deduped_bytes"].as_u64(), Some(0), "{report1}");

    let report2 = run_agent_json(&url, &src2, "tok-agent2", "host-two", &staging2);
    assert_eq!(report2["pushed_manifests"].as_u64(), Some(1), "{report2}");
    assert_eq!(report2["uploaded_slabs"].as_u64(), Some(0), "{report2}");
    let deduped_slabs = report2["deduped_slabs"].as_u64().expect("deduped_slabs");
    let deduped_bytes = report2["deduped_bytes"].as_u64().expect("deduped_bytes");
    assert!(deduped_slabs >= 1, "{report2}");
    assert!(deduped_bytes > 0, "{report2}");

    // Only the first host's slabs are stored; the second host's quota
    // is charged for its manifest only.
    assert!(count_slab_files(&staging2) >= 1);
    assert_eq!(count_slab_files(&vault), count_slab_files(&staging1));
    let stats = read_stats(&vault);
    let first = stats.hosts.get("agent1").expect("agent1 stats");
    let second = stats.hosts.get("agent2").expect("agent2 stats");
    assert!(first.stored_bytes > 0, "{first:?}");
    assert!(second.stored_bytes > 0, "{second:?}");
    assert!(
        second.stored_bytes < deduped_bytes,
        "second host charged for deduped slab: {second:?} vs {deduped_bytes}"
    );

    assert_both_snapshots_restore(&work.0, &url, &shared, &extra);
}

#[test]
fn two_agents_concurrent_with_per_host_quotas() {
    let work = workdir("agents");
    assert_agents_and_quotas(&work.0);
}

#[test]
fn remote_single_file_restore_fetches_bounded_bytes() {
    let work = workdir("remote-restore");
    let vault = work.0.join("vault");
    let mut config = ServeConfig::default();
    config.hosts.insert(
        "laptop".to_string(),
        HostConfig {
            token: "tok-laptop".to_string(),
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
    let server = start_server(&vault, &config);
    let url = server.url.clone();

    let src = work.0.join("src");
    std::fs::create_dir_all(&src).unwrap();
    let big = pattern(1_000_000, 7);
    std::fs::write(src.join("big.bin"), &big).unwrap();
    std::fs::write(src.join("notes.txt"), b"index notes").unwrap();
    std::fs::write(src.join("unrelated.bin"), pattern(600_000, 9)).unwrap();

    let out = agent_command(&url, &src, "tok-laptop", "laptop", &work.0.join("staging"))
        .output()
        .expect("run agent");
    assert!(
        out.status.success(),
        "agent failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let before = read_stats(&vault)
        .hosts
        .get("reader")
        .cloned()
        .unwrap_or_default();

    let dest = work.0.join("restored");
    let out = restore_command(
        &url,
        "tok-reader",
        &["--path", "big.bin", "--to", dest.to_str().expect("utf8")],
    )
    .output()
    .expect("run restore");
    assert!(
        out.status.success(),
        "remote restore failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("restore json report");
    let bytes_fetched = report["bytes_fetched"].as_u64().expect("bytes_fetched");
    assert_eq!(report["files"], 1);
    assert_eq!(report["bytes"], 1_000_000);
    assert!(
        bytes_fetched > 0 && bytes_fetched < 10_000_000,
        "remote single-file restore must fetch < 10 MB for a 1 MB file + index: {bytes_fetched}"
    );
    let restored = std::fs::read(dest.join("big.bin")).expect("restored big.bin");
    assert_eq!(restored, big);
    assert!(
        !dest.join("unrelated.bin").exists(),
        "only big.bin restored"
    );
    assert!(!dest.join("notes.txt").exists(), "only big.bin restored");

    let after = read_stats(&vault)
        .hosts
        .get("reader")
        .cloned()
        .unwrap_or_default();
    let served_delta = after.bytes_served.saturating_sub(before.bytes_served);
    assert!(
        served_delta > 0 && served_delta < 10_000_000,
        "server served < 10 MB to the restore client: {served_delta}"
    );
    assert!(
        after.requests > before.requests,
        "restore made HTTP requests"
    );

    check_ordinary_local_restore(&vault, &work.0, &big);
}

fn check_ordinary_local_restore(vault: &Path, work: &Path, expected: &[u8]) {
    // The served vault is ordinary: restore directly from the server
    // directory with the local vault reader.
    let local_dest = work.join("local-restored");
    let local_out = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .env("LIMNIUM_VAULT", vault)
        .args(["restore", "1", "--path", "big.bin", "--to"])
        .arg(&local_dest)
        .output()
        .expect("run local restore");
    assert!(
        local_out.status.success(),
        "local restore of served vault failed: {}",
        String::from_utf8_lossy(&local_out.stderr)
    );
    assert_eq!(
        std::fs::read(local_dest.join("big.bin")).expect("local restored big.bin"),
        expected
    );
}
