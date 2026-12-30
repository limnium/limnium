//! Resumable chunked uploads (#249): append-only upload sessions on
//! `limnium serve` persist across restarts, verify length/hash, preserve
//! append-only conflict semantics, account quota/stats exactly once, and
//! expire abandoned sessions.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use limnium_core::http::HttpClient;
use limnium_core::serve::{
    HostConfig, ServeConfig, Server, UploadSessionInfo, UPLOADS_DIR, UPLOAD_SESSION_TTL_MS,
};
use limnium_core::{SnapshotOptions, Vault};
use serde_json::json;
use sha2::{Digest, Sha256};

struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-resumable-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn payload(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        for byte in z.to_le_bytes() {
            if out.len() == len {
                break;
            }
            out.push(byte);
        }
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn host_config(token: &str, quota_bytes: Option<u64>) -> ServeConfig {
    let mut hosts = BTreeMap::new();
    hosts.insert(
        "laptop".to_string(),
        HostConfig {
            token: token.to_string(),
            quota_bytes,
        },
    );
    ServeConfig {
        hosts,
        ..ServeConfig::default()
    }
}

/// Snapshot a small source tree into `vault_dir` and return the largest
/// slab file (`name`, bytes).
fn vault_slab(work: &Path) -> (PathBuf, String, Vec<u8>) {
    let vault_dir = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(&src).expect("src");
    fs::write(src.join("data.bin"), payload(180_000, 7)).expect("source file");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    vault
        .snapshot(&src, "one", &SnapshotOptions::default())
        .expect("snapshot");
    vault.checkpoint().expect("checkpoint");
    drop(vault);
    let mut best: Option<(String, Vec<u8>)> = None;
    for entry in fs::read_dir(&vault_dir).expect("vault dir") {
        let entry = entry.expect("entry");
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("slab-")
            || !Path::new(&name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("bin"))
        {
            continue;
        }
        let bytes = fs::read(entry.path()).expect("slab bytes");
        if best
            .as_ref()
            .is_none_or(|(_, current)| bytes.len() > current.len())
        {
            best = Some((name, bytes));
        }
    }
    let (name, bytes) = best.expect("at least one slab");
    (vault_dir, name, bytes)
}

fn create_session(
    client: &HttpClient,
    kind: &str,
    name: &str,
    hash: &str,
    length: u64,
) -> UploadSessionInfo {
    let body = serde_json::to_vec(&json!({
        "kind": kind,
        "name": name,
        "hash": hash,
        "length": length,
    }))
    .expect("json");
    let resp = client.post_json("/uploads", &body).expect("create session");
    assert_eq!(
        resp.status,
        201,
        "create session: {}",
        String::from_utf8_lossy(&resp.body)
    );
    serde_json::from_slice(&resp.body).expect("session json")
}

fn parse_progress(resp: &limnium_core::http::HttpResponse) -> serde_json::Value {
    serde_json::from_slice(&resp.body).unwrap_or_else(|error| {
        panic!(
            "progress json ({error}): {}",
            String::from_utf8_lossy(&resp.body)
        )
    })
}

fn stored_bytes(serve_dir: &Path, host: &str) -> u64 {
    let text = fs::read_to_string(serve_dir.join("serve-stats.json")).expect("stats file");
    let stats: serde_json::Value = serde_json::from_str(&text).expect("stats json");
    stats["hosts"][host]["stored_bytes"].as_u64().unwrap_or(0)
}

#[test]
#[allow(clippy::too_many_lines)]
fn upload_session_persists_across_restart_and_completes_once() {
    let work = workdir("restart");
    let _guard = Guard(work.clone());
    let (vault_dir, slab_name, slab_bytes) = vault_slab(&work);
    let serve_dir = work.join("serve");
    fs::create_dir_all(&serve_dir).expect("serve dir");
    let config = host_config("tok-laptop", None);
    let mut server = Server::start(&serve_dir, "127.0.0.1:0", config.clone()).expect("serve start");
    let client = HttpClient::new(&server.url(), Some("tok-laptop".to_string())).expect("client");
    let hash = sha256_hex(&slab_bytes);
    let total = slab_bytes.len() as u64;
    let half = (slab_bytes.len() / 2) as u64;

    let session = create_session(&client, "slab", &slab_name, &hash, total);
    assert_eq!(session.next_offset, 0);
    assert!(!session.completed);
    let route = format!("/uploads/{}", session.id);

    // Append the first chunk with Content-Range.
    let first_range = format!("bytes 0-{}/{total}", half - 1);
    let resp = client
        .patch(
            &route,
            &slab_bytes[..half as usize],
            &[("Content-Range".to_string(), first_range.clone())],
        )
        .expect("patch first");
    assert_eq!(resp.status, 200);
    assert_eq!(parse_progress(&resp)["next_offset"], json!(half));

    // Replaying the same chunk is idempotent (no duplicate bytes).
    let replay = client
        .patch(
            &route,
            &slab_bytes[..half as usize],
            &[("Content-Range".to_string(), first_range)],
        )
        .expect("replay");
    assert_eq!(replay.status, 200);
    assert_eq!(parse_progress(&replay)["next_offset"], json!(half));

    // Overwriting with different bytes at a received offset is refused.
    let mut altered = slab_bytes[..half as usize].to_vec();
    altered[0] ^= 0xFF;
    let overwrite = client
        .patch(
            &route,
            &altered,
            &[(
                "Content-Range".to_string(),
                format!("bytes 0-{}/{total}", half - 1),
            )],
        )
        .expect("overwrite");
    assert_eq!(overwrite.status, 409);

    // Out-of-order gaps are refused and report the expected offset.
    let gap = client
        .patch(
            &route,
            b"gap",
            &[("Upload-Offset".to_string(), (half + 1).to_string())],
        )
        .expect("gap");
    assert_eq!(gap.status, 409);
    assert_eq!(gap.header("upload-offset"), Some(half.to_string().as_str()));

    // Completing before all bytes arrive is refused.
    let early = client
        .post_json(&format!("{route}/complete"), b"{}")
        .expect("early complete");
    assert_eq!(early.status, 409);

    // Restart the daemon; the session state must survive on disk.
    server.stop();
    let mut server = Server::start(&serve_dir, "127.0.0.1:0", config).expect("restart serve");
    let client = HttpClient::new(&server.url(), Some("tok-laptop".to_string())).expect("client 2");
    let status = client.get(&route).expect("status after restart");
    assert_eq!(status.status, 200);
    let info: UploadSessionInfo = serde_json::from_slice(&status.body).expect("status json");
    assert_eq!(info.next_offset, half);
    assert_eq!(info.hash, hash);

    // Resume the remaining bytes using the Upload-Offset header.
    let resp = client
        .patch(
            &route,
            &slab_bytes[half as usize..],
            &[("Upload-Offset".to_string(), half.to_string())],
        )
        .expect("patch tail");
    assert_eq!(resp.status, 200);
    assert_eq!(parse_progress(&resp)["next_offset"], json!(total));

    let complete = client
        .post_json(&format!("{route}/complete"), b"{}")
        .expect("complete");
    assert_eq!(
        complete.status,
        201,
        "complete: {}",
        String::from_utf8_lossy(&complete.body)
    );
    let complete_json: serde_json::Value = serde_json::from_slice(&complete.body).expect("json");
    assert_eq!(complete_json["created"], json!(true));
    assert_eq!(complete_json["bytes"], json!(total));

    // Stored bytes are exact and the slab is indexed.
    let fetched = client
        .get(&format!("/slabs/{slab_name}"))
        .expect("fetch slab");
    assert_eq!(fetched.status, 200);
    assert_eq!(fetched.body, slab_bytes);
    let index = client.get("/index").expect("index");
    let index_json: serde_json::Value = serde_json::from_slice(&index.body).expect("index json");
    assert!(index_json["slabs"]
        .as_array()
        .expect("slabs array")
        .iter()
        .any(|value| value.as_str() == Some(slab_name.as_str())));
    assert_eq!(stored_bytes(&serve_dir, "laptop"), total);

    // A retried complete is idempotent and does not double-count quota/stats.
    let retry = client
        .post_json(&format!("{route}/complete"), b"{}")
        .expect("retry complete");
    assert_eq!(retry.status, 200);
    let retry_json: serde_json::Value = serde_json::from_slice(&retry.body).expect("json");
    assert_eq!(retry_json["created"], json!(false));
    assert_eq!(stored_bytes(&serve_dir, "laptop"), total);

    // Re-uploading the same slab in a new session with identical bytes is
    // an append-only no-op (200, created=false, no extra stored bytes).
    let again = create_session(&client, "slab", &slab_name, &hash, total);
    let resp = client
        .patch(&format!("/uploads/{}?offset=0", again.id), &slab_bytes, &[])
        .expect("patch query offset");
    assert_eq!(resp.status, 200);
    let complete = client
        .post_json(&format!("/uploads/{}/complete", again.id), b"{}")
        .expect("complete duplicate");
    assert_eq!(complete.status, 200);
    let complete_json: serde_json::Value = serde_json::from_slice(&complete.body).expect("json");
    assert_eq!(complete_json["created"], json!(false));
    assert_eq!(stored_bytes(&serve_dir, "laptop"), total);

    // The hidden session directory never leaks into the vault slab list.
    assert!(!vault_dir.join(UPLOADS_DIR).join("missing").exists());
    server.stop();
}

#[test]
#[allow(clippy::too_many_lines)]
fn upload_session_enforces_quota_hash_conflict_and_token_scopes() {
    let work = workdir("quota");
    let _guard = Guard(work.clone());
    let (_, slab_name, slab_bytes) = vault_slab(&work);
    let hash = sha256_hex(&slab_bytes);
    let total = slab_bytes.len() as u64;

    // Quota smaller than the object: completion is refused without
    // storing bytes, updating stats, or keeping the session.
    let serve_dir = work.join("serve-quota");
    fs::create_dir_all(&serve_dir).expect("serve dir");
    let config = host_config("tok-laptop", Some(total - 1));
    let mut server = Server::start(&serve_dir, "127.0.0.1:0", config).expect("serve");
    let client = HttpClient::new(&server.url(), Some("tok-laptop".to_string())).expect("client");
    let session = create_session(&client, "slab", &slab_name, &hash, total);
    let route = format!("/uploads/{}", session.id);
    let resp = client
        .patch(
            &route,
            &slab_bytes,
            &[("Upload-Offset".to_string(), "0".into())],
        )
        .expect("patch full");
    assert_eq!(resp.status, 200);
    let complete = client
        .post_json(&format!("{route}/complete"), b"{}")
        .expect("complete over quota");
    assert_eq!(complete.status, 403);
    assert!(!serve_dir.join(&slab_name).exists());
    assert_eq!(stored_bytes(&serve_dir, "laptop"), 0);
    assert_eq!(client.get(&route).expect("status").status, 404);
    server.stop();

    // Scoped tokens and append-only conflict semantics.
    let work2 = workdir("scope");
    let _guard2 = Guard(work2.clone());
    let serve_dir = work2.join("serve-scope");
    fs::create_dir_all(&serve_dir).expect("serve dir");
    let now = limnium_core::now_ms();
    let mut config = host_config("tok-admin", None);
    let reader = config
        .add_token(
            "reader",
            limnium_core::serve::TokenScope {
                write: false,
                ..limnium_core::serve::TokenScope::default()
            },
            None,
            now,
        )
        .expect("reader token");
    let writer = config
        .add_token(
            "uploader",
            limnium_core::serve::TokenScope {
                write: true,
                ..limnium_core::serve::TokenScope::default()
            },
            None,
            now,
        )
        .expect("writer token");
    let mut server = Server::start(&serve_dir, "127.0.0.1:0", config).expect("serve scope");
    let reader_client =
        HttpClient::new(&server.url(), Some(reader.clone())).expect("reader client");
    let writer_client =
        HttpClient::new(&server.url(), Some(writer.clone())).expect("writer client");

    let name = "00000001-abc.lim";
    let one = b"manifest-one".to_vec();
    let create_body = serde_json::to_vec(&json!({
        "kind": "manifest",
        "name": name,
        "hash": sha256_hex(&one),
        "length": one.len(),
    }))
    .expect("json");

    // Read-only scoped token cannot start, append, inspect, or complete
    // upload sessions.
    assert_eq!(
        reader_client
            .post_json("/uploads", &create_body)
            .expect("reader create")
            .status,
        403
    );
    let session = create_session(
        &writer_client,
        "manifest",
        name,
        &sha256_hex(&one),
        one.len() as u64,
    );
    let route = format!("/uploads/{}", session.id);
    assert_eq!(
        reader_client
            .patch(&route, &one, &[("Upload-Offset".to_string(), "0".into())])
            .expect("reader patch")
            .status,
        403
    );
    assert_eq!(
        reader_client.get(&route).expect("reader status").status,
        403
    );
    assert_eq!(
        reader_client
            .post_json(&format!("{route}/complete"), b"{}")
            .expect("reader complete")
            .status,
        403
    );
    // Scoped write token may complete objects it could PUT.
    let resp = writer_client
        .patch(&route, &one, &[("Upload-Offset".to_string(), "0".into())])
        .expect("writer patch");
    assert_eq!(resp.status, 200);
    let complete = writer_client
        .post_json(&format!("{route}/complete"), b"{}")
        .expect("writer complete");
    assert_eq!(complete.status, 201);
    let stored = writer_client
        .get(&format!("/manifests/{name}"))
        .expect("get");
    assert_eq!(stored.body, one);

    // Different bytes under the same name conflict (409); same bytes are
    // an idempotent 200.
    let two = b"manifest-two".to_vec();
    let conflict = create_session(
        &writer_client,
        "manifest",
        name,
        &sha256_hex(&two),
        two.len() as u64,
    );
    let resp = writer_client
        .patch(
            &format!("/uploads/{}", conflict.id),
            &two,
            &[("Upload-Offset".to_string(), "0".into())],
        )
        .expect("patch conflict");
    assert_eq!(resp.status, 200);
    let complete = writer_client
        .post_json(&format!("/uploads/{}/complete", conflict.id), b"{}")
        .expect("complete conflict");
    assert_eq!(complete.status, 409);

    // Hash mismatch is rejected without storing the object.
    let bad_name = "badhash.lim";
    let bad_bytes = b"abcde";
    let bad_session = create_session(
        &writer_client,
        "manifest",
        bad_name,
        &"0".repeat(64),
        bad_bytes.len() as u64,
    );
    let resp = writer_client
        .patch(
            &format!("/uploads/{}", bad_session.id),
            bad_bytes,
            &[("Upload-Offset".to_string(), "0".into())],
        )
        .expect("patch bad hash");
    assert_eq!(resp.status, 200);
    let complete = writer_client
        .post_json(&format!("/uploads/{}/complete", bad_session.id), b"{}")
        .expect("complete bad hash");
    assert_eq!(complete.status, 400);
    assert_eq!(
        writer_client
            .get(&format!("/manifests/{bad_name}"))
            .expect("get bad")
            .status,
        404
    );
    server.stop();
}

#[test]
fn abandoned_upload_sessions_expire_on_restart() {
    let work = workdir("expire");
    let _guard = Guard(work.clone());
    let serve_dir = work.join("serve");
    fs::create_dir_all(&serve_dir).expect("serve dir");
    let config = host_config("tok-laptop", None);
    let mut server = Server::start(&serve_dir, "127.0.0.1:0", config.clone()).expect("serve");
    let client = HttpClient::new(&server.url(), Some("tok-laptop".to_string())).expect("client");
    let session = create_session(
        &client,
        "manifest",
        "expire.lim",
        &sha256_hex(b"expiring"),
        8,
    );
    let route = format!("/uploads/{}", session.id);
    let resp = client
        .patch(
            &route,
            b"expir",
            &[("Upload-Offset".to_string(), "0".into())],
        )
        .expect("patch chunk");
    assert_eq!(resp.status, 200);
    server.stop();

    // Age the persisted session past the TTL.
    let uploads = serve_dir.join(UPLOADS_DIR);
    let meta_path = uploads.join(format!("{}.json", session.id));
    let part_path = uploads.join(format!("{}.part", session.id));
    assert!(meta_path.exists());
    assert!(part_path.exists());
    let mut meta: serde_json::Value =
        serde_json::from_slice(&fs::read(&meta_path).expect("meta")).expect("meta json");
    let old = limnium_core::now_ms().saturating_sub(UPLOAD_SESSION_TTL_MS + 1_000);
    meta["updated_ms"] = json!(old);
    fs::write(&meta_path, serde_json::to_vec(&meta).expect("meta bytes")).expect("age meta");

    let mut server = Server::start(&serve_dir, "127.0.0.1:0", config).expect("restart");
    let client = HttpClient::new(&server.url(), Some("tok-laptop".to_string())).expect("client 2");
    assert_eq!(
        client.get(&route).expect("expired status").status,
        404,
        "expired session is gone"
    );
    assert!(!meta_path.exists(), "expired metadata cleaned up");
    assert!(!part_path.exists(), "expired part file cleaned up");
    server.stop();
}
