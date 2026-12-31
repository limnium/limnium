//! Scoped, expiring restore share tokens (#250): HTTP, browser portal,
//! and `WebDAV` enforce snapshot sets and path prefixes; read-only tokens
//! cannot write; expired and revoked tokens are refused.

use std::fs;
use std::path::{Path, PathBuf};

use limnium_core::http::HttpClient;
use limnium_core::serve::{HostConfig, ServeConfig, Server, TokenScope};
use limnium_core::{SnapshotOptions, Vault};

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
        "limnium-scoped-tokens-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn snapshot_vault(work: &Path) -> PathBuf {
    let vault_dir = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(src.join("docs/sub")).expect("src tree");
    fs::write(src.join("docs/notes.txt"), b"needle in the lake\n").expect("notes v1");
    fs::write(src.join("docs/sub/deep.txt"), b"deep doc\n").expect("deep");
    fs::write(src.join("secret.txt"), b"needle secret\n").expect("secret v1");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    vault
        .snapshot(&src, "one", &SnapshotOptions::default())
        .expect("snapshot one");
    fs::write(src.join("docs/notes.txt"), b"needle in the lake, v2\n").expect("notes v2");
    fs::write(src.join("secret.txt"), b"needle secret v2\n").expect("secret v2");
    vault
        .snapshot(&src, "two", &SnapshotOptions::default())
        .expect("snapshot two");
    drop(vault);
    vault_dir
}

fn json_body(response: &limnium_core::http::HttpResponse) -> serde_json::Value {
    serde_json::from_slice(&response.body).unwrap_or_else(|e| {
        panic!(
            "response is not JSON ({e}): {}",
            String::from_utf8_lossy(&response.body)
        )
    })
}

fn body_text(response: &limnium_core::http::HttpResponse) -> String {
    String::from_utf8_lossy(&response.body).to_string()
}

#[test]
#[allow(clippy::too_many_lines)]
fn scoped_expiring_tokens_enforce_scope_across_http_portal_and_webdav() {
    let work = workdir("scope");
    let _guard = Guard(work.clone());
    let vault_dir = snapshot_vault(&work);
    let now = limnium_core::now_ms();

    let mut config = ServeConfig {
        ui: true,
        webdav: true,
        ..ServeConfig::default()
    };
    config.hosts.insert(
        "admin".to_string(),
        HostConfig {
            token: "tok-admin".to_string(),
            quota_bytes: None,
        },
    );
    let reader = config
        .add_token(
            "reader-docs",
            TokenScope {
                write: false,
                snapshots: vec![1],
                path_prefix: "docs".to_string(),
                ..TokenScope::default()
            },
            None,
            now,
        )
        .expect("reader token");
    let writer = config
        .add_token(
            "uploader",
            TokenScope {
                write: true,
                ..TokenScope::default()
            },
            None,
            now,
        )
        .expect("writer token");
    let expired = config
        .add_token(
            "expired-share",
            TokenScope::default(),
            Some(now + 3_600_000),
            now,
        )
        .expect("expiring token");
    config
        .tokens
        .get_mut("expired-share")
        .expect("record")
        .expires_ms = Some(1);
    let revokable = config
        .add_token("revokable", TokenScope::default(), None, now)
        .expect("revokable token");
    config.save(&vault_dir).expect("persist serve.json");
    let server = Server::start(&vault_dir, "127.0.0.1:0", config).expect("start serve");
    let base = server.url();

    let admin = HttpClient::new(&base, Some("tok-admin".to_string())).expect("admin client");
    let reader_client = HttpClient::new(&base, Some(reader.clone())).expect("reader client");
    let writer_client = HttpClient::new(&base, Some(writer.clone())).expect("writer client");

    // Legacy host token remains unrestricted.
    let all = admin.get("/ui/api/snapshots").expect("admin snapshots");
    assert_eq!(all.status, 200);
    assert_eq!(json_body(&all)["count"].as_u64(), Some(2));

    // Portal snapshot list is filtered to the scoped snapshot.
    let snapshots = reader_client
        .get("/ui/api/snapshots")
        .expect("scoped snapshots");
    assert_eq!(snapshots.status, 200);
    let snapshots_json = json_body(&snapshots);
    assert_eq!(snapshots_json["count"].as_u64(), Some(1));
    assert_eq!(snapshots_json["snapshots"][0]["seq"].as_u64(), Some(1));

    // Tree: in-scope listing works; root is filtered to the docs branch;
    // out-of-scope paths and snapshots are refused.
    let tree = reader_client
        .get("/ui/api/tree?seq=1&path=docs")
        .expect("tree docs");
    assert_eq!(tree.status, 200);
    let tree_text = body_text(&tree);
    assert!(tree_text.contains("notes.txt"), "{tree_text}");
    assert!(!tree_text.contains("secret.txt"), "{tree_text}");
    let root_tree = reader_client
        .get("/ui/api/tree?seq=1&path=")
        .expect("root tree");
    assert_eq!(root_tree.status, 200);
    let root_text = body_text(&root_tree);
    assert!(root_text.contains("docs"), "{root_text}");
    assert!(!root_text.contains("secret.txt"), "{root_text}");
    for path in [
        "/ui/api/tree?seq=1&path=secret.txt",
        "/ui/api/tree?seq=2&path=docs",
    ] {
        let denied = reader_client.get(path).expect("denied tree");
        assert_eq!(denied.status, 403, "{path}: {}", body_text(&denied));
    }

    // Text preview and file download enforce both snapshot and path.
    let text = reader_client
        .get("/ui/api/text?seq=1&path=docs/notes.txt")
        .expect("text");
    assert_eq!(text.status, 200);
    assert!(body_text(&text).contains("needle in the lake"));
    let file = reader_client
        .get("/ui/api/file?seq=1&path=docs/notes.txt")
        .expect("file");
    assert_eq!(file.status, 200);
    assert_eq!(file.body, b"needle in the lake\n");
    for path in [
        "/ui/api/text?seq=1&path=secret.txt",
        "/ui/api/text?seq=2&path=docs/notes.txt",
        "/ui/api/file?seq=1&path=secret.txt",
        "/ui/api/versions?path=secret.txt",
    ] {
        let denied = reader_client.get(path).expect("denied endpoint");
        assert_eq!(denied.status, 403, "{path}: {}", body_text(&denied));
    }
    let traversal = reader_client
        .get("/ui/api/text?seq=1&path=../secret.txt")
        .expect("traversal");
    assert!(
        traversal.status == 400 || traversal.status == 403,
        "traversal status {}",
        traversal.status
    );

    // Download of a folder is restricted to the prefix; the root request
    // is narrowed to the prefix subtree and never includes secret files.
    let archive = reader_client
        .get("/ui/api/download?seq=1&path=docs&format=tar")
        .expect("download docs");
    assert_eq!(archive.status, 200);
    assert!(
        archive
            .body
            .windows(b"notes.txt".len())
            .any(|w| w == b"notes.txt"),
        "archive contains in-scope notes"
    );
    assert!(
        !archive
            .body
            .windows(b"secret.txt".len())
            .any(|w| w == b"secret.txt"),
        "archive must not contain out-of-scope files"
    );
    let root_archive = reader_client
        .get("/ui/api/download?seq=1&path=&format=tar")
        .expect("download root");
    assert_eq!(root_archive.status, 200);
    assert!(!root_archive
        .body
        .windows(b"secret.txt".len())
        .any(|w| w == b"secret.txt"));

    // Search and version history never leak out-of-scope snapshots/paths.
    let search = reader_client
        .get("/ui/api/search?q=needle&content=1")
        .expect("search");
    assert_eq!(search.status, 200);
    let search_json = json_body(&search);
    let hits = search_json["hits"].as_array().expect("hits");
    assert!(!hits.is_empty(), "{search_json}");
    for hit in hits {
        assert_eq!(hit["path"].as_str(), Some("docs/notes.txt"), "{hit}");
        assert_eq!(hit["snapshots"], serde_json::json!([1]), "{hit}");
        assert_eq!(hit["snapshot_count"].as_u64(), Some(1), "{hit}");
    }
    let versions = reader_client
        .get("/ui/api/versions?path=docs/notes.txt")
        .expect("versions");
    assert_eq!(versions.status, 200);
    let versions_json = json_body(&versions);
    let version_list = versions_json["versions"].as_array().expect("versions");
    assert_eq!(version_list.len(), 1, "{versions_json}");
    assert_eq!(version_list[0]["snapshots"], serde_json::json!([1]));

    // WebDAV: allowed snapshot + prefix works; out-of-scope snapshot is
    // refused, out-of-scope paths are absent from files and listings.
    let dav_file = reader_client
        .get("/dav/snapshots/1/docs/notes.txt")
        .expect("dav file");
    assert_eq!(dav_file.status, 200);
    assert_eq!(dav_file.body, b"needle in the lake\n");
    let dav_latest = reader_client
        .get("/dav/latest/docs/notes.txt")
        .expect("dav latest");
    assert_eq!(dav_latest.status, 200);
    let dav_secret = reader_client
        .get("/dav/snapshots/1/secret.txt")
        .expect("dav secret");
    assert_eq!(dav_secret.status, 404);
    let dav_other_snapshot = reader_client
        .get("/dav/snapshots/2/docs/notes.txt")
        .expect("dav snapshot 2");
    assert_eq!(dav_other_snapshot.status, 403);
    let depth1 = vec![("depth".to_string(), "1".to_string())];
    let dav_listing = reader_client
        .send("PROPFIND", "/dav/snapshots/1/", &depth1, None)
        .expect("dav propfind");
    assert_eq!(dav_listing.status, 207);
    let listing_text = body_text(&dav_listing);
    assert!(listing_text.contains("docs"), "{listing_text}");
    assert!(!listing_text.contains("secret.txt"), "{listing_text}");
    let dav_snapshots = reader_client
        .send("PROPFIND", "/dav/snapshots/", &depth1, None)
        .expect("dav snapshots propfind");
    assert_eq!(dav_snapshots.status, 207);
    let snapshots_xml = body_text(&dav_snapshots);
    assert!(snapshots_xml.contains("00000001"), "{snapshots_xml}");
    assert!(!snapshots_xml.contains("00000002"), "{snapshots_xml}");
    let dav_version_out = reader_client
        .get("/dav/versions/docs/notes.txt/2")
        .expect("dav version 2");
    assert_eq!(dav_version_out.status, 403);
    let dav_version_in = reader_client
        .get("/dav/versions/docs/notes.txt/1")
        .expect("dav version 1");
    assert_eq!(dav_version_in.status, 200);

    // Raw vault protocol routes are refused for restricted scopes; the
    // filtered catalog lists only allowed manifest sequences.
    for path in [
        "/index",
        "/slabs/whatever.slab",
        "/manifests/00000001-x.lim",
    ] {
        let denied = reader_client.get(path).expect("raw denied");
        assert_eq!(denied.status, 403, "{path}");
    }
    let catalog = reader_client.get("/catalog").expect("catalog");
    assert_eq!(catalog.status, 200);
    let catalog_json = json_body(&catalog);
    let manifests = catalog_json["manifests"].as_array().expect("manifests");
    assert_eq!(manifests.len(), 1, "{catalog_json}");
    assert_eq!(manifests[0]["seq"].as_u64(), Some(1));

    // Read-only token cannot write; a write token can.
    let put_denied = reader_client
        .send(
            "PUT",
            "/manifests/00000009-deadbeef.lim",
            &[],
            Some(b"manifest bytes"),
        )
        .expect("reader put");
    assert_eq!(put_denied.status, 403);
    let put_ok = writer_client
        .send(
            "PUT",
            "/manifests/00000009-deadbeef.lim",
            &[],
            Some(b"manifest bytes"),
        )
        .expect("writer put");
    assert!(
        put_ok.status == 201 || put_ok.status == 200,
        "writer PUT status {}: {}",
        put_ok.status,
        body_text(&put_ok)
    );

    // Expired tokens are refused on every endpoint with 403.
    let expired_client = HttpClient::new(&base, Some(expired.clone())).expect("expired client");
    for path in ["/ui/api/snapshots", "/dav/snapshots/", "/catalog"] {
        let denied = expired_client.get(path).expect("expired request");
        assert_eq!(denied.status, 403, "{path}: {}", body_text(&denied));
    }

    // Revocation takes effect without a server restart: reload serve.json,
    // remove the token, save, and the next request is unauthorized.
    let mut disk = ServeConfig::load(&vault_dir).expect("load serve.json");
    assert!(disk.revoke_token("revokable"));
    disk.save(&vault_dir).expect("save serve.json");
    let revoked_client = HttpClient::new(&base, Some(revokable.clone())).expect("revoked client");
    let denied = revoked_client
        .get("/ui/api/snapshots")
        .expect("revoked request");
    assert_eq!(denied.status, 401);
}
