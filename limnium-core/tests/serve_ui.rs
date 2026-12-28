//! Read-only browser restore portal API and HTML tests (#214).

use std::fs;
use std::path::{Path, PathBuf};

use limnium_core::http::HttpClient;
use limnium_core::serve::{HostConfig, ServeConfig, Server};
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
    let dir =
        std::env::temp_dir().join(format!("limnium-http-ui-{}-{name}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn snapshot_vault(work: &Path) -> PathBuf {
    let vault_dir = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(src.join("docs/sub")).expect("src tree");
    fs::write(src.join("root.txt"), b"root file").expect("root");
    fs::write(src.join("docs/notes.txt"), b"needle in the lake\n").expect("notes");
    fs::write(src.join("docs/sub/b.txt"), b"second file").expect("b");
    fs::write(src.join("docs/pic.bin"), [0u8, 1, 2, 255, 0]).expect("pic");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    vault
        .snapshot(&src, "one", &SnapshotOptions::default())
        .expect("snapshot one");
    fs::write(src.join("docs/notes.txt"), b"needle in the lake, v2\n").expect("notes v2");
    vault
        .snapshot(&src, "two", &SnapshotOptions::default())
        .expect("snapshot two");
    drop(vault);
    vault_dir
}

fn ui_config() -> ServeConfig {
    let mut config = ServeConfig {
        ui: true,
        ..ServeConfig::default()
    };
    config.hosts.insert(
        "phone".to_string(),
        HostConfig {
            token: "tok-ui".to_string(),
            quota_bytes: None,
        },
    );
    config
}

fn json_body(response: &limnium_core::http::HttpResponse) -> serde_json::Value {
    serde_json::from_slice(&response.body).unwrap_or_else(|e| {
        panic!(
            "response is not JSON ({e}): {}",
            String::from_utf8_lossy(&response.body)
        )
    })
}

#[test]
#[allow(clippy::too_many_lines)]
fn browser_portal_is_read_only_authenticated_and_audited() {
    let work = workdir("portal");
    let _guard = Guard(work.clone());
    let vault_dir = snapshot_vault(&work);
    let mut server = Server::start(&vault_dir, "127.0.0.1:0", ui_config()).expect("start serve");
    let base = server.url();
    let anon = HttpClient::new(&base, None).expect("anon client");
    let client = HttpClient::new(&base, Some("tok-ui".to_string())).expect("auth client");

    // Static SPA is public, self-contained (no external URLs), and
    // carries a strict CSP.
    let html = anon.get("/ui").expect("GET /ui");
    assert_eq!(html.status, 200);
    assert_eq!(
        html.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    let html_text = String::from_utf8_lossy(&html.body);
    assert!(html_text.contains("data-i18n=\"web.title\""), "{html_text}");
    assert!(html_text.contains("/ui/app.js"), "{html_text}");
    for needle in ["http://", "https://", "//cdn", "integrity="] {
        assert!(!html_text.contains(needle), "SPA HTML references {needle}");
    }
    assert!(
        html.header("content-security-policy")
            .is_some_and(|csp| csp.contains("default-src 'none'")),
        "{html:?}"
    );
    let js = anon.get("/ui/app.js").expect("GET app.js");
    assert_eq!(js.status, 200);
    let js_text = String::from_utf8_lossy(&js.body);
    assert!(js_text.contains("/ui/api/snapshots"), "{js_text}");
    assert!(
        !js_text.contains("http://"),
        "SPA JS makes external requests"
    );
    let css = anon.get("/ui/app.css").expect("GET app.css");
    assert_eq!(css.status, 200);
    let css_text = String::from_utf8_lossy(&css.body);
    assert!(css_text.contains("prefers-reduced-motion"), "{css_text}");
    assert!(css_text.contains(":focus-visible"), "{css_text}");
    // The SPA never issues a write method.
    for method in ["POST", "PUT", "DELETE", "PATCH"] {
        assert!(
            !js_text.contains(&format!("\"{method}\"")),
            "SPA uses {method}"
        );
    }
    // Only GET is accepted on the static paths.
    let post = anon
        .send("POST", "/ui", &[], Some(b"{}"))
        .expect("POST /ui");
    assert_eq!(post.status, 405);

    // Existing locale catalogs drive the UI strings; unknown locales
    // fall back to English.
    let fr = anon.get("/ui/api/i18n?locale=fr").expect("i18n fr");
    assert_eq!(fr.status, 200);
    let fr_json = json_body(&fr);
    assert_eq!(fr_json["locale"], "fr");
    assert_eq!(fr_json["strings"]["web.open_vault"], "Ouvrir le coffre");
    assert!(fr_json["strings"]["nav.explorer"].is_string());
    let en = anon.get("/ui/api/i18n?locale=zz").expect("i18n fallback");
    assert_eq!(json_body(&en)["locale"], "en");
    assert_eq!(json_body(&en)["strings"]["web.title"], "Limnium vault");

    // API routes require the normal host bearer token.
    let no_auth = anon.get("/ui/api/snapshots").expect("no auth");
    assert_eq!(no_auth.status, 401);

    // Snapshot picker.
    let snaps = json_body(&client.get("/ui/api/snapshots").expect("snapshots"));
    assert_eq!(snaps["count"], 2, "{snaps}");
    assert_eq!(snaps["snapshots"][0]["seq"], 1);
    assert_eq!(snaps["snapshots"][1]["tag"], "two");

    // Folder browser.
    let tree = json_body(&client.get("/ui/api/tree?seq=2").expect("tree root"));
    let root_paths: Vec<&str> = tree["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .filter_map(|row| row["path"].as_str())
        .collect();
    assert!(root_paths.contains(&"root.txt"), "{root_paths:?}");
    assert!(root_paths.contains(&"docs"), "{root_paths:?}");
    let docs = json_body(
        &client
            .get("/ui/api/tree?seq=2&path=docs")
            .expect("tree docs"),
    );
    let docs_paths: Vec<&str> = docs["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .filter_map(|row| row["path"].as_str())
        .collect();
    assert!(docs_paths.contains(&"docs/notes.txt"), "{docs_paths:?}");
    assert!(docs_paths.contains(&"docs/sub"), "{docs_paths:?}");
    assert!(docs_paths.contains(&"docs/pic.bin"), "{docs_paths:?}");
    let missing = client.get("/ui/api/tree?seq=99").expect("missing seq");
    assert_eq!(missing.status, 404);
    let traversal = client
        .get("/ui/api/tree?seq=2&path=../catalog.json")
        .expect("traversal");
    assert_eq!(traversal.status, 400);

    // Find search: filename hits, and content search when opted in.
    let search = json_body(&client.get("/ui/api/search?q=notes").expect("search"));
    let hits = search["hits"].as_array().expect("hits");
    assert!(
        hits.iter().any(|hit| hit["path"] == "docs/notes.txt"),
        "{search}"
    );
    let content = json_body(
        &client
            .get("/ui/api/search?q=needle&content=1")
            .expect("content search"),
    );
    let content_hits = content["hits"].as_array().expect("content hits");
    assert!(
        content_hits
            .iter()
            .any(|hit| hit["path"] == "docs/notes.txt"),
        "{content}"
    );
    let empty_search = client.get("/ui/api/search?q=").expect("empty search");
    assert_eq!(empty_search.status, 400);

    // Versions / history.
    let versions = json_body(
        &client
            .get("/ui/api/versions?path=docs/notes.txt")
            .expect("versions"),
    );
    assert_eq!(versions["path"], "docs/notes.txt");
    assert!(
        !versions["versions"]
            .as_array()
            .expect("versions")
            .is_empty(),
        "expected a version run: {versions}"
    );

    // Text preview (binary refused).
    let text = json_body(
        &client
            .get("/ui/api/text?seq=2&path=docs/notes.txt")
            .expect("text"),
    );
    assert_eq!(text["text"], "needle in the lake, v2\n");
    assert_eq!(text["truncated"], false);
    let binary = client
        .get("/ui/api/text?seq=2&path=docs/pic.bin")
        .expect("binary text");
    assert_eq!(binary.status, 415);

    // Single-file download + audit.
    let file = client
        .get("/ui/api/file?seq=2&path=root.txt")
        .expect("file");
    assert_eq!(file.status, 200);
    assert_eq!(file.body, b"root file");
    assert!(file
        .header("content-disposition")
        .is_some_and(|value| value.contains("attachment")));

    // Folder ZIP download.
    let zip = client
        .get("/ui/api/download?seq=2&path=docs&format=zip")
        .expect("zip");
    assert_eq!(zip.status, 200);
    assert_eq!(zip.header("content-type"), Some("application/zip"));
    assert!(zip.body.starts_with(b"PK\x03\x04"));
    let zip_text = String::from_utf8_lossy(&zip.body);
    assert!(zip_text.contains("notes.txt"), "zip names");
    assert!(zip_text.contains("sub/b.txt"), "zip nested name");
    assert!(zip_text.contains("needle in the lake, v2"), "zip data");

    // Folder TAR download (USTAR).
    let tar = client
        .get("/ui/api/download?seq=2&path=docs&format=tar")
        .expect("tar");
    assert_eq!(tar.status, 200);
    assert_eq!(tar.header("content-type"), Some("application/x-tar"));
    assert_eq!(&tar.body[257..263], b"ustar\0");
    let tar_text = String::from_utf8_lossy(&tar.body);
    assert!(tar_text.contains("notes.txt"), "tar names");

    // Single-file archive download.
    let single = client
        .get("/ui/api/download?seq=2&path=docs/notes.txt&format=zip")
        .expect("single zip");
    assert_eq!(single.status, 200);
    let single_text = String::from_utf8_lossy(&single.body);
    assert!(single_text.contains("notes.txt"), "{single_text}");
    assert!(
        single_text.contains("needle in the lake, v2"),
        "{single_text}"
    );

    // Bad archive requests.
    let bad_format = client
        .get("/ui/api/download?seq=2&path=docs&format=rar")
        .expect("bad format");
    assert_eq!(bad_format.status, 400);
    let bad_seq = client
        .get("/ui/api/download?seq=99&path=docs&format=zip")
        .expect("bad seq");
    assert_eq!(bad_seq.status, 404);
    let missing_seq = client.get("/ui/api/download?path=docs").expect("no seq");
    assert_eq!(missing_seq.status, 400);

    // Every download is audited.
    let audit = fs::read_to_string(vault_dir.join("serve-audit.jsonl")).expect("audit log");
    let lines: Vec<serde_json::Value> = audit
        .lines()
        .map(|line| serde_json::from_str(line).expect("audit line json"))
        .collect();
    assert!(lines.len() >= 4, "expected audit lines, got {lines:?}");
    for line in &lines {
        assert_eq!(line["action"], "download");
        assert_eq!(line["host"], "phone");
        assert_eq!(line["seq"], 2);
    }
    assert!(lines
        .iter()
        .any(|line| line["format"] == "zip" && line["path"] == "docs"));
    assert!(lines
        .iter()
        .any(|line| line["format"] == "tar" && line["path"] == "docs"));
    assert!(lines
        .iter()
        .any(|line| line["format"] == "file" && line["path"] == "root.txt"));

    // No write path exists: every write method is refused, and the
    // vault is unchanged (still two snapshots, no new manifests).
    let manifest_count_before = fs::read_dir(vault_dir.join("snapshots"))
        .expect("snapshots dir")
        .count();
    for (method, path) in [
        ("POST", "/ui/api/snapshots"),
        ("PUT", "/ui/api/file?seq=2&path=root.txt"),
        ("DELETE", "/ui/api/download?seq=2&path=docs&format=zip"),
        ("PATCH", "/ui/api/tree?seq=2"),
    ] {
        let response = client
            .send(method, path, &[], Some(b"{}"))
            .expect("write attempt");
        assert_eq!(response.status, 405, "{method} {path}");
    }
    let after = json_body(&client.get("/ui/api/snapshots").expect("snapshots after"));
    assert_eq!(after["count"], 2);
    let manifest_count_after = fs::read_dir(vault_dir.join("snapshots"))
        .expect("snapshots dir")
        .count();
    assert_eq!(manifest_count_before, manifest_count_after);

    server.stop();
}

#[test]
fn browser_portal_is_off_by_default() {
    let work = workdir("off");
    let _guard = Guard(work.clone());
    let vault_dir = snapshot_vault(&work);
    let mut config = ServeConfig::default();
    config.hosts.insert(
        "phone".to_string(),
        HostConfig {
            token: "tok-ui".to_string(),
            quota_bytes: None,
        },
    );
    let mut server = Server::start(&vault_dir, "127.0.0.1:0", config).expect("start serve");
    let base = server.url();
    let anon = HttpClient::new(&base, None).expect("anon");
    let client = HttpClient::new(&base, Some("tok-ui".to_string())).expect("auth");
    assert_eq!(anon.get("/ui").expect("ui").status, 404);
    assert_eq!(client.get("/ui/api/snapshots").expect("api").status, 404);
    assert_eq!(
        client.get("/ui/api/i18n?locale=en").expect("i18n").status,
        404
    );
    let _ = vault_dir;
    server.stop();
}
