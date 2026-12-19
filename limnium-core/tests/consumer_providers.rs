//! `OAuth2` consumer provider tests (#105): token refresh/rotation,
//! device-code and loopback PKCE flows, Dropbox / Google Drive /
//! `OneDrive` clients against local mock HTTP servers, cloud sync /
//! resume / restore, credentials redaction, and WORM refusal.

#![allow(clippy::too_many_lines)]

mod common;

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use common::{MockDropbox, MockGdrive, MockOAuth, MockOneDrive};
use limnium_core::cloud::{
    bootstrap_provider, cloud_sync, test_provider_endpoint, CloudSyncOptions,
};
use limnium_core::cost::{PriceBook, StorageClass};
use limnium_core::dropbox::{DropboxClient, DropboxTransport};
use limnium_core::gdrive::{GoogleDriveClient, GoogleDriveTransport};
use limnium_core::oauth::{
    token_file_ref, token_ref_path, LoopbackOptions, OAuthProviderKind, OAuthRefreshConfig,
    OAuthToken, TokenManager,
};
use limnium_core::onedrive::{OneDriveClient, OneDriveTransport};
use limnium_core::provider_route::{
    parse_provider_locator, ProviderConfig, ProviderEndpoint, ProviderRouter, ProviderTransport,
};
use limnium_core::worm::{WormObjectKind, WormUploadContext};
use limnium_core::{SnapshotOptions, Vault, VaultError};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-consumer-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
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

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis() as u64)
}

fn write_token(path: &Path, access: &str, refresh: Option<&str>, expires_at_ms: u64) -> String {
    let token = OAuthToken {
        access_token: access.to_string(),
        refresh_token: refresh.map(str::to_string),
        expires_at_ms,
        token_type: Some("Bearer".to_string()),
    };
    limnium_core::oauth::save_token_file(path, &token).expect("save token file");
    token_file_ref(path).expect("token ref")
}

fn refresh_config(
    token_ref: &str,
    oauth: &MockOAuth,
    client_id: &str,
    secret_ref: Option<&str>,
) -> OAuthRefreshConfig {
    OAuthRefreshConfig {
        token_ref: token_ref.to_string(),
        token_url: oauth.token_url(),
        client_id: client_id.to_string(),
        client_secret_ref: secret_ref.map(str::to_string),
        max_attempts: 3,
        retry_delay_ms: 0,
        timeout_secs: 5,
    }
}

fn dropbox_transport(
    mock: &MockDropbox,
    oauth: &MockOAuth,
    token_ref: &str,
    prefix: &str,
) -> DropboxTransport {
    let mut transport = DropboxTransport::new(token_ref, "dropbox-client");
    transport.prefix = prefix.to_string();
    transport.api_base = mock.endpoint().to_string();
    transport.content_base = mock.endpoint().to_string();
    transport.token_url = oauth.token_url();
    transport.max_attempts = 3;
    transport.retry_delay_ms = 0;
    transport.timeout_secs = 5;
    transport
}

fn gdrive_transport(
    mock: &MockGdrive,
    oauth: &MockOAuth,
    token_ref: &str,
    prefix: &str,
) -> GoogleDriveTransport {
    let mut transport = GoogleDriveTransport::new(token_ref, "drive-client");
    transport.prefix = prefix.to_string();
    transport.drive_base = mock.drive_base();
    transport.upload_base = mock.upload_base();
    transport.token_url = oauth.token_url();
    transport.max_attempts = 3;
    transport.retry_delay_ms = 0;
    transport.timeout_secs = 5;
    transport
}

fn onedrive_transport(
    mock: &MockOneDrive,
    oauth: &MockOAuth,
    token_ref: &str,
    prefix: &str,
) -> OneDriveTransport {
    let mut transport = OneDriveTransport::new(token_ref, "graph-client");
    transport.prefix = prefix.to_string();
    transport.graph_base = mock.graph_base();
    transport.token_url = oauth.token_url();
    transport.max_attempts = 3;
    transport.retry_delay_ms = 0;
    transport.timeout_secs = 5;
    transport
}

fn provider_config(endpoint: ProviderEndpoint) -> ProviderConfig {
    ProviderConfig {
        providers: vec![endpoint],
        allow_archive: false,
        limits: limnium_core::RateLimitConfig::default(),
    }
}

fn slab_names(vault: &Vault) -> Vec<String> {
    vault
        .slab_locators()
        .into_iter()
        .map(|(_, locators, _)| {
            locators
                .iter()
                .find_map(|uri| {
                    limnifs_core::locator::local_sidecar_name(uri)
                        .ok()
                        .map(str::to_string)
                })
                .expect("local slab sidecar locator")
        })
        .collect()
}

fn vault_fixture(name: &str, len: usize, seed: u64) -> (PathBuf, PathBuf, Vault, Vec<u8>) {
    let work = workdir(name);
    let vault_dir = work.join("vault");
    std::fs::create_dir_all(&vault_dir).expect("vault dir");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let original = noise(len, seed);
    std::fs::write(src.join("data.bin"), &original).expect("write data");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snapshot");
    vault.checkpoint().expect("checkpoint");
    (work, vault_dir, vault, original)
}

// ---------------------------------------------------------------------------
// OAuth token handling + flows
// ---------------------------------------------------------------------------

#[test]
fn oauth_refresh_covers_expiry_rotation_retry_and_redaction() {
    let dir = workdir("oauth-refresh");
    let token_path = dir.join("token.json");
    let oauth = MockOAuth::start();

    // Expired token: refresh happens before the API request, the refresh
    // token is preserved when the server does not rotate it.
    let token_ref = write_token(&token_path, "expired-access", Some("refresh-1"), 1);
    let manager =
        TokenManager::new(refresh_config(&token_ref, &oauth, "client-1", None)).expect("manager");
    let access = manager.access_token().expect("refreshed access token");
    assert_eq!(access, "access-1");
    let stored = limnium_core::oauth::load_token_file(&token_path).expect("token file");
    assert_eq!(stored.access_token, "access-1");
    assert_eq!(stored.refresh_token.as_deref(), Some("refresh-1"));
    assert!(stored.expires_at_ms > now_ms(), "expiry recorded");
    let request = oauth.requests().into_iter().next().expect("request");
    assert_eq!(request.path, "/token");
    let body = String::from_utf8_lossy(&request.body).into_owned();
    assert!(body.contains("grant_type=refresh_token"), "{body}");
    assert!(body.contains("refresh_token=refresh-1"), "{body}");

    // 503 on the token endpoint is retried; a 400 fails with a redacted
    // message that carries no token value.
    let oauth_retry = MockOAuth::start();
    let retry_path = dir.join("retry.json");
    let retry_ref = write_token(&retry_path, "expired", Some("refresh-retry"), 1);
    oauth_retry.fail_next(503, 1);
    let manager =
        TokenManager::new(refresh_config(&retry_ref, &oauth_retry, "client", None)).expect("mgr");
    assert_eq!(manager.access_token().expect("retry"), "access-1");
    assert_eq!(oauth_retry.token_request_count(), 2, "one 503 + success");

    let oauth_err = MockOAuth::start();
    let err_path = dir.join("err.json");
    let err_ref = write_token(
        &err_path,
        "secret-access-token",
        Some("secret-refresh-token"),
        1,
    );
    oauth_err.fail_next(400, 1);
    let manager =
        TokenManager::new(refresh_config(&err_ref, &oauth_err, "client", None)).expect("mgr");
    let error = manager.access_token().unwrap_err().to_string();
    assert!(error.contains("400"), "{error}");
    assert!(!error.contains("secret-access-token"), "{error}");
    assert!(!error.contains("secret-refresh-token"), "{error}");

    // Rotated refresh token is persisted on disk.
    let oauth_rotate = MockOAuth::start();
    oauth_rotate.set_rotate_refresh(true);
    let rotate_path = dir.join("rotate.json");
    let rotate_ref = write_token(&rotate_path, "expired", Some("refresh-old"), 1);
    let manager =
        TokenManager::new(refresh_config(&rotate_ref, &oauth_rotate, "client", None)).expect("mgr");
    assert_eq!(manager.access_token().expect("rotate"), "access-1");
    let stored = limnium_core::oauth::load_token_file(&rotate_path).expect("rotated file");
    assert_eq!(stored.refresh_token.as_deref(), Some("refresh-1"));

    // Raw token references are refused; only file:PATH resolves.
    assert!(
        token_ref_path("ya29.raw-token").is_err(),
        "raw token refused"
    );
    assert_eq!(
        token_ref_path("file:/tmp/x.json").expect("file ref"),
        PathBuf::from("/tmp/x.json")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn oauth_device_code_flow_polls_and_reports_user_prompt() {
    let oauth = MockOAuth::start();
    oauth.device_polls_pending(2);
    let mut prompts = Vec::new();
    let token = limnium_core::oauth::run_device_code_flow(
        "client-1",
        None,
        "Files.ReadWrite",
        &oauth.device_url(),
        &oauth.token_url(),
        Some(5),
        5,
        &mut |authorization| {
            assert!(!format!("{authorization:?}").contains("device-code-1"));
            prompts.push(limnium_core::oauth::device_prompt_text(authorization));
        },
    )
    .expect("device flow");
    assert_eq!(token.access_token, "access-1");
    assert!(token.refresh_token.is_some(), "refresh token returned");
    assert_eq!(prompts.len(), 1);
    assert!(prompts[0].contains("ABCD-1234"), "{prompts:?}");
    assert!(
        prompts[0].contains("http://example.invalid/device"),
        "{prompts:?}"
    );
    // Two pending polls plus the successful token request.
    assert_eq!(oauth.token_request_count(), 3, "2 pending + 1 success");

    // Dropbox does not support device-code authorization.
    assert!(!OAuthProviderKind::Dropbox.supports_device_flow());
}

fn parse_query_pairs(url: &str) -> Vec<(String, String)> {
    let Some((_, query)) = url.split_once('?') else {
        return Vec::new();
    };
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(key, value)| (percent_decode(key), percent_decode(value)))
        .collect()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(value) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
            {
                out.push(value);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn oauth_loopback_pkce_callback_returns_token() {
    let oauth = MockOAuth::start();
    let options = LoopbackOptions {
        client_id: "client-loopback".to_string(),
        client_secret_ref: None,
        scope: "scope-a".to_string(),
        auth_url: oauth.auth_url(),
        token_url: oauth.token_url(),
        extra_auth_params: vec![("prompt".to_string(), "consent".to_string())],
        timeout_secs: 5,
        max_attempts: 3,
        retry_delay_ms: 0,
    };
    let token = limnium_core::oauth::run_loopback_flow(&options, &mut |url| {
        let pairs = parse_query_pairs(url);
        let redirect = pairs
            .iter()
            .find(|(key, _)| key == "redirect_uri")
            .map(|(_, value)| value.clone())
            .expect("redirect_uri");
        let state = pairs
            .iter()
            .find(|(key, _)| key == "state")
            .map(|(_, value)| value.clone())
            .expect("state");
        assert!(
            pairs
                .iter()
                .any(|(key, value)| key == "code_challenge_method" && value == "S256"),
            "PKCE S256 challenge present"
        );
        assert!(
            pairs
                .iter()
                .any(|(key, value)| key == "prompt" && value == "consent"),
            "extra auth params preserved"
        );
        std::thread::spawn(move || {
            let listener_addr = redirect
                .strip_prefix("http://")
                .expect("http redirect")
                .split('/')
                .next()
                .expect("address");
            let mut stream =
                std::net::TcpStream::connect(listener_addr).expect("connect callback");
            let request = format!(
                "GET /callback?code=auth-code&state={state} HTTP/1.1\r\nHost: {listener_addr}\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(request.as_bytes()).expect("write callback");
            let mut response = String::new();
            stream.read_to_string(&mut response).expect("read callback");
            assert!(response.contains("200 OK"), "{response}");
        });
    })
    .expect("loopback flow");
    assert_eq!(token.access_token, "access-1");
    let requests = oauth.requests();
    let token_request = requests
        .iter()
        .find(|request| request.path == "/token")
        .expect("token exchange request");
    let body = String::from_utf8_lossy(&token_request.body).into_owned();
    assert!(body.contains("grant_type=authorization_code"), "{body}");
    assert!(body.contains("code=auth-code"), "{body}");
    assert!(body.contains("code_verifier="), "{body}");
}

// ---------------------------------------------------------------------------
// Dropbox
// ---------------------------------------------------------------------------

#[test]
fn dropbox_client_crud_ranges_sessions_and_retries() {
    let dir = workdir("dropbox-crud");
    let oauth = MockOAuth::start();
    let mock = MockDropbox::start();
    mock.create_folder("/limnium/slabs");
    mock.require_token("token-1");
    let token_ref = write_token(
        &dir.join("dbx.json"),
        "token-1",
        Some("refresh-1"),
        now_ms() + 3_600_000,
    );
    let transport = dropbox_transport(&mock, &oauth, &token_ref, "limnium/slabs/");
    let client = DropboxClient::from_transport(&transport).expect("client");

    let payload = noise(1024, 3);
    client.put_object("slab-0.bin", &payload).expect("put");
    assert_eq!(
        mock.get_object("/limnium/slabs/slab-0.bin")
            .expect("stored object"),
        payload
    );
    assert_eq!(client.get_object("slab-0.bin").expect("get"), payload);
    assert_eq!(
        client
            .get_object_range("slab-0.bin", 10, 20)
            .expect("ranged get"),
        payload[10..30]
    );
    assert!(
        client
            .get_object_range("slab-0.bin", 5000, 10)
            .expect("416 empty")
            .is_empty(),
        "416 range must be empty"
    );
    assert_eq!(
        client.head_object("slab-0.bin").expect("head"),
        Some(payload.len() as u64)
    );
    assert_eq!(
        client.head_object("missing.bin").expect("head missing"),
        None
    );
    let listed = client.list_objects("").expect("list");
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].name, "slab-0.bin");
    assert_eq!(listed[0].size, payload.len() as u64);
    assert!(listed[0].name == "slab-0.bin", "filtered by prefix");

    // Retryable 503 is retried within the bounded attempt count.
    mock.reset_requests();
    mock.fail_next(503, 1);
    client.get_object("slab-0.bin").expect("retry get");
    let downloads = mock
        .requests()
        .iter()
        .filter(|request| request.path == "/2/files/download")
        .count();
    assert_eq!(downloads, 2, "one 503 + success");

    // Upload session path for objects at/above the threshold.
    let mut session_transport = transport.clone();
    session_transport.upload_session_threshold = 16;
    let session_client = DropboxClient::from_transport(&session_transport).expect("session client");
    let large = noise(96, 9);
    session_client
        .put_object("slab-session.bin", &large)
        .expect("session put");
    assert_eq!(
        mock.get_object("/limnium/slabs/slab-session.bin")
            .expect("session object"),
        large
    );
    let paths: Vec<String> = mock
        .requests()
        .into_iter()
        .map(|request| request.path)
        .collect();
    assert!(
        paths
            .iter()
            .any(|path| path == "/2/files/upload_session/start"),
        "{paths:?}"
    );
    assert!(
        paths
            .iter()
            .any(|path| path == "/2/files/upload_session/finish"),
        "{paths:?}"
    );

    // NotFound surfaces honestly; delete is idempotent.
    assert!(matches!(
        client.get_object("missing.bin").unwrap_err(),
        limnium_core::dropbox::DropboxError::NotFound
    ));
    client.delete_object("slab-0.bin").expect("delete");
    assert!(mock.get_object("/limnium/slabs/slab-0.bin").is_none());
    client
        .delete_object("slab-0.bin")
        .expect("delete idempotent");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dropbox_refreshes_expired_and_rejected_tokens() {
    let dir = workdir("dropbox-refresh");
    let oauth = MockOAuth::start();
    let mock = MockDropbox::start();
    mock.create_folder("/limnium/slabs");
    mock.require_token("access-1");

    // Expired token file -> proactive refresh before the API call.
    let expired_path = dir.join("expired.json");
    let expired_ref = write_token(&expired_path, "expired-access", Some("refresh-1"), 1);
    let transport = dropbox_transport(&mock, &oauth, &expired_ref, "limnium/slabs/");
    let client = DropboxClient::from_transport(&transport).expect("client");
    assert!(
        client
            .list_objects("")
            .expect("list after refresh")
            .is_empty(),
        "list empty after refresh"
    );
    let stored = limnium_core::oauth::load_token_file(&expired_path).expect("token");
    assert_eq!(stored.access_token, "access-1");

    // 401 on an unexpired-but-stale token refreshes once and retries.
    let oauth2 = MockOAuth::start();
    let mock2 = MockDropbox::start();
    mock2.create_folder("/limnium/slabs");
    mock2.require_token("access-1");
    let stale_path = dir.join("stale.json");
    let stale_ref = write_token(
        &stale_path,
        "stale-access",
        Some("refresh-2"),
        now_ms() + 3_600_000,
    );
    let transport = dropbox_transport(&mock2, &oauth2, &stale_ref, "limnium/slabs/");
    let client = DropboxClient::from_transport(&transport).expect("client");
    assert!(
        client
            .list_objects("")
            .expect("list after 401 refresh")
            .is_empty(),
        "list empty after 401 refresh"
    );
    assert_eq!(oauth2.token_request_count(), 1, "one refresh");
    let stored = limnium_core::oauth::load_token_file(&stale_path).expect("token");
    assert_eq!(stored.access_token, "access-1");
    assert_eq!(stored.refresh_token.as_deref(), Some("refresh-2"));

    // Unusable token with no refresh token errors without leaking it.
    let no_refresh_path = dir.join("no-refresh.json");
    let no_refresh_ref = write_token(
        &no_refresh_path,
        "secret-access-7",
        None,
        now_ms() + 3_600_000,
    );
    let mock3 = MockDropbox::start();
    mock3.create_folder("/limnium/slabs");
    mock3.require_token("other-token");
    let transport = dropbox_transport(&mock3, &oauth2, &no_refresh_ref, "limnium/slabs/");
    let client = DropboxClient::from_transport(&transport).expect("client");
    let error = client.list_objects("").unwrap_err().to_string();
    assert!(error.contains("refresh_token"), "{error}");
    assert!(!error.contains("secret-access-7"), "{error}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Google Drive
// ---------------------------------------------------------------------------

#[test]
fn gdrive_client_crud_pagination_resumable_and_errors() {
    let dir = workdir("gdrive-crud");
    let oauth = MockOAuth::start();
    let mock = MockGdrive::start();
    mock.require_token("drive-token");
    let token_ref = write_token(
        &dir.join("gdrive.json"),
        "drive-token",
        Some("refresh-g"),
        now_ms() + 3_600_000,
    );
    let mut transport = gdrive_transport(&mock, &oauth, &token_ref, "limnium/slabs/");
    transport.resumable_threshold = 64;
    let client = GoogleDriveClient::from_transport(&transport).expect("client");

    let payload = noise(40, 4);
    client
        .put_object("slab-0.bin", &payload)
        .expect("small put");
    assert_eq!(
        mock.get_object("limnium/slabs/slab-0.bin").expect("stored"),
        payload
    );
    assert_eq!(client.get_object("slab-0.bin").expect("get"), payload);
    assert_eq!(
        client.get_object_range("slab-0.bin", 5, 10).expect("range"),
        payload[5..15]
    );
    assert_eq!(
        client.head_object("slab-0.bin").expect("head"),
        Some(payload.len() as u64)
    );
    let listed = client.list_objects("").expect("list");
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].name, "slab-0.bin");
    assert_eq!(listed[0].size, payload.len() as u64);

    // Overwrite replaces media of the existing file (no duplicate names).
    let updated = noise(48, 5);
    client.put_object("slab-0.bin", &updated).expect("update");
    assert_eq!(
        client.get_object("slab-0.bin").expect("get updated"),
        updated
    );
    assert_eq!(mock.object_names().len(), 1, "update not duplicate");

    // Resumable upload at/above the threshold.
    let large = noise(200, 6);
    client
        .put_object("slab-large.bin", &large)
        .expect("resumable put");
    assert_eq!(
        mock.get_object("limnium/slabs/slab-large.bin")
            .expect("large stored"),
        large
    );
    assert!(
        mock.requests()
            .iter()
            .any(|request| request.query("uploadType") == Some("resumable")),
        "resumable initiator used"
    );
    assert!(
        mock.requests()
            .iter()
            .any(|request| request.path.starts_with("/upload_session/")),
        "upload session PUT used"
    );

    // Pagination across files.
    mock.set_page_size(1);
    let listed = client.list_objects("").expect("paginated list");
    assert_eq!(listed.len(), 2, "{listed:?}");
    assert_eq!(listed[0].name, "slab-0.bin");
    assert_eq!(listed[1].name, "slab-large.bin");
    mock.set_page_size(1000);

    // Failed upload retries, then reports the status.
    mock.reset_requests();
    mock.fail_next(500, 3);
    let error = client.put_object("slab-fail.bin", b"nope").unwrap_err();
    assert!(error.to_string().contains("500"), "{error}");

    // NotFound and idempotent delete.
    assert!(matches!(
        client.get_object("missing.bin").unwrap_err(),
        limnium_core::gdrive::GoogleDriveError::NotFound
    ));
    client.delete_object("slab-0.bin").expect("delete");
    assert!(client.get_object("slab-0.bin").is_err(), "deleted");
    client
        .delete_object("slab-0.bin")
        .expect("delete idempotent");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// OneDrive / Microsoft Graph
// ---------------------------------------------------------------------------

#[test]
fn onedrive_client_crud_folders_pagination_redirect_and_errors() {
    let dir = workdir("onedrive-crud");
    let oauth = MockOAuth::start();
    let mock = MockOneDrive::start();
    mock.require_token("graph-token");
    let token_ref = write_token(
        &dir.join("onedrive.json"),
        "graph-token",
        Some("refresh-o"),
        now_ms() + 3_600_000,
    );
    let transport = onedrive_transport(&mock, &oauth, &token_ref, "limnium/slabs/");
    let client = OneDriveClient::from_transport(&transport).expect("client");

    // Missing prefix folder: listing reports NotFound, ensure_folder
    // creates every segment.
    assert!(client.list_objects("").unwrap_err().is_not_found());
    assert!(client.ensure_folder().expect("ensure folder"));
    assert!(!client.ensure_folder().expect("ensure folder idempotent"));
    assert!(
        client.list_objects("").expect("list empty").is_empty(),
        "list empty"
    );

    let payload = noise(600, 7);
    client.put_object("slab-0.bin", &payload).expect("put");
    assert_eq!(
        mock.get_object("limnium/slabs/slab-0.bin").expect("stored"),
        payload
    );
    assert_eq!(client.get_object("slab-0.bin").expect("get"), payload);
    assert_eq!(
        client
            .get_object_range("slab-0.bin", 12, 30)
            .expect("range"),
        payload[12..42]
    );
    assert_eq!(
        client.head_object("slab-0.bin").expect("head"),
        Some(payload.len() as u64)
    );
    let listed = client.list_objects("").expect("list");
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].name, "slab-0.bin");

    // Second object + pagination (page size 1).
    let second = noise(128, 8);
    client.put_object("slab-1.bin", &second).expect("put 2");
    mock.set_page_size(1);
    let listed = client.list_objects("").expect("paginated list");
    assert_eq!(listed.len(), 2, "{listed:?}");
    assert_eq!(listed[0].name, "slab-0.bin");
    assert_eq!(listed[1].name, "slab-1.bin");
    mock.set_page_size(1000);

    // 302 download redirect is followed with Range preserved.
    mock.set_redirect_download(true);
    assert_eq!(
        client.get_object("slab-0.bin").expect("redirect get"),
        payload
    );
    assert_eq!(
        client
            .get_object_range("slab-0.bin", 100, 20)
            .expect("redirect range"),
        payload[100..120]
    );
    mock.set_redirect_download(false);

    // Retryable status is retried.
    mock.reset_requests();
    mock.fail_next(503, 1);
    client.get_object("slab-1.bin").expect("retry get");
    let content_gets = mock
        .requests()
        .iter()
        .filter(|request| request.method == "GET" && request.path.ends_with(":/content"))
        .count();
    assert_eq!(content_gets, 2, "one 503 + success");

    // NotFound and idempotent delete.
    assert_eq!(
        client.head_object("missing.bin").expect("head missing"),
        None
    );
    client.delete_object("slab-0.bin").expect("delete");
    assert!(mock.get_object("limnium/slabs/slab-0.bin").is_none());
    client
        .delete_object("slab-0.bin")
        .expect("delete idempotent");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Cloud sync / resume / restore
// ---------------------------------------------------------------------------

/// Shared assertion helper for a consumer backend sync/resume/restore cycle.
#[allow(clippy::too_many_arguments)]
fn sync_resume_restore_cycle(
    work: &Path,
    vault_dir: &Path,
    vault: &mut Vault,
    original: &[u8],
    names: &[String],
    provider_id: &str,
    fail_first_upload: &dyn Fn(),
    object_count: &dyn Fn() -> usize,
) {
    let dry = cloud_sync(
        vault,
        &CloudSyncOptions {
            providers: vec![provider_id.to_string()],
            dry_run: true,
            resume: true,
            allow_archive: false,
            max_objects: None,
            bytes_per_second: None,
        },
        &mut |_| {},
    )
    .expect("dry-run");
    assert_eq!(dry.replicas_written, 0);
    assert_eq!(dry.replicas_planned as usize, names.len());
    assert!(dry.cost_preview_total_usd > 0.0);
    assert_eq!(dry.metadata_policy, "slabs-only");

    // First upload fails (3 retried 500s); the failure is reported and
    // the remaining slabs upload.
    fail_first_upload();
    let failed = cloud_sync(
        vault,
        &CloudSyncOptions {
            providers: vec![provider_id.to_string()],
            dry_run: false,
            resume: false,
            allow_archive: false,
            max_objects: None,
            bytes_per_second: None,
        },
        &mut |_| {},
    )
    .expect("failing sync");
    assert!(!failed.complete, "{failed:?}");
    assert_eq!(failed.failures.len(), 1, "{failed:?}");
    assert_eq!(failed.failures[0].provider, provider_id);

    let resumed = cloud_sync(
        vault,
        &CloudSyncOptions {
            providers: vec![provider_id.to_string()],
            dry_run: false,
            resume: true,
            allow_archive: false,
            max_objects: None,
            bytes_per_second: None,
        },
        &mut |_| {},
    )
    .expect("resume");
    assert!(resumed.complete, "{resumed:?}");
    assert!(resumed.failures.is_empty(), "{resumed:?}");
    assert_eq!(resumed.replicas_written, 1, "{resumed:?}");
    assert_eq!(object_count(), names.len(), "all slab objects present");

    // Placement copies every slab through the same backend transport.
    let placed = vault
        .place_provider_replicas(&[provider_id.to_string()])
        .expect("placement");
    assert_eq!(placed.replicas_written as usize, names.len());
    assert!(placed.bytes_written > 0);
    assert_eq!(object_count(), names.len(), "placement kept objects");

    let locators: Vec<String> = vault
        .slab_locators()
        .into_iter()
        .flat_map(|(_, locators, _)| locators)
        .collect();
    assert!(
        locators
            .iter()
            .filter_map(|uri| parse_provider_locator(uri))
            .all(|(provider, _)| provider == provider_id),
        "{locators:?}"
    );
    let stats = vault.provider_stats();
    let usage = stats.get(provider_id).expect("provider stats");
    assert!(usage.objects_written >= names.len() as u64, "{usage:?}");

    // Provider router reads through the configured transport.
    let book = PriceBook::default_2026();
    let config = ProviderConfig::load(vault_dir).expect("providers config");
    let router = ProviderRouter::from_config(vault_dir, &config, &book).expect("router");
    let first = &names[0];
    let fetched = router
        .fetch(
            &[format!("provider:{provider_id}/{first}")],
            Some((0, 16)),
            None,
            false,
        )
        .expect("fetch")
        .expect("route");
    assert_eq!(fetched.provider, provider_id);
    assert_eq!(fetched.bytes.len(), 16);

    let dest = work.join("restore");
    let restored = vault.restore(1, None, &dest, true).expect("restore");
    assert!(restored.files >= 1);
    assert_eq!(
        std::fs::read(dest.join("data.bin")).expect("restored data"),
        original
    );
    let usage = vault
        .provider_stats()
        .get(provider_id)
        .cloned()
        .expect("stats after restore");
    assert!(usage.requests > 0 && usage.bytes_fetched > 0, "{usage:?}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn dropbox_cloud_sync_resume_and_restore() {
    let (work, vault_dir, mut vault, original) = vault_fixture("dropbox-sync", 400_000, 11);
    let oauth = MockOAuth::start();
    let mock = MockDropbox::start();
    mock.create_folder("/limnium/slabs");
    mock.require_token("sync-token");
    let token_ref = write_token(
        &vault_dir.join("dropbox.token.json"),
        "sync-token",
        Some("refresh"),
        now_ms() + 3_600_000,
    );
    let transport = dropbox_transport(&mock, &oauth, &token_ref, "limnium/slabs/");
    let config = provider_config(ProviderEndpoint {
        id: "b2".to_string(),
        transport: ProviderTransport::Dropbox(transport),
        latency_ms: 0,
        storage_class: None,
    });
    config.save(&vault_dir).expect("save providers");
    vault.set_provider_config(&config).expect("router config");
    let names = slab_names(&vault);
    assert!(!names.is_empty(), "expected slabs");

    let object_count = || {
        mock.object_paths()
            .iter()
            .filter(|path| path.starts_with("/limnium/slabs/"))
            .count()
    };
    sync_resume_restore_cycle(
        &work,
        &vault_dir,
        &mut vault,
        &original,
        &names,
        "b2",
        &|| mock.fail_next(500, 3),
        &object_count,
    );
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
#[allow(clippy::too_many_lines)]
fn gdrive_cloud_sync_resume_and_restore() {
    let (work, vault_dir, mut vault, original) = vault_fixture("gdrive-sync", 400_000, 13);
    let oauth = MockOAuth::start();
    let mock = MockGdrive::start();
    mock.require_token("sync-token");
    let token_ref = write_token(
        &vault_dir.join("gdrive.token.json"),
        "sync-token",
        Some("refresh"),
        now_ms() + 3_600_000,
    );
    let mut transport = gdrive_transport(&mock, &oauth, &token_ref, "limnium/slabs/");
    transport.resumable_threshold = 32 * 1024;
    let config = provider_config(ProviderEndpoint {
        id: "b2".to_string(),
        transport: ProviderTransport::GoogleDrive(transport),
        latency_ms: 0,
        storage_class: None,
    });
    config.save(&vault_dir).expect("save providers");
    vault.set_provider_config(&config).expect("router config");
    let names = slab_names(&vault);
    assert!(!names.is_empty(), "expected slabs");

    let object_count = || {
        mock.object_names()
            .iter()
            .filter(|name| name.starts_with("limnium/slabs/"))
            .count()
    };
    sync_resume_restore_cycle(
        &work,
        &vault_dir,
        &mut vault,
        &original,
        &names,
        "b2",
        &|| mock.fail_next(500, 3),
        &object_count,
    );
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
#[allow(clippy::too_many_lines)]
fn onedrive_cloud_sync_resume_and_restore() {
    let (work, vault_dir, mut vault, original) = vault_fixture("onedrive-sync", 400_000, 17);
    let oauth = MockOAuth::start();
    let mock = MockOneDrive::start();
    mock.create_folder("limnium/slabs");
    mock.require_token("sync-token");
    let token_ref = write_token(
        &vault_dir.join("onedrive.token.json"),
        "sync-token",
        Some("refresh"),
        now_ms() + 3_600_000,
    );
    let transport = onedrive_transport(&mock, &oauth, &token_ref, "limnium/slabs/");
    let config = provider_config(ProviderEndpoint {
        id: "b2".to_string(),
        transport: ProviderTransport::OneDrive(transport),
        latency_ms: 0,
        storage_class: None,
    });
    config.save(&vault_dir).expect("save providers");
    vault.set_provider_config(&config).expect("router config");
    let names = slab_names(&vault);
    assert!(!names.is_empty(), "expected slabs");

    let object_count = || {
        mock.object_paths()
            .iter()
            .filter(|path| path.starts_with("limnium/slabs/"))
            .count()
    };
    sync_resume_restore_cycle(
        &work,
        &vault_dir,
        &mut vault,
        &original,
        &names,
        "b2",
        &|| mock.fail_next(500, 3),
        &object_count,
    );
    let _ = std::fs::remove_dir_all(&work);
}

// ---------------------------------------------------------------------------
// Bootstrap / connection test / credential redaction / WORM refusal
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines)]
fn consumer_provider_bootstrap_test_and_layout_validation() {
    let dir = workdir("consumer-bootstrap");

    // Dropbox: missing folder -> error, --create-bucket creates it.
    let oauth = MockOAuth::start();
    let dbx = MockDropbox::start();
    dbx.require_token("t");
    let token_ref = write_token(&dir.join("dbx.json"), "t", Some("r"), now_ms() + 3_600_000);
    let transport = dropbox_transport(&dbx, &oauth, &token_ref, "limnium/slabs/");
    let endpoint = ProviderEndpoint {
        id: "b2".to_string(),
        transport: ProviderTransport::Dropbox(transport.clone()),
        latency_ms: 0,
        storage_class: None,
    };
    let error = bootstrap_provider(&dir, &endpoint, false)
        .unwrap_err()
        .to_string();
    assert!(error.contains("does not exist"), "{error}");
    let report = bootstrap_provider(&dir, &endpoint, true).expect("bootstrap create");
    assert!(report.bucket_created, "{report:?}");
    dbx.put_object("/limnium/slabs/manifest.lim", b"metadata");
    let mut cold = endpoint.clone();
    cold.storage_class = Some(StorageClass::Cold);
    let report = bootstrap_provider(&dir, &cold, false).expect("bootstrap cold");
    assert!(!report.layout_ok, "{report:?}");
    assert!(report
        .warnings
        .iter()
        .any(|warning| warning.contains("manifest.lim")));
    let test = test_provider_endpoint(&dir, &endpoint, true).expect("test dropbox");
    assert!(test.ok, "{test:?}");
    assert!(
        !dbx.object_paths()
            .iter()
            .any(|path| path.contains(".limnium-probe-")),
        "probe cleaned up"
    );

    // Google Drive bootstrap + test with write probe.
    let drive = MockGdrive::start();
    drive.require_token("t");
    let token_ref = write_token(
        &dir.join("drive.json"),
        "t",
        Some("r"),
        now_ms() + 3_600_000,
    );
    let transport = gdrive_transport(&drive, &oauth, &token_ref, "limnium/slabs/");
    let endpoint = ProviderEndpoint {
        id: "b2".to_string(),
        transport: ProviderTransport::GoogleDrive(transport),
        latency_ms: 0,
        storage_class: None,
    };
    let report = bootstrap_provider(&dir, &endpoint, false).expect("drive bootstrap");
    assert!(report.layout_ok, "{report:?}");
    let test = test_provider_endpoint(&dir, &endpoint, true).expect("test drive");
    assert!(test.ok, "{test:?}");
    assert!(
        !drive
            .object_names()
            .iter()
            .any(|name| name.contains(".limnium-probe-")),
        "probe cleaned up"
    );

    // OneDrive: missing folder error, create, layout validation, probe.
    let od = MockOneDrive::start();
    od.require_token("t");
    let token_ref = write_token(&dir.join("od.json"), "t", Some("r"), now_ms() + 3_600_000);
    let transport = onedrive_transport(&od, &oauth, &token_ref, "limnium/slabs/");
    let endpoint = ProviderEndpoint {
        id: "b2".to_string(),
        transport: ProviderTransport::OneDrive(transport),
        latency_ms: 0,
        storage_class: None,
    };
    let error = bootstrap_provider(&dir, &endpoint, false)
        .unwrap_err()
        .to_string();
    assert!(error.contains("does not exist"), "{error}");
    let report = bootstrap_provider(&dir, &endpoint, true).expect("onedrive bootstrap");
    assert!(report.bucket_created, "{report:?}");
    od.put_object("limnium/slabs/manifest.lim", b"metadata");
    let mut cold = endpoint.clone();
    cold.storage_class = Some(StorageClass::Cold);
    let report = bootstrap_provider(&dir, &cold, false).expect("onedrive cold");
    assert!(!report.layout_ok, "{report:?}");
    let test = test_provider_endpoint(&dir, &endpoint, true).expect("test onedrive");
    assert!(test.ok, "{test:?}");
    assert!(
        !od.object_paths()
            .iter()
            .any(|path| path.contains(".limnium-probe-")),
        "probe cleaned up"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn consumer_provider_configs_store_references_only_and_redact() {
    let dir = workdir("consumer-redact");
    let token_path = dir.join("token.json");
    let token_ref = write_token(
        &token_path,
        "SECRET-ACCESS-VALUE",
        Some("SECRET-REFRESH-VALUE"),
        1,
    );
    let mut config = ProviderConfig::default();
    config.providers.push(ProviderEndpoint {
        id: "b2".to_string(),
        transport: ProviderTransport::Dropbox(DropboxTransport::new(token_ref.clone(), "client")),
        latency_ms: 0,
        storage_class: None,
    });
    config.providers.push(ProviderEndpoint {
        id: "r2".to_string(),
        transport: ProviderTransport::GoogleDrive(GoogleDriveTransport::new(
            token_ref.clone(),
            "client",
        )),
        latency_ms: 0,
        storage_class: None,
    });
    config.providers.push(ProviderEndpoint {
        id: "wasabi".to_string(),
        transport: ProviderTransport::OneDrive(OneDriveTransport::new(token_ref.clone(), "client")),
        latency_ms: 0,
        storage_class: None,
    });
    config.validate().expect("valid references");
    config.save(&dir).expect("save config");
    let text = std::fs::read_to_string(dir.join("providers.json")).expect("read");
    let escaped_ref = serde_json::to_string(&token_ref).expect("json");
    assert!(text.contains(escaped_ref.trim_matches('"')), "{text}");
    assert!(!text.contains("SECRET-ACCESS-VALUE"), "{text}");
    assert!(!text.contains("SECRET-REFRESH-VALUE"), "{text}");

    // Raw token refs and raw secret fields are rejected.
    let mut raw_ref = config.clone();
    raw_ref.providers[0].transport =
        ProviderTransport::Dropbox(DropboxTransport::new("sl.raw-token", "client"));
    assert!(raw_ref.validate().is_err(), "raw token ref rejected");
    let parsed: Result<ProviderConfig, _> = serde_json::from_str(
        r#"{"providers":[{"id":"b2","transport":{"dropbox":{"token_ref":"file:/tmp/t","client_id":"c","access_token":"raw"}}}]}"#,
    );
    assert!(parsed.is_err(), "raw access_token field rejected");

    // OAuthToken Debug redacts secrets.
    let token = limnium_core::oauth::load_token_file(&token_path).expect("token");
    let debug = format!("{token:?}");
    assert!(!debug.contains("SECRET-ACCESS-VALUE"), "{debug}");
    assert!(!debug.contains("SECRET-REFRESH-VALUE"), "{debug}");

    // Recovery bundle credential refs redact token file paths.
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn consumer_providers_refuse_worm_object_lock() {
    let dir = workdir("consumer-worm");
    std::fs::write(
        dir.join("policy.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 1,
            "placement": {
                "providers": [{
                    "name": "b2",
                    "failure_domain": "b2",
                    "media": "object",
                    "local": false,
                    "object_lock": true
                }]
            },
            "worm": { "mode": "compliance", "retention_days": 30 }
        }))
        .expect("policy json"),
    )
    .expect("write policy");

    let token_ref = write_token(
        &dir.join("token.json"),
        "t",
        Some("r"),
        now_ms() + 3_600_000,
    );
    let transports = vec![
        ProviderTransport::Dropbox(DropboxTransport::new(token_ref.clone(), "c")),
        ProviderTransport::GoogleDrive(GoogleDriveTransport::new(token_ref.clone(), "c")),
        ProviderTransport::OneDrive(OneDriveTransport::new(token_ref, "c")),
    ];
    let now = 1_800_000_000_000u64;
    let mut ctx = WormUploadContext::for_vault(&dir, now).expect("worm ctx");
    for transport in &transports {
        ctx.prepare_provider("b2", transport).expect("prepare");
        let error = ctx
            .lock_uploaded_as(
                "b2",
                transport,
                WormObjectKind::Slab,
                "slab-0.bin",
                "0-abc",
                now,
            )
            .expect_err("non-S3 transport refuses Object Lock");
        assert!(matches!(error, VaultError::PolicyRefused(_)), "{error}");
        assert!(error.to_string().contains("Object Lock"), "{error}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn oauth_client_secret_refs_resolve_env_and_file_for_refresh() {
    let dir = workdir("oauth-secret-refs");
    let secret_env = "LIMNIUM_TEST_OAUTH_CLIENT_SECRET_105";
    std::env::set_var(secret_env, "env-client-secret-value");

    // env:VAR client secret is resolved in memory and sent on refresh.
    let oauth = MockOAuth::start();
    let token_path = dir.join("env.json");
    let token_ref = write_token(&token_path, "expired", Some("refresh-env"), 1);
    let config = OAuthRefreshConfig {
        token_ref: token_ref.clone(),
        token_url: oauth.token_url(),
        client_id: "client".to_string(),
        client_secret_ref: Some(format!("env:{secret_env}")),
        max_attempts: 2,
        retry_delay_ms: 0,
        timeout_secs: 5,
    };
    let manager = TokenManager::new(config).expect("manager");
    let debug = format!("{manager:?}");
    assert!(!debug.contains("env-client-secret-value"), "{debug}");
    assert_eq!(manager.access_token().expect("refresh"), "access-1");
    let request = oauth
        .requests()
        .into_iter()
        .find(|request| request.path == "/token")
        .expect("token request");
    let pairs = parse_form_body(&request.body);
    assert_eq!(
        form_field(&pairs, "client_secret"),
        Some("env-client-secret-value"),
        "{pairs:?}"
    );
    assert_eq!(form_field(&pairs, "refresh_token"), Some("refresh-env"));

    // file:PATH client secret resolves from the referenced file.
    let secret_path = dir.join("client-secret.txt");
    std::fs::write(&secret_path, "file-client-secret-value\n").expect("write secret");
    let oauth_file = MockOAuth::start();
    let file_token_path = dir.join("file.json");
    let file_token_ref = write_token(&file_token_path, "expired", Some("refresh-file"), 1);
    let config = OAuthRefreshConfig {
        token_ref: file_token_ref,
        token_url: oauth_file.token_url(),
        client_id: "client".to_string(),
        client_secret_ref: Some(format!("file:{}", secret_path.display())),
        max_attempts: 2,
        retry_delay_ms: 0,
        timeout_secs: 5,
    };
    let manager = TokenManager::new(config).expect("manager");
    assert_eq!(manager.access_token().expect("file refresh"), "access-1");
    let request = oauth_file
        .requests()
        .into_iter()
        .find(|request| request.path == "/token")
        .expect("token request");
    let pairs = parse_form_body(&request.body);
    assert_eq!(
        form_field(&pairs, "client_secret"),
        Some("file-client-secret-value"),
        "{pairs:?}"
    );

    // A missing env reference names the variable and never a value.
    let oauth_missing = MockOAuth::start();
    let missing_path = dir.join("missing.json");
    let missing_ref = write_token(&missing_path, "expired", Some("refresh-missing"), 1);
    let config = OAuthRefreshConfig {
        token_ref: missing_ref,
        token_url: oauth_missing.token_url(),
        client_id: "client".to_string(),
        client_secret_ref: Some("env:LIMNIUM_TEST_OAUTH_SECRET_UNSET_105".to_string()),
        max_attempts: 2,
        retry_delay_ms: 0,
        timeout_secs: 5,
    };
    let manager = TokenManager::new(config).expect("manager");
    let error = manager.access_token().unwrap_err().to_string();
    assert!(
        error.contains("LIMNIUM_TEST_OAUTH_SECRET_UNSET_105"),
        "{error}"
    );
    assert!(!error.contains("refresh-missing"), "{error}");
    std::env::remove_var(secret_env);
    let _ = std::fs::remove_dir_all(&dir);
}

fn parse_form_body(body: &[u8]) -> Vec<(String, String)> {
    percent_decode(&String::from_utf8_lossy(body))
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((key, value)) => (key.to_string(), value.to_string()),
            None => (pair.to_string(), String::new()),
        })
        .collect()
}

fn form_field<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}
