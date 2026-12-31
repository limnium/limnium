//! `SaaS` backup source tests (#219): Google Workspace (Drive changes,
//! Gmail history/`.eml`+metadata, Calendar `.ics`), Microsoft 365
//! (Graph `OneDrive` + Outlook delta), and Nextcloud (`WebDAV` chunked
//! reads): initial + delta sync, byte-identical restore, deletion
//! tombstones, rate-limit/quota backoff, and OAuth/keychain token
//! refresh against local mock servers.

#![allow(clippy::too_many_lines)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use common::{MockGoogleWorkspace, MockMicrosoft365, MockNextcloud, MockOAuth};
use limnium_core::credentials::{KeychainBackend as _, MemoryKeychain};
use limnium_core::oauth::{save_token_file, token_file_ref, OAuthToken};
use limnium_core::saas::{
    add_source_endpoint, render_event_ics, source_mirror_dir, source_status, sync_source_with,
    IcsAttendee, IcsEvent, IcsEventTime, SourceEndpoint, SourceKind, SourceSyncOptions,
};
use limnium_core::Vault;
use serde_json::json;

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("limnium-saas-{}-{name}-{n}", std::process::id()));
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

fn read_restored(dir: &Path, rel: &str) -> Vec<u8> {
    std::fs::read(dir.join(rel)).unwrap_or_else(|error| panic!("read {rel}: {error}"))
}

fn restore(vault: &mut Vault, seq: u64, dest: &Path) {
    let report = vault.restore(seq, None, dest, true).expect("restore");
    assert!(report.files >= 1, "restored files: {report:?}");
}

fn oauth_form_pairs(body: &[u8]) -> Vec<(String, String)> {
    String::from_utf8_lossy(body)
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((key, value)) => (key.to_string(), value.to_string()),
            None => (pair.to_string(), String::new()),
        })
        .collect()
}

fn form_value<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

fn write_expired_token(path: &Path, refresh: &str) -> String {
    let token = OAuthToken {
        access_token: "expired-access".to_string(),
        refresh_token: Some(refresh.to_string()),
        expires_at_ms: 1,
        token_type: Some("Bearer".to_string()),
    };
    save_token_file(path, &token).expect("save token");
    token_file_ref(path).expect("token ref")
}

fn calendar_event(id: &str, summary: &str, updated: &str) -> IcsEvent {
    IcsEvent {
        id: id.to_string(),
        status: Some("confirmed".to_string()),
        summary: Some(summary.to_string()),
        description: Some("Daily sync".to_string()),
        location: Some("Room A".to_string()),
        updated: Some(updated.to_string()),
        start: Some(IcsEventTime {
            date_time: Some("2024-05-02T09:00:00Z".to_string()),
            date: None,
        }),
        end: Some(IcsEventTime {
            date_time: Some("2024-05-02T09:30:00Z".to_string()),
            date: None,
        }),
        attendees: vec![IcsAttendee {
            email: Some("alice@example.test".to_string()),
        }],
    }
}

fn write_valid_token(path: &Path, access: &str) -> String {
    let token = OAuthToken {
        access_token: access.to_string(),
        refresh_token: Some("refresh-valid".to_string()),
        expires_at_ms: limnium_core::now_ms() + 3_600_000,
        token_type: Some("Bearer".to_string()),
    };
    save_token_file(path, &token).expect("save token");
    token_file_ref(path).expect("token ref")
}

#[test]
fn google_failed_delta_keeps_cursor_and_resumes() {
    let work = workdir("google-resume");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let mock = MockGoogleWorkspace::start();
    mock.require_token("drive-token");
    let token_ref = write_valid_token(&work.join("token.json"), "drive-token");

    let mut endpoint = SourceEndpoint::new("resume", SourceKind::GoogleWorkspace);
    endpoint.services = vec!["drive".to_string()];
    endpoint.token_ref = token_ref;
    endpoint.client_id = "resume-client".to_string();
    endpoint.drive_base = Some(mock.drive_base());
    endpoint.max_attempts = 3;
    endpoint.retry_delay_ms = 0;
    endpoint.timeout_secs = 5;
    add_source_endpoint(&vault_dir, endpoint).expect("add source");

    let id = mock.put_drive_file("a.txt", b"one");
    let backend = Arc::new(MemoryKeychain::new());
    let first = sync_source_with(
        &mut vault,
        "resume",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("initial sync");
    let cursor_before = first
        .cursors
        .get("drive")
        .cloned()
        .expect("drive cursor recorded");

    mock.update_drive_file(&id, b"two");
    mock.put_drive_file("b.txt", b"three");
    // Exhaust all three attempts: the delta never materializes.
    mock.fail_next(500, 3);
    let error = sync_source_with(
        &mut vault,
        "resume",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect_err("failed delta");
    assert!(error.to_string().contains("500"), "{error}");
    let status = source_status(&vault_dir, Some("resume")).expect("status");
    let state = status[0].state.as_ref().expect("state");
    assert_eq!(
        state.drive_cursor.as_deref(),
        Some(cursor_before.as_str()),
        "cursor must not advance when a delta fails"
    );

    // Rerun: the same delta is fetched from the preserved cursor and
    // materialized into the next snapshot.
    let resumed = sync_source_with(
        &mut vault,
        "resume",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("resumed sync");
    assert_eq!(resumed.snapshot.seq, 2, "{resumed:?}");
    let dest = work.join("restore");
    restore(&mut vault, resumed.snapshot.seq, &dest);
    assert_eq!(read_restored(&dest, "drive/a.txt"), b"two");
    assert_eq!(read_restored(&dest, "drive/b.txt"), b"three");
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn google_workspace_sync_initial_delta_restore_tombstones_and_keychain_refresh() {
    let work = workdir("google");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let oauth = MockOAuth::start();
    let mock = MockGoogleWorkspace::start();
    mock.require_token("access-1");

    let backend = Arc::new(MemoryKeychain::new());
    backend
        .set(
            "limnium-source",
            "google-token",
            &serde_json::to_string(&OAuthToken {
                access_token: "expired-access".to_string(),
                refresh_token: Some("refresh-google".to_string()),
                expires_at_ms: 1,
                token_type: Some("Bearer".to_string()),
            })
            .expect("token json"),
        )
        .expect("seed keychain token");
    backend
        .set("limnium-source", "google-secret", "KEYCHAIN-CLIENT-SECRET")
        .expect("seed keychain secret");

    let mut endpoint = SourceEndpoint::new("work", SourceKind::GoogleWorkspace);
    endpoint.token_ref = "keychain:limnium-source/google-token".to_string();
    endpoint.client_id = "google-client".to_string();
    endpoint.client_secret_ref = Some("keychain:limnium-source/google-secret".to_string());
    endpoint.token_url = Some(oauth.token_url());
    endpoint.drive_base = Some(mock.drive_base());
    endpoint.gmail_base = Some(mock.gmail_base());
    endpoint.calendar_base = Some(mock.calendar_base());
    endpoint.max_attempts = 3;
    endpoint.retry_delay_ms = 0;
    endpoint.timeout_secs = 5;
    add_source_endpoint(&vault_dir, endpoint).expect("add source");

    // Fixture: Drive (binary, Office-format native doc), Gmail messages
    // + labels, Calendar events.
    let notes = b"hello drive".to_vec();
    let report_bytes = noise(3000, 1);
    let docx_export = b"PK\x03\x04-spec-docx-export".to_vec();
    let notes_id = mock.put_drive_file("notes.txt", &notes);
    let report_id = mock.put_drive_file("report.docx", &report_bytes);
    let _doc_id = mock.put_drive_document("Spec", &docx_export);
    let raw1 = b"From: alice@example.test\r\nSubject: One\r\n\r\nbody one\r\n".to_vec();
    let raw2 = b"From: bob@example.test\r\nSubject: Two\r\n\r\nbody two\r\n".to_vec();
    mock.put_gmail_message("msg-1", &raw1, &["INBOX", "Label_1"]);
    mock.put_gmail_message("msg-2", &raw2, &["INBOX"]);
    let event_json = |summary: &str| {
        json!({
            "id": "ev-1",
            "status": "confirmed",
            "summary": summary,
            "description": "Daily sync",
            "location": "Room A",
            "updated": "2024-05-01T10:00:00Z",
            "start": {"dateTime": "2024-05-02T09:00:00Z"},
            "end": {"dateTime": "2024-05-02T09:30:00Z"},
            "attendees": [{"email": "alice@example.test"}],
        })
    };
    mock.put_calendar_event("primary", event_json("Standup"));
    mock.put_calendar_event(
        "primary",
        json!({
            "id": "ev-2",
            "status": "confirmed",
            "summary": "Other",
            "updated": "2024-05-01T11:00:00Z",
            "start": {"date": "2024-05-03"},
            "end": {"date": "2024-05-04"},
        }),
    );

    // Initial sync: expired keychain token is refreshed via MockOAuth.
    let first = sync_source_with(
        &mut vault,
        "work",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("initial sync");
    assert_eq!(first.kind, SourceKind::GoogleWorkspace);
    assert_eq!(first.services, ["calendar", "drive", "gmail"]);
    assert_eq!(first.snapshot.seq, 1);
    assert_eq!(first.rate_limit_retries, 0);
    assert_eq!(first.tag, "source:work");
    assert!(first.files_written >= 8, "{first:?}");
    assert_eq!(
        oauth.token_request_count(),
        1,
        "expired keychain token refreshed once"
    );
    let token_request = oauth
        .requests()
        .into_iter()
        .find(|request| request.path == "/token")
        .expect("token request");
    let pairs = oauth_form_pairs(&token_request.body);
    assert_eq!(form_value(&pairs, "refresh_token"), Some("refresh-google"));
    assert_eq!(
        form_value(&pairs, "client_secret"),
        Some("KEYCHAIN-CLIENT-SECRET")
    );
    let stored = backend
        .get("limnium-source", "google-token")
        .expect("keychain get")
        .expect("token entry");
    let stored: OAuthToken = serde_json::from_str(stored.expose()).expect("rotated token JSON");
    assert_eq!(stored.access_token, "access-1");
    assert!(
        stored.expires_at_ms > limnium_core::now_ms(),
        "expiry updated"
    );
    assert_eq!(
        stored.refresh_token.as_deref(),
        Some("refresh-google"),
        "refresh token preserved"
    );
    assert!(first.cursors.contains_key("drive"), "{:?}", first.cursors);
    assert!(first.cursors.contains_key("gmail"), "{:?}", first.cursors);
    assert!(
        first.cursors.contains_key("calendar:primary"),
        "{:?}",
        first.cursors
    );
    assert_eq!(first.tombstones_recorded, 0);

    let dest1 = work.join("restore-1");
    restore(&mut vault, first.snapshot.seq, &dest1);
    assert_eq!(read_restored(&dest1, "drive/notes.txt"), notes);
    assert_eq!(read_restored(&dest1, "drive/report.docx"), report_bytes);
    assert_eq!(read_restored(&dest1, "drive/Spec.docx"), docx_export);
    assert_eq!(read_restored(&dest1, "gmail/msg-1.eml"), raw1);
    assert_eq!(read_restored(&dest1, "gmail/msg-2.eml"), raw2);
    let metadata: serde_json::Value =
        serde_json::from_slice(&read_restored(&dest1, "gmail/messages/msg-1.json"))
            .expect("gmail metadata JSON");
    assert_eq!(metadata["id"], "msg-1");
    assert_eq!(metadata["labels"], json!(["INBOX", "Work"]));
    assert_eq!(metadata["stored_path"], "gmail/msg-1.eml");
    let labels: serde_json::Value =
        serde_json::from_slice(&read_restored(&dest1, "gmail/labels.json")).expect("labels JSON");
    assert_eq!(labels.as_array().expect("labels array").len(), 3);
    assert!(labels.to_string().contains("Work"), "{labels}");
    let expected_ics = render_event_ics(&calendar_event("ev-1", "Standup", "2024-05-01T10:00:00Z"));
    assert_eq!(
        read_restored(&dest1, "calendar/primary/ev-1.ics"),
        expected_ics.as_bytes()
    );
    let cal_meta: serde_json::Value =
        serde_json::from_slice(&read_restored(&dest1, "calendar/primary/ev-1.json"))
            .expect("calendar metadata JSON");
    assert_eq!(cal_meta["calendar_id"], "primary");
    assert!(dest1.join("calendar/primary/ev-2.ics").is_file());

    // Delta: update/add/delete across all three services, with a quota
    // 403 and a 429 injected so backoff/retry is exercised.
    mock.reset_requests();
    mock.update_drive_file(&notes_id, b"hello drive v2");
    mock.delete_drive_file(&report_id);
    let _added_id = mock.put_drive_file("new.txt", b"new file");
    let raw3 = b"From: carol@example.test\r\nSubject: Three\r\n\r\nbody three\r\n".to_vec();
    mock.put_gmail_message("msg-3", &raw3, &["INBOX", "Label_2"]);
    mock.delete_gmail_message("msg-2");
    mock.put_calendar_event("primary", event_json("Standup v2"));
    mock.cancel_calendar_event("primary", "ev-2");
    mock.fail_quota_next(1);
    mock.fail_next(429, 1);

    let second = sync_source_with(
        &mut vault,
        "work",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("delta sync");
    assert_eq!(second.snapshot.seq, 2);
    assert!(second.rate_limit_retries >= 2, "{second:?}");
    assert_eq!(oauth.token_request_count(), 1, "token not refreshed again");
    assert!(second.files_deleted >= 3, "{second:?}");
    assert!(
        second.tombstones.iter().any(|t| t.service == "drive"
            && t.item_id == report_id
            && t.path == "drive/report.docx"),
        "{:?}",
        second.tombstones
    );
    assert!(
        second
            .tombstones
            .iter()
            .any(|t| t.service == "gmail" && t.path == "gmail/msg-2.eml"),
        "{:?}",
        second.tombstones
    );
    assert!(
        second
            .tombstones
            .iter()
            .any(|t| t.service == "calendar" && t.path == "calendar/primary/ev-2.ics"),
        "{:?}",
        second.tombstones
    );
    let tombstone_file: serde_json::Value = serde_json::from_slice(
        &std::fs::read(vault_dir.join("sources/work/tombstones.json")).expect("tombstones file"),
    )
    .expect("tombstones JSON");
    assert_eq!(tombstone_file["version"], 1);
    let recorded = tombstone_file["tombstones"]
        .as_array()
        .expect("tombstone array");
    assert!(
        recorded.iter().any(|t| t["path"] == "drive/report.docx"),
        "{tombstone_file}"
    );
    assert_eq!(second.total_tombstones as usize, recorded.len());

    let dest2 = work.join("restore-2");
    restore(&mut vault, second.snapshot.seq, &dest2);
    assert_eq!(read_restored(&dest2, "drive/notes.txt"), b"hello drive v2");
    assert_eq!(read_restored(&dest2, "drive/new.txt"), b"new file");
    assert!(
        !dest2.join("drive/report.docx").exists(),
        "deleted drive file absent"
    );
    assert_eq!(read_restored(&dest2, "gmail/msg-3.eml"), raw3);
    assert!(
        !dest2.join("gmail/msg-2.eml").exists(),
        "deleted eml absent"
    );
    assert!(
        !dest2.join("gmail/messages/msg-2.json").exists(),
        "deleted metadata absent"
    );
    assert_eq!(
        read_restored(&dest2, "calendar/primary/ev-1.ics"),
        render_event_ics(&calendar_event(
            "ev-1",
            "Standup v2",
            "2024-05-01T10:00:00Z"
        ))
        .as_bytes()
    );
    assert!(!dest2.join("calendar/primary/ev-2.ics").exists());
    assert!(!dest2.join("calendar/primary/ev-2.json").exists());

    // The earlier snapshot still restores the deleted bytes unchanged.
    let dest_old = work.join("restore-old");
    restore(&mut vault, first.snapshot.seq, &dest_old);
    assert_eq!(read_restored(&dest_old, "drive/report.docx"), report_bytes);
    assert_eq!(read_restored(&dest_old, "gmail/msg-2.eml"), raw2);
    assert!(dest_old.join("calendar/primary/ev-2.ics").is_file());
    assert!(source_mirror_dir(&vault_dir, "work")
        .join("drive/new.txt")
        .is_file());

    // No secret ever reaches vault metadata or state.
    let state_text =
        std::fs::read_to_string(vault_dir.join("sources/work/state.json")).expect("state");
    let config_text =
        std::fs::read_to_string(vault_dir.join("sources.json")).expect("sources config");
    for secret in [
        "access-1",
        "expired-access",
        "refresh-google",
        "KEYCHAIN-CLIENT-SECRET",
    ] {
        assert!(!state_text.contains(secret), "state leaked {secret}");
        assert!(!config_text.contains(secret), "config leaked {secret}");
    }
    let status = source_status(&vault_dir, Some("work")).expect("status");
    assert_eq!(status.len(), 1);
    assert!(status[0].state.is_some());
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn microsoft_365_sync_initial_delta_restore_tombstones_and_file_token_refresh() {
    let work = workdir("microsoft");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let oauth = MockOAuth::start();
    let mock = MockMicrosoft365::start();
    mock.require_token("access-1");
    mock.set_redirect_download(true);
    let token_ref = write_expired_token(&work.join("ms.token.json"), "refresh-ms");

    let mut endpoint = SourceEndpoint::new("m365", SourceKind::Microsoft365);
    endpoint.token_ref = token_ref;
    endpoint.client_id = "ms-client".to_string();
    endpoint.token_url = Some(oauth.token_url());
    endpoint.graph_base = Some(mock.graph_base());
    endpoint.max_attempts = 3;
    endpoint.retry_delay_ms = 0;
    endpoint.timeout_secs = 5;
    add_source_endpoint(&vault_dir, endpoint).expect("add source");

    let budget = noise(2500, 11);
    let notes = noise(1200, 12);
    let old = noise(300, 13);
    let budget_id = mock.put_onedrive_file("budget.xlsx", "Finance", &budget);
    let _notes_id = mock.put_onedrive_file("notes.docx", "", &notes);
    let old_id = mock.put_onedrive_file("old.txt", "", &old);
    let mime1 = b"From: a@example.test\r\nSubject: Welcome\r\n\r\nwelcome\r\n".to_vec();
    let mime2 = b"From: b@example.test\r\nSubject: Invoice\r\n\r\ninvoice\r\n".to_vec();
    mock.put_outlook_message("AAMk-msg1", "inbox", &mime1, "Welcome");
    mock.put_outlook_message("AAMk-msg2", "inbox", &mime2, "Invoice");

    let backend = Arc::new(MemoryKeychain::new());
    let first = sync_source_with(
        &mut vault,
        "m365",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("initial sync");
    assert_eq!(first.kind, SourceKind::Microsoft365);
    assert_eq!(first.services, ["onedrive", "outlook"]);
    assert_eq!(first.snapshot.seq, 1);
    assert_eq!(
        oauth.token_request_count(),
        1,
        "expired file token refreshed"
    );
    let token_request = oauth
        .requests()
        .into_iter()
        .find(|request| request.path == "/token")
        .expect("token request");
    let pairs = oauth_form_pairs(&token_request.body);
    assert_eq!(form_value(&pairs, "refresh_token"), Some("refresh-ms"));
    let stored = limnium_core::oauth::load_token_file(&work.join("ms.token.json"))
        .expect("refreshed token file");
    assert_eq!(stored.access_token, "access-1");
    assert_eq!(stored.refresh_token.as_deref(), Some("refresh-ms"));
    assert!(
        first.cursors.contains_key("onedrive"),
        "{:?}",
        first.cursors
    );
    assert!(
        first.cursors.contains_key("outlook:inbox"),
        "{:?}",
        first.cursors
    );

    let dest1 = work.join("restore-1");
    restore(&mut vault, first.snapshot.seq, &dest1);
    assert_eq!(
        read_restored(&dest1, "onedrive/Finance/budget.xlsx"),
        budget
    );
    assert_eq!(read_restored(&dest1, "onedrive/notes.docx"), notes);
    assert_eq!(read_restored(&dest1, "onedrive/old.txt"), old);
    let onedrive_meta: serde_json::Value = serde_json::from_slice(&read_restored(
        &dest1,
        &format!("_limnium/onedrive/{budget_id}.json"),
    ))
    .expect("onedrive metadata JSON");
    assert_eq!(onedrive_meta["item"]["name"], "budget.xlsx");
    assert_eq!(onedrive_meta["stored_path"], "onedrive/Finance/budget.xlsx");
    assert_eq!(read_restored(&dest1, "outlook/inbox/AAMk-msg1.eml"), mime1);
    assert_eq!(read_restored(&dest1, "outlook/inbox/AAMk-msg2.eml"), mime2);
    let outlook_meta: serde_json::Value = serde_json::from_slice(&read_restored(
        &dest1,
        "outlook/inbox/messages/AAMk-msg1.json",
    ))
    .expect("outlook metadata JSON");
    assert_eq!(outlook_meta["folder"], "inbox");
    assert_eq!(outlook_meta["item"]["subject"], "Welcome");
    assert_eq!(outlook_meta["stored_path"], "outlook/inbox/AAMk-msg1.eml");

    // Delta: update/delete/add OneDrive, delete/add Outlook.
    let budget_v2 = noise(2600, 14);
    mock.update_onedrive_file(&budget_id, &budget_v2);
    mock.delete_onedrive_file(&old_id);
    let plan = noise(900, 15);
    let _plan_id = mock.put_onedrive_file("plan.pptx", "", &plan);
    let mime3 = b"From: c@example.test\r\nSubject: Third\r\n\r\nthird\r\n".to_vec();
    mock.put_outlook_message("AAMk-msg3", "inbox", &mime3, "Third");
    mock.delete_outlook_message("AAMk-msg2");
    mock.fail_next(503, 1);

    let second = sync_source_with(
        &mut vault,
        "m365",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("delta sync");
    assert_eq!(second.snapshot.seq, 2);
    assert!(second.rate_limit_retries >= 1, "{second:?}");
    assert!(second.files_deleted >= 2, "{second:?}");
    assert!(
        second
            .tombstones
            .iter()
            .any(|t| t.service == "onedrive" && t.path == "onedrive/old.txt"),
        "{:?}",
        second.tombstones
    );
    assert!(
        second
            .tombstones
            .iter()
            .any(|t| t.service == "outlook" && t.path == "outlook/inbox/AAMk-msg2.eml"),
        "{:?}",
        second.tombstones
    );

    let dest2 = work.join("restore-2");
    restore(&mut vault, second.snapshot.seq, &dest2);
    assert_eq!(
        read_restored(&dest2, "onedrive/Finance/budget.xlsx"),
        budget_v2
    );
    assert_eq!(read_restored(&dest2, "onedrive/notes.docx"), notes);
    assert_eq!(read_restored(&dest2, "onedrive/plan.pptx"), plan);
    assert!(!dest2.join("onedrive/old.txt").exists());
    assert_eq!(read_restored(&dest2, "outlook/inbox/AAMk-msg3.eml"), mime3);
    assert!(!dest2.join("outlook/inbox/AAMk-msg2.eml").exists());
    assert!(!dest2.join("outlook/inbox/messages/AAMk-msg2.json").exists());
    // Unchanged OneDrive file stays byte-identical across snapshots.
    assert_eq!(
        read_restored(&dest1, "onedrive/notes.docx"),
        read_restored(&dest2, "onedrive/notes.docx")
    );
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn nextcloud_sync_chunked_reads_initial_delta_restore_and_tombstones() {
    let work = workdir("nextcloud");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let mock = MockNextcloud::start("alice", "app-password-123");

    let backend = Arc::new(MemoryKeychain::new());
    backend
        .set("limnium-source", "nextcloud", "app-password-123")
        .expect("seed app password");

    let mut endpoint = SourceEndpoint::new("nc", SourceKind::Nextcloud);
    endpoint.endpoint = Some(mock.endpoint().to_string());
    endpoint.username = Some("alice".to_string());
    endpoint.app_password_ref = Some("keychain:limnium-source/nextcloud".to_string());
    endpoint.remote_path = Some("Photos".to_string());
    endpoint.chunk_bytes = 4096;
    endpoint.max_attempts = 3;
    endpoint.retry_delay_ms = 0;
    endpoint.timeout_secs = 5;
    add_source_endpoint(&vault_dir, endpoint.clone()).expect("add source");

    let beach = noise(10_000, 21);
    let txt = b"hello nextcloud".to_vec();
    mock.put_file("Photos/2024/beach.jpg", &beach);
    mock.put_file("Photos/notes.txt", &txt);
    mock.put_file("Outside/ignored.txt", b"outside the remote path");

    let first = sync_source_with(
        &mut vault,
        "nc",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("initial sync");
    assert_eq!(first.kind, SourceKind::Nextcloud);
    assert_eq!(first.services, ["webdav"]);
    assert_eq!(first.snapshot.seq, 1);
    // Two mirrored files plus the Nextcloud metadata manifest.
    assert_eq!(first.files_written, 3, "{first:?}");

    // Chunked reads: beach.jpg (10,000 bytes, 4096-byte chunks) takes
    // three ranged GETs; the remote_path restriction excludes Outside/.
    let ranges: Vec<String> = mock
        .requests()
        .into_iter()
        .filter(|request| request.method == "GET")
        .filter_map(|request| request.header("range").map(str::to_string))
        .collect();
    assert!(ranges.contains(&"bytes=0-4095".to_string()), "{ranges:?}");
    assert!(
        ranges.contains(&"bytes=4096-8191".to_string()),
        "{ranges:?}"
    );
    assert!(
        ranges.contains(&"bytes=8192-9999".to_string()),
        "{ranges:?}"
    );
    assert!(
        mock.requests()
            .iter()
            .all(|request| !request.path.contains("Outside")),
        "remote_path scoped listing"
    );
    assert!(
        mock.requests()
            .iter()
            .any(|request| request.method == "PROPFIND" && request.path.contains("/Photos/")),
        "collection PROPFIND issued"
    );
    assert!(
        first
            .cursors
            .get("nextcloud")
            .is_some_and(|cursor| cursor.starts_with("etags:")),
        "{:?}",
        first.cursors
    );

    let dest1 = work.join("restore-1");
    restore(&mut vault, first.snapshot.seq, &dest1);
    assert_eq!(read_restored(&dest1, "2024/beach.jpg"), beach);
    assert_eq!(read_restored(&dest1, "notes.txt"), txt);
    assert!(!dest1.join("Outside").exists());
    let manifest: serde_json::Value =
        serde_json::from_slice(&read_restored(&dest1, "_limnium/nextcloud/files.json"))
            .expect("nextcloud manifest JSON");
    assert_eq!(manifest["files"].as_array().expect("files").len(), 2);

    // Delta: update one, add one, delete one (unchanged file not re-read).
    mock.reset_requests();
    let beach_v2 = noise(9_500, 22);
    mock.update_file("Photos/2024/beach.jpg", &beach_v2);
    mock.put_file("Photos/new.txt", b"new file");
    mock.delete_file("Photos/notes.txt");
    mock.fail_next(429, 1);

    let second = sync_source_with(
        &mut vault,
        "nc",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("delta sync");
    assert_eq!(second.snapshot.seq, 2);
    assert!(second.rate_limit_retries >= 1, "{second:?}");
    assert_eq!(second.files_deleted, 1, "{second:?}");
    // Two mirrored files (updated + new) plus the rewritten manifest;
    // the unchanged deleted file was never re-downloaded.
    assert_eq!(second.files_written, 3, "{second:?}");
    assert_eq!(
        second.tombstones.len(),
        1,
        "one deletion tombstone: {:?}",
        second.tombstones
    );
    assert_eq!(second.tombstones[0].service, "nextcloud");
    assert_eq!(second.tombstones[0].path, "notes.txt");
    assert_eq!(second.tombstones[0].item_id, "notes.txt");
    assert!(
        mock.requests()
            .iter()
            .all(|request| !request.path.ends_with("/Photos/notes.txt")),
        "unchanged file was not re-downloaded"
    );

    let dest2 = work.join("restore-2");
    restore(&mut vault, second.snapshot.seq, &dest2);
    assert_eq!(read_restored(&dest2, "2024/beach.jpg"), beach_v2);
    assert_eq!(read_restored(&dest2, "new.txt"), b"new file");
    assert!(!dest2.join("notes.txt").exists(), "deleted file absent");
    let tombstone_file: serde_json::Value = serde_json::from_slice(
        &std::fs::read(vault_dir.join("sources/nc/tombstones.json")).expect("tombstones file"),
    )
    .expect("tombstones JSON");
    assert_eq!(tombstone_file["tombstones"][0]["path"], "notes.txt");

    // Older snapshot still restores the deleted and previous-version bytes.
    let dest_old = work.join("restore-old");
    restore(&mut vault, first.snapshot.seq, &dest_old);
    assert_eq!(read_restored(&dest_old, "2024/beach.jpg"), beach);
    assert_eq!(read_restored(&dest_old, "notes.txt"), txt);

    // Missing keychain app password: actionable error naming only the
    // reference, never a secret value.
    let mut bad = endpoint.clone();
    bad.id = "nc-bad".to_string();
    bad.app_password_ref = Some("keychain:limnium-source/missing-nc".to_string());
    add_source_endpoint(&vault_dir, bad).expect("add bad source");
    let error = sync_source_with(
        &mut vault,
        "nc-bad",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect_err("missing app password refused")
    .to_string();
    assert!(
        error.contains("keychain:limnium-source/missing-nc"),
        "{error}"
    );
    assert!(!error.contains("app-password-123"), "{error}");
    let _ = std::fs::remove_dir_all(&work);
}
