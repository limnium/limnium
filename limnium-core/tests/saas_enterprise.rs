//! Enterprise `SaaS` connector tests (#300): Salesforce, `ServiceNow`,
//! Slack, Box, Dropbox, Jira, Confluence, GitHub, and GitLab against
//! in-process mock servers — initial + delta sync, expired-token
//! refresh, throttling/429/503 backoff, pagination, deletion
//! tombstones, byte-identical restore, and secret hygiene — plus the
//! deepened Microsoft 365 / Google Workspace services, source verify,
//! open-format export with dry-run/conflicts, and storage-cost
//! estimates.

#![allow(clippy::too_many_lines)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use common::{
    MockBox, MockConfluence, MockDropboxSource, MockGitHub, MockGitLab, MockGoogleWorkspace,
    MockJira, MockMicrosoft365, MockOAuth, MockSalesforce, MockServiceNow, MockSlack,
};
use limnium_core::credentials::MemoryKeychain;
use limnium_core::oauth::{save_token_file, token_file_ref, OAuthToken};
use limnium_core::saas::{
    add_source_endpoint, estimate_source_cost, export_source, load_source_config,
    scheduled_source_ids, source_mirror_dir, source_status, sync_source_with, verify_source,
    SourceEndpoint, SourceExportFormat, SourceExportOptions, SourceKind, SourceSyncOptions,
};
use limnium_core::Vault;
use serde_json::{json, Value};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-saas-enterprise-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn expired_token_ref(path: &Path, refresh: &str) -> String {
    let token = OAuthToken {
        access_token: "expired-access".to_string(),
        refresh_token: Some(refresh.to_string()),
        expires_at_ms: 1,
        token_type: Some("Bearer".to_string()),
    };
    save_token_file(path, &token).expect("save token");
    token_file_ref(path).expect("token ref")
}

fn oauth_endpoint(
    id: &str,
    kind: SourceKind,
    oauth: &MockOAuth,
    api_base: String,
    token_ref: String,
) -> SourceEndpoint {
    let mut endpoint = SourceEndpoint::new(id, kind);
    endpoint.token_ref = token_ref;
    endpoint.client_id = format!("{id}-client");
    endpoint.token_url = Some(oauth.token_url());
    endpoint.api_base = Some(api_base);
    endpoint.max_attempts = 3;
    endpoint.retry_delay_ms = 0;
    endpoint.timeout_secs = 5;
    endpoint
}

fn restore_all(vault: &mut Vault, seq: u64, dest: &Path) {
    let report = vault.restore(seq, None, dest, true).expect("restore");
    assert!(report.files >= 1, "restored files: {report:?}");
}

fn read_restored(dest: &Path, rel: &str) -> Vec<u8> {
    std::fs::read(dest.join(rel)).unwrap_or_else(|error| panic!("read {rel}: {error}"))
}

/// Restore `rel` and assert it is byte-identical to the mirror file
/// (the snapshot source tree).
fn restored_matches_mirror(vault_dir: &Path, id: &str, dest: &Path, rel: &str) -> Vec<u8> {
    let mirror = std::fs::read(source_mirror_dir(vault_dir, id).join(rel))
        .unwrap_or_else(|error| panic!("read mirror {rel}: {error}"));
    let restored = read_restored(dest, rel);
    assert_eq!(mirror, restored, "byte-identical restore for {rel}");
    restored
}

fn assert_no_secret(vault_dir: &Path, id: &str, secrets: &[&str]) {
    let state = std::fs::read_to_string(vault_dir.join("sources").join(id).join("state.json"))
        .expect("state.json");
    let config = std::fs::read_to_string(vault_dir.join("sources.json")).expect("sources.json");
    for secret in secrets {
        assert!(!state.contains(secret), "state leaked {secret}");
        assert!(!config.contains(secret), "config leaked {secret}");
    }
}

#[test]
fn salesforce_initial_delta_refresh_backoff_tombstones_and_restore() {
    let work = workdir("salesforce");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let oauth = MockOAuth::start();
    let mock = MockSalesforce::start();
    mock.require_token("access-1");
    let token_ref = expired_token_ref(&work.join("sf.token.json"), "refresh-sf");
    let endpoint = oauth_endpoint(
        "sf",
        SourceKind::Salesforce,
        &oauth,
        mock.api_base(),
        token_ref,
    );
    add_source_endpoint(&vault_dir, endpoint).expect("add source");

    mock.put_record(
        "Account",
        "001A",
        json!({"Name": "Acme", "AnnualRevenue": 100}),
    );
    mock.put_record(
        "Account",
        "001B",
        json!({"Name": "Beta", "AnnualRevenue": 200}),
    );
    mock.put_record(
        "Account",
        "001C",
        json!({"Name": "Gamma", "AnnualRevenue": 300}),
    );
    mock.put_content_version("cv1", "Contract", "pdf", b"%PDF-contract-bytes");

    let backend = Arc::new(MemoryKeychain::new());
    let first = sync_source_with(
        &mut vault,
        "sf",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("initial sync");
    assert_eq!(first.snapshot.seq, 1);
    assert_eq!(first.tombstones_recorded, 0);
    assert_eq!(oauth.token_request_count(), 1, "expired token refreshed");
    assert!(
        first
            .cursors
            .keys()
            .any(|key| key.starts_with("salesforce:object:Account")),
        "{:?}",
        first.cursors
    );
    let dest1 = work.join("restore-1");
    restore_all(&mut vault, 1, &dest1);
    let account = restored_matches_mirror(&vault_dir, "sf", &dest1, "salesforce/Account/001A.json");
    let value: Value = serde_json::from_slice(&account).expect("account json");
    assert_eq!(value["Name"], "Acme");
    assert_eq!(
        restored_matches_mirror(
            &vault_dir,
            "sf",
            &dest1,
            "salesforce/ContentVersion/cv1__Contract.pdf"
        ),
        b"%PDF-contract-bytes"
    );
    assert!(dest1.join("salesforce/metadata/sobjects.json").is_file());
    assert!(dest1
        .join("salesforce/metadata/describe/Account.json")
        .is_file());

    // Delta: update, delete (queryAll IsDeleted), add, with 429 and
    // 503 retry/backoff.
    mock.put_record(
        "Account",
        "001A",
        json!({"Name": "Acme v2", "AnnualRevenue": 150}),
    );
    mock.delete_record("Account", "001B");
    mock.put_record(
        "Account",
        "001D",
        json!({"Name": "Delta", "AnnualRevenue": 400}),
    );
    mock.fail_next(429, 1);
    mock.fail_next(503, 1);
    let second = sync_source_with(
        &mut vault,
        "sf",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("delta sync");
    assert_eq!(second.snapshot.seq, 2);
    assert!(second.rate_limit_retries >= 2, "{second:?}");
    assert!(second
        .tombstones
        .iter()
        .any(|tombstone| tombstone.service == "salesforce"
            && tombstone.path == "salesforce/Account/001B.json"));
    let dest2 = work.join("restore-2");
    restore_all(&mut vault, second.snapshot.seq, &dest2);
    let updated = read_restored(&dest2, "salesforce/Account/001A.json");
    let updated: Value = serde_json::from_slice(&updated).expect("updated json");
    assert_eq!(updated["Name"], "Acme v2");
    assert!(!dest2.join("salesforce/Account/001B.json").exists());
    assert!(dest2.join("salesforce/Account/001D.json").is_file());
    let dest_old = work.join("restore-old");
    restore_all(&mut vault, 1, &dest_old);
    assert!(dest_old.join("salesforce/Account/001B.json").is_file());
    assert_no_secret(&vault_dir, "sf", &["access-1", "refresh-sf"]);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn servicenow_initial_delta_attachments_tombstones_and_restore() {
    let work = workdir("servicenow");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let oauth = MockOAuth::start();
    let mock = MockServiceNow::start();
    mock.require_token("access-1");
    let token_ref = expired_token_ref(&work.join("sn.token.json"), "refresh-sn");
    let endpoint = oauth_endpoint(
        "sn",
        SourceKind::ServiceNow,
        &oauth,
        mock.api_base(),
        token_ref,
    );
    add_source_endpoint(&vault_dir, endpoint).expect("add source");

    mock.put_record(
        "incident",
        "inc1",
        json!({"short_description": "Printer down"}),
    );
    mock.put_record(
        "incident",
        "inc2",
        json!({"short_description": "VPN issue"}),
    );
    mock.put_record(
        "incident",
        "inc3",
        json!({"short_description": "Mail delay"}),
    );
    mock.put_attachment("incident", "inc1", "att1", "log.txt", b"log-bytes");

    let backend = Arc::new(MemoryKeychain::new());
    let first = sync_source_with(
        &mut vault,
        "sn",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("initial sync");
    assert_eq!(first.snapshot.seq, 1);
    let dest1 = work.join("restore-1");
    restore_all(&mut vault, 1, &dest1);
    restored_matches_mirror(&vault_dir, "sn", &dest1, "servicenow/incident/inc1.json");
    assert_eq!(
        restored_matches_mirror(
            &vault_dir,
            "sn",
            &dest1,
            "servicenow/attachments/incident/inc1/log.txt"
        ),
        b"log-bytes"
    );

    // Delta: update inc1 (and remove its attachment), delete inc2 via
    // sys_audit_delete, add inc4.
    mock.put_record(
        "incident",
        "inc1",
        json!({"short_description": "Printer fixed"}),
    );
    mock.delete_attachment("inc1", "att1");
    mock.delete_record("incident", "inc2");
    mock.put_record(
        "incident",
        "inc4",
        json!({"short_description": "New ticket"}),
    );
    mock.fail_next(503, 1);
    let second = sync_source_with(
        &mut vault,
        "sn",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("delta sync");
    assert_eq!(second.snapshot.seq, 2);
    assert!(second.rate_limit_retries >= 1, "{second:?}");
    let tombstoned: Vec<&str> = second
        .tombstones
        .iter()
        .map(|tombstone| tombstone.path.as_str())
        .collect();
    assert!(
        tombstoned.contains(&"servicenow/incident/inc2.json"),
        "{tombstoned:?}"
    );
    assert!(
        tombstoned.contains(&"servicenow/attachments/incident/inc1/log.txt"),
        "{tombstoned:?}"
    );
    let dest2 = work.join("restore-2");
    restore_all(&mut vault, second.snapshot.seq, &dest2);
    assert!(!dest2.join("servicenow/incident/inc2.json").exists());
    assert!(!dest2
        .join("servicenow/attachments/incident/inc1/log.txt")
        .exists());
    assert!(dest2.join("servicenow/incident/inc4.json").is_file());
    let dest_old = work.join("restore-old");
    restore_all(&mut vault, 1, &dest_old);
    assert!(dest_old.join("servicenow/incident/inc2.json").is_file());
    assert!(dest_old
        .join("servicenow/attachments/incident/inc1/log.txt")
        .is_file());
    assert_no_secret(&vault_dir, "sn", &["access-1", "refresh-sn"]);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn slack_initial_delta_channels_files_tombstones_and_restore() {
    let work = workdir("slack");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let oauth = MockOAuth::start();
    let mock = MockSlack::start();
    mock.require_token("access-1");
    let token_ref = expired_token_ref(&work.join("slack.token.json"), "refresh-slack");
    let endpoint = oauth_endpoint(
        "slack",
        SourceKind::Slack,
        &oauth,
        mock.api_base(),
        token_ref,
    );
    add_source_endpoint(&vault_dir, endpoint).expect("add source");

    mock.put_channel("C1", "general");
    mock.put_channel("C2", "random");
    mock.put_user("U1", "alice");
    mock.put_user("U2", "bob");
    mock.put_message("C1", "1700000000.000001", "U1", "hello");
    mock.put_message("C1", "1700000000.000002", "U2", "world");
    mock.put_message("C1", "1700000000.000003", "U1", "third");
    mock.put_message("C2", "1700000000.000009", "U2", "off topic");
    mock.put_file("F1", "spec.txt", b"spec-bytes");
    mock.put_file("F2", "notes.txt", b"notes-bytes");

    let backend = Arc::new(MemoryKeychain::new());
    let first = sync_source_with(
        &mut vault,
        "slack",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("initial sync");
    assert_eq!(first.snapshot.seq, 1);
    assert!(
        first.cursors.get("slack:channel:C1").map(String::as_str) == Some("1700000000.000003"),
        "{:?}",
        first.cursors
    );
    let dest1 = work.join("restore-1");
    restore_all(&mut vault, 1, &dest1);
    restored_matches_mirror(
        &vault_dir,
        "slack",
        &dest1,
        "slack/channels/C1/1700000000.000003.json",
    );
    assert_eq!(
        restored_matches_mirror(&vault_dir, "slack", &dest1, "slack/files/F1/spec.txt"),
        b"spec-bytes"
    );
    assert!(dest1.join("slack/channels.json").is_file());
    assert!(dest1.join("slack/users.json").is_file());

    // Delta: channel removed (messages tombstoned), new message, file
    // removed, new file, 429 retry.
    mock.delete_channel("C2");
    mock.put_message("C1", "1700000001.000001", "U1", "delta");
    mock.delete_file("F1");
    mock.put_file("F3", "new.txt", b"new-bytes");
    mock.fail_next(429, 1);
    let second = sync_source_with(
        &mut vault,
        "slack",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("delta sync");
    assert_eq!(second.snapshot.seq, 2);
    assert!(second.rate_limit_retries >= 1, "{second:?}");
    let tombstoned: Vec<&str> = second
        .tombstones
        .iter()
        .map(|tombstone| tombstone.path.as_str())
        .collect();
    assert!(
        tombstoned.contains(&"slack/channels/C2/1700000000.000009.json"),
        "{tombstoned:?}"
    );
    assert!(
        tombstoned.contains(&"slack/files/F1/spec.txt"),
        "{tombstoned:?}"
    );
    let dest2 = work.join("restore-2");
    restore_all(&mut vault, second.snapshot.seq, &dest2);
    assert!(!dest2.join("slack/channels/C2").exists());
    assert!(!dest2.join("slack/files/F1/spec.txt").exists());
    assert!(dest2
        .join("slack/channels/C1/1700000001.000001.json")
        .is_file());
    assert_eq!(
        read_restored(&dest2, "slack/files/F3/new.txt"),
        b"new-bytes"
    );
    let dest_old = work.join("restore-old");
    restore_all(&mut vault, 1, &dest_old);
    assert!(dest_old.join("slack/files/F1/spec.txt").is_file());
    assert!(dest_old.join("slack/channels/C2").is_dir());
    assert_no_secret(&vault_dir, "slack", &["access-1", "refresh-slack"]);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn box_initial_delta_events_tombstones_and_restore() {
    let work = workdir("box");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let oauth = MockOAuth::start();
    let mock = MockBox::start();
    mock.require_token("access-1");
    mock.set_page_size(1);
    let token_ref = expired_token_ref(&work.join("box.token.json"), "refresh-box");
    let endpoint = oauth_endpoint("box", SourceKind::Box, &oauth, mock.api_base(), token_ref);
    add_source_endpoint(&vault_dir, endpoint).expect("add source");

    mock.put_folder("f1", "Docs", "0");
    mock.put_file("file1", "a.txt", "f1", b"a-v1");
    mock.put_file("file2", "b.txt", "0", b"b-v1");
    mock.put_file("file3", "c.txt", "f1", b"c-v1");

    let backend = Arc::new(MemoryKeychain::new());
    let first = sync_source_with(
        &mut vault,
        "box",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("initial sync");
    assert_eq!(first.snapshot.seq, 1);
    assert!(
        first.cursors.contains_key("box:events"),
        "{:?}",
        first.cursors
    );
    let dest1 = work.join("restore-1");
    restore_all(&mut vault, 1, &dest1);
    assert_eq!(
        restored_matches_mirror(&vault_dir, "box", &dest1, "box/Docs/a.txt"),
        b"a-v1"
    );
    assert_eq!(
        restored_matches_mirror(&vault_dir, "box", &dest1, "box/b.txt"),
        b"b-v1"
    );
    assert_eq!(
        restored_matches_mirror(&vault_dir, "box", &dest1, "box/Docs/c.txt"),
        b"c-v1"
    );

    mock.update_file("file1", b"a-v2");
    mock.move_file("file3", "0", "moved.txt");
    mock.delete_file("file2");
    mock.put_file("file4", "d.txt", "0", b"d-v1");
    mock.fail_next(503, 1);
    let second = sync_source_with(
        &mut vault,
        "box",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("delta sync");
    assert_eq!(second.snapshot.seq, 2);
    assert!(second.rate_limit_retries >= 1, "{second:?}");
    let tombstoned: Vec<&str> = second
        .tombstones
        .iter()
        .map(|tombstone| tombstone.path.as_str())
        .collect();
    assert!(tombstoned.contains(&"box/b.txt"), "{tombstoned:?}");
    assert!(tombstoned.contains(&"box/Docs/c.txt"), "{tombstoned:?}");
    let dest2 = work.join("restore-2");
    restore_all(&mut vault, second.snapshot.seq, &dest2);
    assert_eq!(read_restored(&dest2, "box/Docs/a.txt"), b"a-v2");
    assert_eq!(read_restored(&dest2, "box/moved.txt"), b"c-v1");
    assert_eq!(read_restored(&dest2, "box/d.txt"), b"d-v1");
    assert!(!dest2.join("box/b.txt").exists());
    assert!(!dest2.join("box/Docs/c.txt").exists());
    let dest_old = work.join("restore-old");
    restore_all(&mut vault, 1, &dest_old);
    assert!(dest_old.join("box/b.txt").is_file());
    assert_no_secret(&vault_dir, "box", &["access-1", "refresh-box"]);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn dropbox_initial_pagination_delta_tombstones_and_restore() {
    let work = workdir("dropbox");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let oauth = MockOAuth::start();
    let mock = MockDropboxSource::start();
    mock.require_token("access-1");
    mock.set_page_size(1);
    let token_ref = expired_token_ref(&work.join("dbx.token.json"), "refresh-dropbox");
    let endpoint = oauth_endpoint(
        "dbx",
        SourceKind::Dropbox,
        &oauth,
        mock.api_base(),
        token_ref,
    );
    add_source_endpoint(&vault_dir, endpoint).expect("add source");

    mock.put_file("/Docs/a.txt", b"a-v1");
    mock.put_file("/b.txt", b"b-v1");
    mock.put_file("/Docs/c.txt", b"c-v1");

    let backend = Arc::new(MemoryKeychain::new());
    let first = sync_source_with(
        &mut vault,
        "dbx",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("initial sync");
    assert_eq!(first.snapshot.seq, 1);
    let dest1 = work.join("restore-1");
    restore_all(&mut vault, 1, &dest1);
    assert_eq!(
        restored_matches_mirror(&vault_dir, "dbx", &dest1, "dropbox/Docs/a.txt"),
        b"a-v1"
    );
    assert_eq!(
        restored_matches_mirror(&vault_dir, "dbx", &dest1, "dropbox/b.txt"),
        b"b-v1"
    );
    assert_eq!(
        restored_matches_mirror(&vault_dir, "dbx", &dest1, "dropbox/Docs/c.txt"),
        b"c-v1"
    );

    mock.update_file("/Docs/a.txt", b"a-v2");
    mock.delete_file("/b.txt");
    mock.put_file("/d.txt", b"d-v1");
    mock.fail_next(429, 1);
    let second = sync_source_with(
        &mut vault,
        "dbx",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("delta sync");
    assert_eq!(second.snapshot.seq, 2);
    assert!(second.rate_limit_retries >= 1, "{second:?}");
    assert!(second
        .tombstones
        .iter()
        .any(|tombstone| tombstone.path == "dropbox/b.txt"));
    let dest2 = work.join("restore-2");
    restore_all(&mut vault, second.snapshot.seq, &dest2);
    assert_eq!(read_restored(&dest2, "dropbox/Docs/a.txt"), b"a-v2");
    assert_eq!(read_restored(&dest2, "dropbox/d.txt"), b"d-v1");
    assert!(!dest2.join("dropbox/b.txt").exists());
    let dest_old = work.join("restore-old");
    restore_all(&mut vault, 1, &dest_old);
    assert!(dest_old.join("dropbox/b.txt").is_file());
    assert_no_secret(&vault_dir, "dbx", &["access-1", "refresh-dropbox"]);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn jira_initial_delta_attachments_tombstones_and_restore() {
    let work = workdir("jira");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let oauth = MockOAuth::start();
    let mock = MockJira::start();
    mock.require_token("access-1");
    let token_ref = expired_token_ref(&work.join("jira.token.json"), "refresh-jira");
    let endpoint = oauth_endpoint("jira", SourceKind::Jira, &oauth, mock.api_base(), token_ref);
    add_source_endpoint(&vault_dir, endpoint).expect("add source");

    mock.put_project("PROJ");
    mock.put_project("OPS");
    mock.put_issue("PROJ", "PROJ-1", "First issue");
    mock.put_issue("PROJ", "PROJ-2", "Second issue");
    mock.put_issue("PROJ", "PROJ-3", "Third issue");
    mock.put_attachment("PROJ-1", "att1", "log.txt", b"jira-log");

    let backend = Arc::new(MemoryKeychain::new());
    let first = sync_source_with(
        &mut vault,
        "jira",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("initial sync");
    assert_eq!(first.snapshot.seq, 1);
    let dest1 = work.join("restore-1");
    restore_all(&mut vault, 1, &dest1);
    let issue = restored_matches_mirror(&vault_dir, "jira", &dest1, "jira/PROJ/PROJ-1.json");
    let issue: Value = serde_json::from_slice(&issue).expect("issue json");
    assert_eq!(issue["fields"]["summary"], "First issue");
    assert_eq!(
        restored_matches_mirror(
            &vault_dir,
            "jira",
            &dest1,
            "jira/attachments/PROJ-1/log.txt"
        ),
        b"jira-log"
    );

    mock.update_issue("PROJ-1", "Updated issue");
    mock.delete_attachment("PROJ-1", "att1");
    mock.put_issue("PROJ", "PROJ-4", "Fourth issue");
    mock.fail_next(503, 1);
    let second = sync_source_with(
        &mut vault,
        "jira",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("delta sync");
    assert_eq!(second.snapshot.seq, 2);
    assert!(second.rate_limit_retries >= 1, "{second:?}");
    assert!(second
        .tombstones
        .iter()
        .any(|tombstone| tombstone.path == "jira/attachments/PROJ-1/log.txt"));
    let dest2 = work.join("restore-2");
    restore_all(&mut vault, second.snapshot.seq, &dest2);
    let updated = read_restored(&dest2, "jira/PROJ/PROJ-1.json");
    let updated: Value = serde_json::from_slice(&updated).expect("updated json");
    assert_eq!(updated["fields"]["summary"], "Updated issue");
    assert!(dest2.join("jira/PROJ/PROJ-4.json").is_file());
    assert!(!dest2.join("jira/attachments/PROJ-1/log.txt").exists());
    let dest_old = work.join("restore-old");
    restore_all(&mut vault, 1, &dest_old);
    assert!(dest_old.join("jira/attachments/PROJ-1/log.txt").is_file());
    assert_no_secret(&vault_dir, "jira", &["access-1", "refresh-jira"]);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn confluence_initial_delta_attachments_tombstones_and_restore() {
    let work = workdir("confluence");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let oauth = MockOAuth::start();
    let mock = MockConfluence::start();
    mock.require_token("access-1");
    let token_ref = expired_token_ref(&work.join("conf.token.json"), "refresh-conf");
    let endpoint = oauth_endpoint(
        "conf",
        SourceKind::Confluence,
        &oauth,
        mock.api_base(),
        token_ref,
    );
    add_source_endpoint(&vault_dir, endpoint).expect("add source");

    mock.put_space("ENG");
    mock.put_space("OPS");
    mock.put_page("ENG", "p1", "Home", "home body");
    mock.put_page("ENG", "p2", "Runbook", "runbook body");
    mock.put_page("ENG", "p3", "Onboarding", "onboarding body");
    mock.put_attachment("p1", "att1", "diagram.png", b"png-bytes");

    let backend = Arc::new(MemoryKeychain::new());
    let first = sync_source_with(
        &mut vault,
        "conf",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("initial sync");
    assert_eq!(first.snapshot.seq, 1);
    let dest1 = work.join("restore-1");
    restore_all(&mut vault, 1, &dest1);
    let page = restored_matches_mirror(&vault_dir, "conf", &dest1, "confluence/ENG/p1.json");
    let page: Value = serde_json::from_slice(&page).expect("page json");
    assert_eq!(page["title"], "Home");
    assert_eq!(
        restored_matches_mirror(
            &vault_dir,
            "conf",
            &dest1,
            "confluence/attachments/p1/diagram.png"
        ),
        b"png-bytes"
    );

    mock.update_page("p1", "Home v2", "home body v2");
    mock.delete_attachment("p1", "att1");
    mock.put_page("ENG", "p4", "New page", "new body");
    mock.fail_next(429, 1);
    let second = sync_source_with(
        &mut vault,
        "conf",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("delta sync");
    assert_eq!(second.snapshot.seq, 2);
    assert!(second.rate_limit_retries >= 1, "{second:?}");
    assert!(second
        .tombstones
        .iter()
        .any(|tombstone| tombstone.path == "confluence/attachments/p1/diagram.png"));
    let dest2 = work.join("restore-2");
    restore_all(&mut vault, second.snapshot.seq, &dest2);
    let updated = read_restored(&dest2, "confluence/ENG/p1.json");
    let updated: Value = serde_json::from_slice(&updated).expect("updated page json");
    assert_eq!(updated["title"], "Home v2");
    assert!(dest2.join("confluence/ENG/p4.json").is_file());
    assert!(!dest2.join("confluence/attachments/p1/diagram.png").exists());
    let dest_old = work.join("restore-old");
    restore_all(&mut vault, 1, &dest_old);
    assert!(dest_old
        .join("confluence/attachments/p1/diagram.png")
        .is_file());
    assert_no_secret(&vault_dir, "conf", &["access-1", "refresh-conf"]);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn github_initial_delta_lfs_tombstones_and_restore() {
    let work = workdir("github");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let mock = MockGitHub::start();
    mock.require_token("ghp-test-token");
    let backend = Arc::new(MemoryKeychain::with_entry(
        "limnium-source",
        "github-token",
        "ghp-test-token",
    ));
    let mut endpoint = SourceEndpoint::new("gh", SourceKind::GitHub);
    endpoint.api_base = Some(mock.endpoint().to_string());
    endpoint.organization = Some("acme".to_string());
    endpoint.credential_ref = "keychain:limnium-source/github-token".to_string();
    endpoint.max_attempts = 3;
    endpoint.retry_delay_ms = 0;
    endpoint.timeout_secs = 5;
    add_source_endpoint(&vault_dir, endpoint).expect("add source");

    mock.put_repo("acme/app");
    mock.put_issue("acme/app", 1, "Bug", "bug body");
    mock.put_issue("acme/app", 2, "Feature", "feature body");
    mock.put_issue("acme/app", 3, "Docs", "docs body");
    mock.put_pull("acme/app", 10, "Improve");
    mock.put_release("acme/app", 100, "v1.0");
    mock.put_file("acme/app", "README.md", b"readme-bytes");
    mock.put_file("acme/app", "src/main.rs", b"fn main() {}");
    let lfs_oid = mock.put_lfs_file("acme/app", "assets/blob.bin", b"LFS-CONTENT");

    let first = sync_source_with(
        &mut vault,
        "gh",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("initial sync");
    assert_eq!(first.snapshot.seq, 1);
    let dest1 = work.join("restore-1");
    restore_all(&mut vault, 1, &dest1);
    assert_eq!(
        restored_matches_mirror(&vault_dir, "gh", &dest1, "github/acme/app/files/README.md"),
        b"readme-bytes"
    );
    assert_eq!(
        restored_matches_mirror(
            &vault_dir,
            "gh",
            &dest1,
            "github/acme/app/files/src/main.rs"
        ),
        b"fn main() {}"
    );
    assert_eq!(
        restored_matches_mirror(
            &vault_dir,
            "gh",
            &dest1,
            "github/acme/app/files/assets/blob.bin"
        ),
        b"LFS-CONTENT"
    );
    assert!(dest1
        .join(format!("github/acme/app/lfs/{lfs_oid}.json"))
        .is_file());
    let issue = restored_matches_mirror(&vault_dir, "gh", &dest1, "github/acme/app/issues/1.json");
    let issue: Value = serde_json::from_slice(&issue).expect("issue json");
    assert_eq!(issue["title"], "Bug");
    assert!(dest1.join("github/acme/app/pulls/10.json").is_file());
    assert!(dest1.join("github/acme/app/releases/100.json").is_file());

    mock.update_issue("acme/app", 1, "Bug v2", "bug body v2");
    mock.put_issue("acme/app", 4, "New issue", "new body");
    mock.delete_file("acme/app", "src/main.rs");
    mock.put_file("acme/app", "docs/guide.md", b"guide-bytes");
    mock.fail_next(503, 1);
    let second = sync_source_with(
        &mut vault,
        "gh",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("delta sync");
    assert_eq!(second.snapshot.seq, 2);
    assert!(second.rate_limit_retries >= 1, "{second:?}");
    assert!(second
        .tombstones
        .iter()
        .any(|tombstone| tombstone.path == "github/acme/app/files/src/main.rs"));
    let dest2 = work.join("restore-2");
    restore_all(&mut vault, second.snapshot.seq, &dest2);
    let updated = read_restored(&dest2, "github/acme/app/issues/1.json");
    let updated: Value = serde_json::from_slice(&updated).expect("updated issue json");
    assert_eq!(updated["title"], "Bug v2");
    assert!(dest2.join("github/acme/app/issues/4.json").is_file());
    assert!(dest2.join("github/acme/app/files/docs/guide.md").is_file());
    assert!(!dest2.join("github/acme/app/files/src/main.rs").exists());
    let dest_old = work.join("restore-old");
    restore_all(&mut vault, 1, &dest_old);
    assert!(dest_old.join("github/acme/app/files/src/main.rs").is_file());
    assert_no_secret(&vault_dir, "gh", &["ghp-test-token"]);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn gitlab_initial_delta_lfs_tombstones_and_restore() {
    let work = workdir("gitlab");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let mock = MockGitLab::start();
    mock.require_token("glpat-test-token");
    let backend = Arc::new(MemoryKeychain::with_entry(
        "limnium-source",
        "gitlab-token",
        "glpat-test-token",
    ));
    let mut endpoint = SourceEndpoint::new("gl", SourceKind::GitLab);
    endpoint.api_base = Some(mock.api_base());
    endpoint.organization = Some("acme".to_string());
    endpoint.credential_ref = "keychain:limnium-source/gitlab-token".to_string();
    endpoint.max_attempts = 3;
    endpoint.retry_delay_ms = 0;
    endpoint.timeout_secs = 5;
    add_source_endpoint(&vault_dir, endpoint).expect("add source");

    mock.put_project(1, "acme/app", Some("acme"));
    mock.put_issue(1, 1, "Issue one");
    mock.put_issue(1, 2, "Issue two");
    mock.put_issue(1, 3, "Issue three");
    mock.put_merge_request(1, 5, "MR five");
    mock.put_release(1, "v1.0", "Release one");
    mock.put_file(1, "README.md", b"gl-readme");
    mock.put_file(1, "src/lib.rs", b"pub fn x() {}");
    let lfs_oid = mock.put_lfs_file(1, "data.bin", b"GL-LFS");

    let first = sync_source_with(
        &mut vault,
        "gl",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("initial sync");
    assert_eq!(first.snapshot.seq, 1);
    let dest1 = work.join("restore-1");
    restore_all(&mut vault, 1, &dest1);
    assert_eq!(
        restored_matches_mirror(&vault_dir, "gl", &dest1, "gitlab/acme__app/files/README.md"),
        b"gl-readme"
    );
    assert_eq!(
        restored_matches_mirror(
            &vault_dir,
            "gl",
            &dest1,
            "gitlab/acme__app/files/src/lib.rs"
        ),
        b"pub fn x() {}"
    );
    assert_eq!(
        restored_matches_mirror(&vault_dir, "gl", &dest1, "gitlab/acme__app/files/data.bin"),
        b"GL-LFS"
    );
    assert!(dest1
        .join(format!("gitlab/acme__app/lfs/{lfs_oid}.json"))
        .is_file());
    assert!(dest1.join("gitlab/acme__app/issues/1.json").is_file());
    assert!(dest1
        .join("gitlab/acme__app/merge_requests/5.json")
        .is_file());
    assert!(dest1.join("gitlab/acme__app/releases/v1.0.json").is_file());

    mock.update_issue(1, 1, "Issue one v2");
    mock.put_merge_request(1, 6, "MR six");
    mock.delete_file(1, "src/lib.rs");
    mock.put_file(1, "docs/new.md", b"new-doc");
    mock.fail_next(429, 1);
    let second = sync_source_with(
        &mut vault,
        "gl",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("delta sync");
    assert_eq!(second.snapshot.seq, 2);
    assert!(second.rate_limit_retries >= 1, "{second:?}");
    assert!(second
        .tombstones
        .iter()
        .any(|tombstone| tombstone.path == "gitlab/acme__app/files/src/lib.rs"));
    let dest2 = work.join("restore-2");
    restore_all(&mut vault, second.snapshot.seq, &dest2);
    let updated = read_restored(&dest2, "gitlab/acme__app/issues/1.json");
    let updated: Value = serde_json::from_slice(&updated).expect("updated issue json");
    assert_eq!(updated["title"], "Issue one v2");
    assert!(dest2
        .join("gitlab/acme__app/merge_requests/6.json")
        .is_file());
    assert!(dest2.join("gitlab/acme__app/files/docs/new.md").is_file());
    assert!(!dest2.join("gitlab/acme__app/files/src/lib.rs").exists());
    let dest_old = work.join("restore-old");
    restore_all(&mut vault, 1, &dest_old);
    assert!(dest_old.join("gitlab/acme__app/files/src/lib.rs").is_file());
    assert_no_secret(&vault_dir, "gl", &["glpat-test-token"]);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn google_workspace_deepened_services_and_metadata() {
    let work = workdir("google-deep");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let oauth = MockOAuth::start();
    let mock = MockGoogleWorkspace::start();
    mock.require_token("access-1");
    mock.set_page_size(1);
    let token_ref = expired_token_ref(&work.join("google.token.json"), "refresh-google");
    let mut endpoint = oauth_endpoint(
        "g",
        SourceKind::GoogleWorkspace,
        &oauth,
        String::new(),
        token_ref,
    );
    endpoint.api_base = None;
    endpoint.drive_base = Some(mock.drive_base());
    endpoint.gmail_base = Some(mock.gmail_base());
    endpoint.calendar_base = Some(mock.calendar_base());
    endpoint.people_base = Some(mock.people_base());
    endpoint.chat_base = Some(mock.chat_base());
    endpoint.admin_base = Some(mock.admin_base());
    endpoint.services = vec![
        "drive".to_string(),
        "gmail".to_string(),
        "contacts".to_string(),
        "chat".to_string(),
        "admin".to_string(),
    ];
    add_source_endpoint(&vault_dir, endpoint).expect("add source");

    mock.add_shared_drive("sd-1", "Team Drive");
    mock.put_drive_file("notes.txt", b"deep-drive");
    mock.put_gmail_message(
        "msg-1",
        b"From: a@e.test\r\nSubject: Hi\r\n\r\nbody\r\n",
        &["INBOX"],
    );
    mock.add_gmail_attachment(
        "msg-1",
        "att-1",
        "report.pdf",
        "application/pdf",
        b"%PDF-att",
    );
    mock.put_contact("p1", "Alice", "alice@example.test");
    mock.put_contact("p2", "Bob", "bob@example.test");
    mock.put_chat_space("spaces/AAA", "General");
    mock.put_chat_message("spaces/AAA", "msg-1", "hello chat");
    mock.put_chat_message("spaces/AAA", "msg-2", "second chat");
    mock.put_admin_user("u1", "alice@example.test");
    mock.put_admin_group("grp1", "team@example.test");
    mock.put_admin_orgunit("/Sales");

    let backend = Arc::new(MemoryKeychain::new());
    let first = sync_source_with(
        &mut vault,
        "g",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("initial sync");
    assert_eq!(first.snapshot.seq, 1);
    let dest1 = work.join("restore-1");
    restore_all(&mut vault, 1, &dest1);
    let drives = read_restored(&dest1, "_limnium/drive/shared_drives.json");
    let drives: Value = serde_json::from_slice(&drives).expect("drives json");
    assert_eq!(drives[0]["name"], "Team Drive");
    assert!(dest1.join("_limnium/drive/drive-1.json").is_file());
    let meta: Value = serde_json::from_slice(&read_restored(&dest1, "_limnium/drive/drive-1.json"))
        .expect("drive metadata");
    assert_eq!(meta["permissions"][0]["role"], "owner");
    assert!(meta["revisions"].is_array());
    assert!(dest1.join("gmail/threads/thread-msg-1.json").is_file());
    assert_eq!(
        restored_matches_mirror(
            &vault_dir,
            "g",
            &dest1,
            "gmail/attachments/msg-1/report.pdf"
        ),
        b"%PDF-att"
    );
    assert_eq!(
        restored_matches_mirror(&vault_dir, "g", &dest1, "contacts/p1.vcf"),
        b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Alice\r\nN:;Alice;;;\r\nEMAIL;TYPE=INTERNET:alice@example.test\r\nEND:VCARD\r\n"
    );
    assert!(dest1.join("contacts/p2.json").is_file());
    assert!(dest1.join("chat/spaces_AAA/msg-2.json").is_file());
    assert!(dest1.join("admin/users.json").is_file());
    assert!(dest1.join("admin/groups.json").is_file());
    assert!(dest1.join("admin/orgunits.json").is_file());

    // Delta: contact deletion, Gmail message deletion (attachment
    // tombstone), chat message deletion.
    mock.delete_contact("p2");
    mock.delete_gmail_message("msg-1");
    mock.fail_next(429, 1);
    let second = sync_source_with(
        &mut vault,
        "g",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("delta sync");
    assert_eq!(second.snapshot.seq, 2);
    assert!(second.rate_limit_retries >= 1, "{second:?}");
    assert!(second
        .tombstones
        .iter()
        .any(|tombstone| tombstone.path == "contacts/p2.vcf"));
    assert!(second
        .tombstones
        .iter()
        .any(|tombstone| tombstone.path == "gmail/attachments/msg-1/report.pdf"));
    let dest2 = work.join("restore-2");
    restore_all(&mut vault, second.snapshot.seq, &dest2);
    assert!(!dest2.join("contacts/p2.json").exists());
    assert!(!dest2.join("contacts/p2.vcf").exists());
    assert!(!dest2.join("gmail/attachments/msg-1/report.pdf").exists());
    assert_no_secret(&vault_dir, "g", &["access-1", "refresh-google"]);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn microsoft_365_deepened_services_and_metadata() {
    let work = workdir("m365-deep");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let oauth = MockOAuth::start();
    let mock = MockMicrosoft365::start();
    mock.require_token("access-1");
    let token_ref = expired_token_ref(&work.join("ms.token.json"), "refresh-ms");
    let mut endpoint = oauth_endpoint(
        "m",
        SourceKind::Microsoft365,
        &oauth,
        String::new(),
        token_ref,
    );
    endpoint.api_base = None;
    endpoint.graph_base = Some(mock.graph_base());
    endpoint.services = vec![
        "exchange".to_string(),
        "sharepoint".to_string(),
        "teams".to_string(),
        "entra".to_string(),
    ];
    add_source_endpoint(&vault_dir, endpoint).expect("add source");

    mock.put_exchange_calendar("cal-1", "Work");
    mock.put_exchange_event("cal-1", "ev-1", "Standup");
    mock.put_exchange_contact("c-1", "Alice", "alice@example.test");
    mock.put_sharepoint_site("site-1", "Engineering");
    mock.put_sharepoint_drive("site-1", "drive-1", "Documents");
    let sp_file = mock.put_sharepoint_file("drive-1", "spec.docx", "Docs", b"PK-docx");
    mock.put_team("team-1", "Core");
    mock.put_channel("team-1", "chan-1", "General");
    mock.put_team_message("team-1", "chan-1", "tm-1", "hello team");
    mock.put_team_message("team-1", "chan-1", "tm-2", "second team");
    mock.set_channel_files("team-1", "chan-1", "drive-t", "folder-t");
    let _team_file = mock.put_sharepoint_file("drive-t", "notes.txt", "", b"team-file");
    mock.put_entra_group("g-1", "Engineering Group");

    let backend = Arc::new(MemoryKeychain::new());
    let first = sync_source_with(
        &mut vault,
        "m",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("initial sync");
    assert_eq!(first.snapshot.seq, 1);
    let dest1 = work.join("restore-1");
    restore_all(&mut vault, 1, &dest1);
    assert!(dest1.join("exchange/calendar/cal-1/ev-1.ics").is_file());
    assert!(dest1.join("exchange/calendar/cal-1/ev-1.json").is_file());
    assert!(dest1.join("exchange/contacts/c-1.json").is_file());
    assert!(dest1.join("exchange/contacts/c-1.vcf").is_file());
    assert_eq!(
        restored_matches_mirror(
            &vault_dir,
            "m",
            &dest1,
            "sharepoint/site-1/drive-1/Docs/spec.docx"
        ),
        b"PK-docx"
    );
    assert!(dest1.join("sharepoint/sites.json").is_file());
    assert!(dest1.join("sharepoint/sites/site-1/drives.json").is_file());
    assert!(dest1
        .join("teams/team-1/chan-1/messages/tm-1.json")
        .is_file());
    assert!(dest1.join("teams/teams.json").is_file());
    assert_eq!(
        restored_matches_mirror(
            &vault_dir,
            "m",
            &dest1,
            "teams/team-1/chan-1/files/notes.txt"
        ),
        b"team-file"
    );
    assert!(dest1.join("entra/groups/g-1.json").is_file());
    assert!(dest1.join("entra/teams.json").is_file());
    assert!(dest1.join("entra/organization.json").is_file());
    assert!(dest1.join("entra/directory_roles.json").is_file());

    // Delta deletions across all four services.
    mock.delete_exchange_event("cal-1", "ev-1");
    mock.delete_exchange_contact("c-1");
    mock.delete_sharepoint_file("drive-1", &sp_file);
    mock.delete_team_message("team-1", "chan-1", "tm-1");
    mock.delete_entra_group("g-1");
    mock.fail_next(503, 1);
    let second = sync_source_with(
        &mut vault,
        "m",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("delta sync");
    assert_eq!(second.snapshot.seq, 2);
    assert!(second.rate_limit_retries >= 1, "{second:?}");
    let tombstoned: Vec<&str> = second
        .tombstones
        .iter()
        .map(|tombstone| tombstone.path.as_str())
        .collect();
    assert!(
        tombstoned.contains(&"exchange/calendar/cal-1/ev-1.ics"),
        "{tombstoned:?}"
    );
    assert!(
        tombstoned.contains(&"exchange/contacts/c-1.json"),
        "{tombstoned:?}"
    );
    assert!(
        tombstoned.contains(&"sharepoint/site-1/drive-1/Docs/spec.docx"),
        "{tombstoned:?}"
    );
    assert!(
        tombstoned.contains(&"teams/team-1/chan-1/messages/tm-1.json"),
        "{tombstoned:?}"
    );
    assert!(
        tombstoned.contains(&"entra/groups/g-1.json"),
        "{tombstoned:?}"
    );
    let dest2 = work.join("restore-2");
    restore_all(&mut vault, second.snapshot.seq, &dest2);
    assert!(!dest2.join("exchange/calendar/cal-1/ev-1.ics").exists());
    assert!(!dest2.join("exchange/contacts/c-1.json").exists());
    assert!(!dest2
        .join("sharepoint/site-1/drive-1/Docs/spec.docx")
        .exists());
    assert!(!dest2
        .join("teams/team-1/chan-1/messages/tm-1.json")
        .exists());
    assert!(dest2
        .join("teams/team-1/chan-1/messages/tm-2.json")
        .is_file());
    assert!(!dest2.join("entra/groups/g-1.json").exists());
    assert_no_secret(&vault_dir, "m", &["access-1", "refresh-ms"]);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn source_export_verify_and_cost_report() {
    let work = workdir("export");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let oauth = MockOAuth::start();
    let mock = MockGoogleWorkspace::start();
    mock.require_token("access-1");
    let token_ref = expired_token_ref(&work.join("exp.token.json"), "refresh-exp");
    let mut endpoint = oauth_endpoint(
        "exp",
        SourceKind::GoogleWorkspace,
        &oauth,
        String::new(),
        token_ref,
    );
    endpoint.api_base = None;
    endpoint.drive_base = Some(mock.drive_base());
    endpoint.gmail_base = Some(mock.gmail_base());
    endpoint.calendar_base = Some(mock.calendar_base());
    endpoint.services = vec!["drive".to_string(), "gmail".to_string()];
    add_source_endpoint(&vault_dir, endpoint).expect("add source");

    mock.put_drive_file("notes.txt", b"export-drive-bytes");
    mock.put_gmail_message(
        "msg-1",
        b"From: a@e.test\r\nSubject: Hi\r\n\r\nbody\r\n",
        &[],
    );
    let backend = Arc::new(MemoryKeychain::new());
    sync_source_with(
        &mut vault,
        "exp",
        &SourceSyncOptions::default(),
        backend.clone(),
    )
    .expect("sync");

    // verify_source: clean state.
    let verified = verify_source(&mut vault, "exp").expect("verify");
    assert!(verified.ok, "{verified:?}");
    assert_eq!(verified.missing_paths.len(), 0);
    assert_eq!(verified.tombstoned_present.len(), 0);
    assert!(verified.mirror_files >= 4);

    // Cost estimate: logical bytes priced on the hot/warm/cold table.
    let cost = estimate_source_cost(vault_dir.as_path(), "exp").expect("cost");
    assert!(cost.files >= 4);
    assert!(cost.bytes > 0);
    assert!(cost.hot_monthly_usd > cost.cold_monthly_usd);

    // Native export: byte-identical files.
    let native_dir = work.join("native");
    let report = export_source(
        &mut vault,
        "exp",
        &SourceExportOptions {
            to: native_dir.clone(),
            ..SourceExportOptions::default()
        },
    )
    .expect("native export");
    assert_eq!(report.files_exported, verified.mirror_files);
    assert_eq!(
        std::fs::read(native_dir.join("drive/notes.txt")).expect("exported drive"),
        b"export-drive-bytes"
    );
    assert_eq!(
        std::fs::read(native_dir.join("gmail/msg-1.eml")).expect("exported eml"),
        b"From: a@e.test\r\nSubject: Hi\r\n\r\nbody\r\n"
    );

    // Re-export without overwrite: identical files are unchanged.
    let again = export_source(
        &mut vault,
        "exp",
        &SourceExportOptions {
            to: native_dir.clone(),
            ..SourceExportOptions::default()
        },
    )
    .expect("re-export");
    assert_eq!(again.files_exported, 0);
    assert_eq!(again.files_unchanged, verified.mirror_files);

    // Dry-run with a conflicting pre-existing file writes nothing and
    // reports the conflict.
    let dry_dir = work.join("dry");
    std::fs::create_dir_all(dry_dir.join("drive")).expect("dry dir");
    std::fs::write(dry_dir.join("drive/notes.txt"), b"different").expect("seed conflict");
    let dry = export_source(
        &mut vault,
        "exp",
        &SourceExportOptions {
            to: dry_dir.clone(),
            dry_run: true,
            ..SourceExportOptions::default()
        },
    )
    .expect("dry-run export");
    assert!(dry
        .conflicts
        .iter()
        .any(|conflict| conflict.path == "drive/notes.txt"));
    assert!(
        !dry_dir.join("gmail/msg-1.eml").exists(),
        "dry-run wrote files"
    );
    // Overwrite replaces the conflict.
    let overwrite = export_source(
        &mut vault,
        "exp",
        &SourceExportOptions {
            to: dry_dir.clone(),
            overwrite: true,
            ..SourceExportOptions::default()
        },
    )
    .expect("overwrite export");
    assert_eq!(
        overwrite.conflicts,
        Vec::<limnium_core::saas::SourceConflict>::new()
    );
    assert_eq!(
        std::fs::read(dry_dir.join("drive/notes.txt")).expect("overwritten"),
        b"export-drive-bytes"
    );

    // EML-only export copies just the message.
    let eml_dir = work.join("eml");
    let eml = export_source(
        &mut vault,
        "exp",
        &SourceExportOptions {
            to: eml_dir.clone(),
            format: SourceExportFormat::Eml,
            ..SourceExportOptions::default()
        },
    )
    .expect("eml export");
    assert_eq!(eml.files_exported, 1);
    assert!(eml_dir.join("gmail/msg-1.eml").is_file());
    assert!(!eml_dir.join("drive/notes.txt").exists());
    // CSV export writes the deterministic manifest.
    let csv_dir = work.join("csv");
    let csv = export_source(
        &mut vault,
        "exp",
        &SourceExportOptions {
            to: csv_dir.clone(),
            format: SourceExportFormat::Csv,
            ..SourceExportOptions::default()
        },
    )
    .expect("csv export");
    assert_eq!(csv.files_exported, 1);
    let manifest = std::fs::read_to_string(csv_dir.join("manifest.csv")).expect("manifest");
    assert!(manifest.starts_with("path,size,sha256\n"));
    assert!(manifest.contains("drive/notes.txt"));
    assert!(manifest.contains("gmail/msg-1.eml"));

    // Daemon schedule: a source cadence makes the source due only after
    // its interval has elapsed since the last sync.
    let mut scheduled = load_source_config(&vault_dir)
        .expect("config")
        .source("exp")
        .cloned()
        .expect("source");
    scheduled.sync_every_secs = Some(3600);
    add_source_endpoint(&vault_dir, scheduled).expect("schedule source");
    let last_sync = source_status(&vault_dir, Some("exp")).expect("status")[0]
        .state
        .as_ref()
        .expect("state")
        .last_sync_ms
        .expect("last sync");
    assert_eq!(
        scheduled_source_ids(&vault_dir, last_sync + 3_600_000).expect("due"),
        vec!["exp".to_string()]
    );
    assert_eq!(
        scheduled_source_ids(&vault_dir, last_sync + 1_000).expect("not due"),
        Vec::<String>::new()
    );

    // Tamper with the mirror: verify detects the missing file.
    std::fs::remove_file(source_mirror_dir(&vault_dir, "exp").join("drive/notes.txt"))
        .expect("remove mirror file");
    let broken = verify_source(&mut vault, "exp").expect("verify broken");
    assert!(!broken.ok, "{broken:?}");
    assert!(broken
        .missing_paths
        .iter()
        .any(|path| path == "drive/notes.txt"));
    let _ = std::fs::remove_dir_all(&work);
}
