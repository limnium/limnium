# SaaS backup sources (#219)

Limnium's destination **providers** (`docs/providers.md`) push vault
slabs to object storage. SaaS **sources** are the other direction: they
pull cloud data into the vault so the same vault backs up Google
Workspace, Microsoft 365, and Nextcloud data.

| Kind | Services | API | Resumable cursor |
|---|---|---|---|
| `google-workspace` | `drive`, `gmail`, `calendar` | Drive `files`/`changes`, Gmail `messages`/`history`/`labels`, Calendar `events` with `syncToken` | Drive `startPageToken`/`newStartPageToken`, Gmail `historyId`, Calendar `nextSyncToken` per calendar |
| `microsoft-365` | `onedrive`, `outlook` | Microsoft Graph `/me/drive/root/delta`, `/me/mailFolders/{folder}/messages/delta`, `/me/messages/{id}/$value` | Graph `@odata.deltaLink` per service/folder |
| `nextcloud` | `webdav` | WebDAV `PROPFIND` Depth 1 + ranged `GET` (`/remote.php/dav/files/<user>/...`) | Per-path ETag/size fingerprint map |

Every source is read-only against the provider. Each sync updates a
local mirror (`<vault>/sources/<id>/mirror/`) with only the changed
files and snapshots it into the vault with the tag `source:<id>`.
Remote deletions remove the mirror file and append a tombstone; older
snapshots keep restoring the deleted bytes. Nothing is contacted until a
source is configured and synced, and no telemetry is produced.

## Quick start

```sh
# 1. OAuth token (reuse the existing OAuth helper with read-only scopes)
limnium provider oauth google-drive --client-id <id> \
  --client-secret-ref keychain:limnium-source/google-secret \
  --scope "https://www.googleapis.com/auth/drive.readonly https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/calendar.readonly" \
  --token-file ~/.config/limnium/oauth/google-workspace.token.json

# 2. Store the token JSON in the OS keychain instead of a file (optional)
limnium secret set keychain:limnium-source/google-token --stdin \
  < ~/.config/limnium/oauth/google-workspace.token.json

# 3. Register and sync the source
limnium source add --id work --kind google-workspace \
  --token-ref keychain:limnium-source/google-token \
  --client-id <id> \
  --client-secret-ref keychain:limnium-source/google-secret
limnium source sync --id work

# 4. Inspect
limnium source list
limnium source status --id work
limnium snapshots        # shows the `source:work` snapshots
limnium restore <seq> --to ./restore --overwrite
```

`limnium source sync` without `--id` syncs every configured source in
id order. `limnium source sync --tag <tag>` overrides the default
`source:<id>` snapshot tag.

## CLI reference

```text
limnium source add --id <id> --kind google-workspace|microsoft-365|nextcloud [options]
limnium source list
limnium source status [--id <id>]
limnium source sync [--id <id>] [--tag <tag>]
limnium source remove --id <id>
```

`add` options (all optional except the kind-specific ones; empty lists
use the kind defaults):

| Flag | Meaning |
|---|---|
| `--services drive,gmail,calendar` / `--services onedrive,outlook` / `--services webdav` | Restrict the service subset (default: every service for the kind) |
| `--token-ref file:PATH` or `--token-ref keychain:SERVICE/ACCOUNT` | OAuth token reference (Google/Microsoft) |
| `--client-id <id>` | OAuth client id for refresh-token exchange (Google/Microsoft) |
| `--client-secret-ref env:VAR\|file:PATH\|keychain:SERVICE/ACCOUNT` | Optional OAuth client secret reference |
| `--token-url <url>` | OAuth token endpoint override |
| `--drive-base`, `--gmail-base`, `--calendar-base` | Google API base overrides (tests/self-hosted proxies) |
| `--calendars primary,work@example.com` | Calendar ids (default `primary`) |
| `--graph-base <url>` | Microsoft Graph API base override |
| `--mail-folders inbox,archive` | Outlook mail folders (default `inbox`) |
| `--endpoint <url>` | Nextcloud base URL |
| `--username <name>` | Nextcloud user name |
| `--app-password-ref keychain:SERVICE/ACCOUNT` | Nextcloud share-scoped app password (keychain only) |
| `--remote-path Photos/2024` | Nextcloud remote folder to mirror (default `/`) |
| `--chunk-bytes <n>` | Nextcloud ranged-read chunk size (default 1 MiB) |
| `--max-attempts`, `--retry-delay-ms`, `--timeout-secs`, `--max-retry-after-ms` | Retry/backoff/timeout policy (defaults 3, 200 ms, 30 s, 60 000 ms) |

## `<vault>/sources.json`

Configuration stores credential **references** and endpoint overrides
only. Unknown fields are refused (`deny_unknown_fields`), so a raw
`access_token`, `refresh_token`, or password can never be persisted.

```json
{
  "sources": [
    {
      "id": "work",
      "kind": "google-workspace",
      "services": ["drive", "gmail", "calendar"],
      "token_ref": "keychain:limnium-source/google-token",
      "client_id": "1234.apps.googleusercontent.com",
      "client_secret_ref": "keychain:limnium-source/google-secret",
      "calendars": ["primary"]
    },
    {
      "id": "m365",
      "kind": "microsoft-365",
      "token_ref": "file:/home/alice/.config/limnium/oauth/m365.token.json",
      "client_id": "00000000-0000-0000-0000-000000000000",
      "mail_folders": ["inbox"]
    },
    {
      "id": "nc",
      "kind": "nextcloud",
      "endpoint": "https://cloud.example.com",
      "username": "alice",
      "app_password_ref": "keychain:limnium-source/nextcloud",
      "remote_path": "Photos",
      "chunk_bytes": 1048576
    }
  ]
}
```

Source ids are 1-64 characters of ASCII letters/digits/`.`/`_`/`-`
starting alphanumeric (they name `<vault>/sources/<id>/`). Duplicate ids
are refused. The file is rewritten atomically in id order.

## Credentials and keychain references

* **OAuth token references** accept `file:PATH` (a `0600` JSON token
  file with `access_token`, `refresh_token`, `expires_at_ms`,
  `token_type`) or `keychain:SERVICE/ACCOUNT` (the same JSON document as
  the keychain secret). Raw tokens and `env:` references are refused.
* **OAuth client secret references** accept `env:VAR`, `file:PATH`, or
  `keychain:SERVICE/ACCOUNT` (same as destination providers).
* **Nextcloud app passwords must be `keychain:SERVICE/ACCOUNT`**
  references. Generate a share-scoped app password in Nextcloud (Settings
  → Security → Devices & sessions, or a share-restricted app password),
  store it with
  `printf '%s' "$APP_PASSWORD" | limnium secret set keychain:limnium-source/nextcloud --stdin`.
  `env:`/`file:` references and inline passwords are refused.
* **Token refresh**: the token manager reloads the token on every
  operation, refreshes proactively when `expires_at_ms` is within 60 s,
  refreshes once and retries on HTTP `401`, preserves the old
  `refresh_token` when the provider does not rotate it, and writes the
  rotated token back atomically (file) or through the keychain backend.
  Error messages name references/status codes only — never tokens.
* **Read-only scopes**: Google Workspace sources need
  `drive.readonly`, `gmail.readonly`, `calendar.readonly`; Microsoft 365
  sources need `Files.Read offline_access Mail.Read offline_access`.
  `GOOGLE_WORKSPACE_SCOPE` and `MICROSOFT_365_SCOPE` constants in
  `limnium_core::saas` export these strings.
* **Redaction**: resolved secrets are wrapped in `SecretString`
  (`Debug`/`Display` `<redacted>`); `BasicHttp` and `OAuthHttp` `Debug`
  output redacts auth headers. Tests use `MemoryKeychain` and never touch
  a real OS keychain.

## Stored layout and open formats

Mirror paths are relative to `<vault>/sources/<id>/mirror/` (and restore
into the same relative paths). Remote names are sanitized into safe path
components (no `..`, `/`, `\`, `:`, control characters).

### Google Workspace

| Remote item | Mirror path | Format |
|---|---|---|
| Drive binary file | `drive/<name>` (collision: `drive/<id>__<name>`) | original bytes (e.g. `.docx`, `.xlsx`, `.pptx`, PDF) |
| Drive native Google Doc | `drive/<name>.docx` | exported Office Open XML (`application/vnd.openxmlformats-officedocument.wordprocessingml.document`) |
| Drive native Google Sheet | `drive/<name>.xlsx` | exported `.xlsx` |
| Drive native Google Slides | `drive/<name>.pptx` | exported `.pptx` |
| Drive native Google Drawing | `drive/<name>.pdf` | exported PDF |
| Gmail message | `gmail/<id>.eml` | RFC 822 bytes decoded from `format=raw` |
| Gmail message metadata | `gmail/messages/<id>.json` | `{id, thread_id, label_ids, labels, internal_date, snippet, history_id, stored_path}` |
| Gmail labels | `gmail/labels.json` | raw Gmail labels array sorted by id |
| Calendar event | `calendar/<calendar>/<event>.ics` | single-VEVENT RFC 5545 calendar (CRLF, deterministic field order) |
| Calendar event metadata | `calendar/<calendar>/<event>.json` | `{calendar_id, stored_ics_path, event}` |

Drive folders and shortcuts are skipped. Drive initial sync lists
non-trashed files and records `changes.getStartPageToken` **before** the
listing; delta sync uses `changes.list` (`includeRemoved=true`) and
moves to `newStartPageToken`. Gmail initial sync reads the profile
`historyId`, lists messages, and fetches `format=raw`; deltas use
`users.history.list` (`messageAdded`/`messageDeleted`), and an expired
history (404/410) falls back to a full resync. Calendar initial sync
lists events and stores `nextSyncToken`; deltas pass `syncToken`, with a
410/404 fallback to a full resync of that calendar. Cancelled events
delete their `.ics`/`.json` files and record tombstones.

### Microsoft 365

| Remote item | Mirror path | Format |
|---|---|---|
| OneDrive file | `onedrive/<relative path>` (from `parentReference.path` + `name`) | original bytes (`.docx`, `.xlsx`, `.pptx`, ...) |
| OneDrive metadata | `_limnium/onedrive/<id>.json` | `{stored_path, item}` (raw Graph delta item) |
| Outlook message | `outlook/<folder>/<id>.eml` | MIME bytes from `/me/messages/{id}/$value` |
| Outlook message metadata | `outlook/<folder>/messages/<id>.json` | `{folder, stored_path, item}` (raw Graph delta item: subject, from, recipients, dates, internetMessageId, ...) |

OneDrive uses `/me/drive/root/delta` (following `@odata.nextLink`) and
persists `@odata.deltaLink`; download follows one pre-authenticated
redirect from `.../content`. Outlook uses
`/me/mailFolders/{folder}/messages/delta` per configured folder and
persists a delta link per folder; `@removed`/`deleted` items become
tombstones.

### Nextcloud

Mirror paths mirror the remote path relative to `remote_path`:
`Photos/2024/beach.jpg` → `2024/beach.jpg`. A metadata manifest is
written to `_limnium/nextcloud/files.json` (`{version, files: [{path,
mirror_path, size, etag}]}` sorted by remote path).

Listing is a recursive Depth-1 `PROPFIND` under
`/remote.php/dav/files/<user>/<remote_path>/` in deterministic directory
order. Files are downloaded in `chunk_bytes` ranged `GET`s
(`Range: bytes=start-end`, assembled from `206` responses; a server that
returns `200` is accepted once). Nextcloud has no server-side delta
token, so the resumable cursor is the persisted per-path ETag/size map:
unchanged files are not re-read (and keep their mtime for snapshot
carry-forward), changed/new files are re-fetched, and paths absent from
the listing are deleted and tombstoned.

## Sync state, resumable cursors, tombstones

`<vault>/sources/<id>/state.json`:

```json
{
  "version": 1,
  "source_id": "work",
  "kind": "google-workspace",
  "drive_cursor": "42",
  "gmail_cursor": "17",
  "calendar_cursors": {"primary": "v3"},
  "onedrive_delta_link": null,
  "outlook_delta_links": {},
  "nextcloud_files": {},
  "items": {"drive:drive-1": {"path": "drive/notes.txt", "size": 11, "etag": "..."}},
  "tombstones": [
    {"service": "drive", "item_id": "drive-2", "path": "drive/report.docx", "deleted_at_ms": 1700000000000}
  ],
  "last_sync_ms": 1700000000000
}
```

* **Resumability**: a delta is fetched and materialized into the mirror
  first; the snapshot is taken next; `state.json` (cursors + item map +
  tombstones) is committed only after the snapshot succeeds. A failed
  download or snapshot leaves the previous cursor on disk, so the next
  sync replays the same delta (writes are byte-compared and idempotent).
* **Tombstones**: each deleted mirror file is recorded in `state.json`
  and in `<vault>/sources/<id>/tombstones.json`
  (`{version: 1, tombstones: [...]}`), sorted by
  `(service, item_id, path)`. A Gmail/Outlook/Calendar deletion records
  one tombstone for the `.eml`/`.ics` path and one for its JSON metadata
  sidecar; a rename tombstones the old path and writes the new one.
* **Unchanged files** are compared byte-for-byte (and skipped by ETag for
  Nextcloud), so their mtime stays stable and the snapshot engine's
  carry-forward base reuses their drops without re-reading.
* **Snapshot tag** defaults to `source:<id>`; the snapshot source path is
  `<vault>/sources/<id>/mirror`.

## Rate limits, quotas, and backoff

All source HTTP requests go through one bounded retry policy
(`max_attempts`, default 3; exponential base `retry_delay_ms`, default
200 ms; per-request `timeout_secs`, default 30 s):

* Retryable statuses (`408`, `429`, `500`, `502`, `503`, `504`) and
  retryable transport errors are retried up to `max_attempts`.
* HTTP `429` and quota/rate-limit `403` responses (Google
  `rateLimitExceeded`, `userRateLimitExceeded`, `quotaExceeded`,
  `dailyLimitExceeded`, `storageQuotaExceeded`; Microsoft
  `TooManyRequests`, `ActivityLimitReached`, `ApplicationThrottled`,
  `MailboxConcurrency`; or a plain "rate limit"/"quota" marker) are
  retried with backoff.
* A numeric `Retry-After` header (seconds) is honored, clamped to
  `max_retry_after_ms` (default 60 s); otherwise exponential backoff is
  used.
* On exhaustion the error distinguishes `SourceError::RateLimited`
  (429), `SourceError::Quota` (quota 403), and `SourceError::Status`
  with a bounded provider message — never tokens or auth headers.
* Each `SourceSyncReport` carries `rate_limit_retries`, the count of
  retries consumed by that sync.

`401` responses refresh the OAuth token once through the shared token
manager and retry before surfacing an error.

## Tests and mocks

Local std-TCP mock servers live in
`limnium-core/tests/common/saas.rs` (re-exported from
`limnium-core/tests/common/mod.rs`):

* `MockGoogleWorkspace` — Drive `changes/getStartPageToken` +
  `changes.list` + `files.list`/`export`/`alt=media`, Gmail
  `profile`/`labels`/`messages`/`format=raw`/`history`, Calendar
  `events` with `syncToken`/`nextSyncToken` and cancelled events, plus
  injectable failed statuses and Google quota 403 responses.
* `MockMicrosoft365` — Graph `/me/drive/root/delta` with
  `@odata.deltaLink`, `/me/drive/items/{id}/content` (with optional
  `302` redirect), `/me/mailFolders/{folder}/messages/delta` with
  `@odata.removed`, and `/me/messages/{id}/$value`.
* `MockNextcloud` — Basic-auth `PROPFIND` Depth 1 multistatus with
  ETags, ranged `GET` (`206`/`416`), and file mutations.
* `MockOAuth` (existing) — refresh-token exchange with issued access
  tokens.

Integration suites:

* `limnium-core/tests/saas_sources.rs`:
  * Google Workspace: expired `keychain:` token refreshed against
    `MockOAuth` (keychain secret sent as `client_secret`, rotated token
    written back to `MemoryKeychain`), initial sync, restore of Drive
    bytes/Office export/`.eml`/`.ics`/JSON metadata, delta sync with
    update/add/delete across all three services, quota 403 + 429 backoff,
    tombstones, old-snapshot restore, no secret in vault metadata/state.
  * Microsoft 365: expired `file:` token refreshed, initial + delta
    sync, OneDrive redirect download, Outlook `.eml` + metadata, 503
    retry, tombstones, restore byte-identical.
  * Nextcloud: `keychain:` app password, chunked ranged reads verified
    from recorded `Range` headers, `remote_path` scoping, delta sync
    without re-downloading unchanged files, 429 retry, tombstones,
    restore byte-identical, missing keychain entry error redaction.
* `limnium-cli/tests/saas_sources_cli.rs`: `source add/list/status/
  sync/remove`, restore of synced files, delta tombstones, raw-token and
  non-keychain Nextcloud credential refusals.
* Unit tests in `limnium-core/src/saas/` cover config validation,
  mirror path sanitization/guards, base64url decoding, ICS rendering,
  and `PROPFIND` parsing; `limnium-core/src/oauth.rs` covers keychain
  token references and redaction.

No real network or real credentials are used in tests.

## Scope and limitations

* Sources are read-only; nothing is written back to Google, Microsoft,
  or Nextcloud.
* Google native documents export to `.docx`/`.xlsx`/`.pptx`/`.pdf` only;
  other Google Apps types (forms, sites, ...) are skipped.
* Google Calendar exports events for the configured calendar ids
  (default `primary`) as one `.ics` per event; attendee details other
  than email are not rendered.
* Outlook syncs the configured mail folders (default `inbox`); other
  folders, contacts, and calendars are not synced yet.
* Nextcloud `PROPFIND` uses Depth 1 recursion under `remote_path`; very
  large trees cost one request per directory. A server rewrite of a file
  without changing its ETag/size will not be detected.
* Sync is driven by `limnium source sync` (or the library API
  `sync_source` / `sync_all_sources`); daemon scheduling and the desktop
  app UI do not yet expose SaaS sources.
* The OAuth authorization flows reuse `limnium provider oauth` (pass
  `--scope` with the read-only scope string above); there is no separate
  `source oauth` command.
