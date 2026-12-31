# SaaS backup sources (#219, #300)

Limnium's destination **providers** (`docs/providers.md`) push vault
slabs to object storage. SaaS **sources** are the other direction: they
pull cloud data into the vault so the same vault backs up Google
Workspace, Microsoft 365, Nextcloud, Salesforce, ServiceNow, Slack, Box,
Dropbox, Jira, Confluence, GitHub, and GitLab data.

| Kind | Services | API | Resumable cursor | Stored formats |
|---|---|---|---|---|
| `google-workspace` | `drive`, `gmail`, `calendar`, `contacts`, `chat`, `admin` | Drive `files`/`changes`/`drives`/`permissions`/`revisions`, Gmail `messages`/`history`/`labels`/`threads`/`attachments`, Calendar `events` with `syncToken`, People `connections`, Chat `spaces`/`messages`, Admin Directory `users`/`groups`/`orgunits` | Drive `startPageToken`/`newStartPageToken`, Gmail `historyId`, Calendar `nextSyncToken` per calendar; full-list reconciliation for Contacts/Chat/Admin | `.eml`+JSON, `.ics`+JSON, Office `.docx`/`.xlsx`/`.pptx`/`.pdf`, `.vcf`+JSON, JSON |
| `microsoft-365` | `onedrive`, `outlook`, `exchange`, `sharepoint`, `teams`, `entra` | Graph `/me/drive/root/delta`, `/me/mailFolders/{folder}/messages/delta`, `/me/calendars/{id}/events/delta`, `/me/contacts/delta`, `/sites`/`/drives` delta, `/teams`/channels/messages delta + channel files, `/groups/delta` + Entra metadata | Graph `@odata.deltaLink` per service/folder/calendar/drive/channel; `extra_cursors` map | `.eml`+JSON, `.ics`+JSON, `.vcf`+JSON, original bytes, JSON |
| `nextcloud` | `webdav` | WebDAV `PROPFIND` Depth 1 + ranged `GET` (`/remote.php/dav/files/<user>/...`) | Per-path ETag/size fingerprint map | original bytes |
| `salesforce` | `objects`, `attachments`, `metadata` | REST `query`/`queryAll` (SOQL), `ContentVersion/VersionData`, `/sobjects` describe | `SystemModstamp` cursor per object (`salesforce:object:<Object>`) | JSON records, original `ContentVersion` bytes, JSON metadata |
| `servicenow` | `tables`, `attachments` | Table API `api/now/table/<table>`, `sys_audit_delete`, `api/now/attachment` | `sys_updated_on` cursor per table (`servicenow:table:<table>`) | JSON records, original attachments |
| `slack` | `channels`, `users`, `files` | `conversations.list`/`history`, `users.list`, `files.list` + download | `oldest` timestamp per channel (`slack:channel:<id>`) + full channel/file reconciliation | JSON messages/users/channels, original files |
| `box` | `files` | Recursive `folders/{id}/items`, `files/{id}/content`, `events` stream | `stream_position` (`box:events`) | original bytes + JSON metadata |
| `dropbox` | `files` | `files/list_folder` + `continue`, `files/download` | Dropbox cursor (`dropbox:files`) | original bytes + JSON metadata |
| `jira` | `issues`, `attachments` | `/rest/api/3/project`, `/search`, attachment content | `updated` timestamp per project (`jira:project:<KEY>`) | JSON issues, original attachments |
| `confluence` | `pages`, `attachments` | `/wiki/rest/api/space`, `/search` (CQL), child attachments + download | `lastmodified` minute per space (`confluence:space:<KEY>`) | JSON pages (body+metadata), original attachments |
| `github` | `repos`, `issues`, `pulls`, `releases`, `files`, `lfs` | REST `/orgs/<org>/repos`/`/user/repos`, issues `since`, pulls, releases, git trees/blobs, LFS batch/download | `updated_at` per repo (`github:github-issues:<repo>`, `github:github-pulls:<repo>`) | JSON issues/pulls/releases, original files/LFS objects |
| `gitlab` | `repos`, `issues`, `merge_requests`, `releases`, `files`, `lfs` | API v4 `/projects`, `/groups/<group>/projects`, issues, merge requests, releases, repository tree/raw files, LFS batch/download | `updated_at` per project (`gitlab:gitlab-issues:<project>`, `gitlab:gitlab-mrs:<project>`) | JSON issues/MRs/releases, original files/LFS objects |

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
limnium source add --id <id> --kind <kind> [options]
limnium source list
limnium source status [--id <id>]
limnium source sync [--id <id>] [--tag <tag>]
limnium source verify --id <id>
limnium source export --id <id> --to <dir> [--format native|eml|ics|json|csv] [--dry-run] [--overwrite] [--snapshot <seq>]
limnium source cost --id <id>
limnium source remove --id <id>

Kinds: `google-workspace`, `microsoft-365`, `nextcloud`, `salesforce`,
`servicenow`, `slack`, `box`, `dropbox`, `jira`, `confluence`, `github`,
`gitlab`.
```

`add` options (all optional except the kind-specific ones; empty lists
use the kind defaults):

| Flag | Meaning |
|---|---|
| `--services <list>` | Restrict the service subset (default: every default service for the kind; Google adds `contacts,chat,admin`, Microsoft adds `exchange,sharepoint,teams,entra`) |
| `--token-ref file:PATH` or `--token-ref keychain:SERVICE/ACCOUNT` | OAuth token reference (Google/Microsoft) |
| `--client-id <id>` | OAuth client id for refresh-token exchange (Google/Microsoft) |
| `--client-secret-ref env:VAR\|file:PATH\|keychain:SERVICE/ACCOUNT` | Optional OAuth client secret reference |
| `--token-url <url>` | OAuth token endpoint override |
| `--drive-base`, `--gmail-base`, `--calendar-base`, `--people-base`, `--chat-base`, `--admin-base` | Google API base overrides (tests/self-hosted proxies) |
| `--calendars primary,work@example.com` | Calendar ids (default `primary`) |
| `--graph-base <url>` | Microsoft Graph API base override |
| `--mail-folders inbox,archive` | Outlook mail folders (default `inbox`) |
| `--endpoint <url>` | Nextcloud base URL |
| `--username <name>` | Nextcloud user name |
| `--app-password-ref keychain:SERVICE/ACCOUNT` | Nextcloud share-scoped app password (keychain only) |
| `--remote-path Photos/2024` | Nextcloud remote folder to mirror (default `/`) |
| `--api-base <url>` | Generic enterprise API root override (e.g. `https://acme.atlassian.net/rest/api/3`) |
| `--site <host-or-url>` | Instance/site for Salesforce, ServiceNow, Jira, Confluence (derives the API root and ServiceNow token URL) |
| `--credential-ref keychain:SERVICE/ACCOUNT` | Keychain-only API token / personal access token for GitHub and GitLab (`env:`/`file:`/inline values refused) |
| `--organization <org-or-group>` | GitHub organization or GitLab group for repository discovery |
| `--repository <owner/repo>` (repeatable) | Explicit GitHub/GitLab repository filter |
| `--project <key>` (repeatable) | Jira project keys or Confluence space keys (default: discover) |
| `--table <name>` (repeatable) | Salesforce objects or ServiceNow tables (defaults: Salesforce `Account,Case,Contact,ContentVersion,Opportunity`; ServiceNow `change_request,incident,kb_knowledge,problem,sys_user`) |
| `--channel <id-or-name>` (repeatable) | Slack conversations to sync (default: all) |
| `--sync-every-secs <n>` | Daemon cadence for scheduled source sync (`limniumd` runs due sources on its maintenance loop) |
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
* `MockSalesforce`, `MockServiceNow`, `MockSlack`, `MockBox`,
  `MockDropbox`, `MockJira`, `MockConfluence`, `MockGitHub`,
  `MockGitLab` — in-process std-TCP mocks in
  `limnium-core/tests/common/enterprise.rs` with pagination, delta
  cursors, attachments/files/LFS objects, deletion markers, failure
  injection, and recorded request assertions. The Google/Microsoft
  mocks were extended with the new endpoints (shared drives,
  permissions/revisions, Gmail threads/attachments, Contacts, Chat,
  Admin, Exchange calendars/contacts, SharePoint, Teams, Entra).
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
* `limnium-core/tests/saas_enterprise.rs` (#300): per-provider mock
  suites for Salesforce, ServiceNow, Slack, Box, Dropbox, Jira,
  Confluence, GitHub, and GitLab covering initial + delta sync,
  expired-token refresh, 429/503 + `Retry-After` backoff, pagination,
  deletions/tombstones, byte-identical restore, cursor resume, and
  secret hygiene; plus deepened Google Workspace/Microsoft 365 service
  tests, `source verify`, open-format export (`native`/`eml`/`ics`/
  `json`/`csv`, dry-run, conflicts, overwrite), storage-cost estimates,
  and daemon due-cadence selection.
* `limnium-cli/tests/saas_sources_cli.rs`: `source add/list/status/
  sync/verify/export/cost/remove`, restore of synced files, delta
  tombstones, Salesforce enterprise sync via token file refresh,
  raw-token and non-keychain credential refusals (Nextcloud, GitHub,
  GitLab).
* Unit tests in `limnium-core/src/saas/` cover config validation,
  mirror path sanitization/guards, base64url decoding, ICS rendering,
  and `PROPFIND` parsing; `limnium-core/src/oauth.rs` covers keychain
  token references and redaction.

No real network or real credentials are used in tests.

## Deepened Google Workspace services (#300)

* **Drive**: `drives` lists shared drives into
  `_limnium/drive/shared_drives.json`; every file gets a metadata sidecar
  `_limnium/drive/<id>.json` with its permissions (`files/{id}/permissions`)
  and revisions (`files/{id}/revisions`) plus the `driveId` when present.
* **Gmail**: messages keep `.eml` + metadata; `format=full` payload parts
  with `attachmentId` are downloaded (`attachments.get`) into
  `gmail/attachments/<message>/<filename>` and listed in the metadata
  `attachments` array; `users.threads.get` stores
  `gmail/threads/<threadId>.json`; labels remain `gmail/labels.json`.
* **Calendar**: unchanged `.ics` + metadata per event with `syncToken`.
* **Contacts (`contacts`)**: People API `people/me/connections`
  (paginated `personFields=names,emailAddresses,phoneNumbers,organizations`)
  into `contacts/<id>.json` + `contacts/<id>.vcf` and
  `contacts/contacts.json`.
* **Chat (`chat`)**: `spaces` into `chat/spaces.json` and
  `spaces/<space>/messages` into `chat/<space>/<message>.json`.
* **Admin (`admin`)**: Directory API `users`, `groups`, and org units
  into `admin/users.json`, `admin/groups.json`, `admin/orgunits.json`
  (sorted deterministically).
* Extra API bases are overridable with `--people-base`, `--chat-base`,
  and `--admin-base`. Read-only scopes are exported as
  `GOOGLE_WORKSPACE_SCOPE`.

## Deepened Microsoft 365 services (#300)

* **Exchange (`exchange`)**: `/me/calendars` into
  `exchange/calendars.json`; calendar events delta into
  `exchange/calendar/<calendar>/<event>.ics` + `.json` (cancelled/removed
  events tombstoned); `/me/contacts/delta` into
  `exchange/contacts/<id>.json` + `.vcf`.
* **SharePoint (`sharepoint`)**: `/sites` -> `sharepoint/sites.json`,
  site drives -> `sharepoint/sites/<site>/drives.json`, per-drive delta
  into `sharepoint/<site>/<drive>/<relative path>` with metadata
  `_limnium/sharepoint/<item>.json`.
* **Teams (`teams`)**: `/teams` -> `teams/teams.json`, channels ->
  `teams/<team>/channels.json`, channel messages delta into
  `teams/<team>/<channel>/messages/<id>.json`; channel `filesFolder`
  backs a document library whose delta mirrors into
  `teams/<team>/<channel>/files/<relative path>`.
* **Entra (`entra`)**: `/groups/delta` into `entra/groups/<id>.json`
  (with tombstones), plus `entra/teams.json`, `entra/organization.json`,
  `entra/directory_roles.json`.
* Default services stay `onedrive,outlook`; the new services are opt-in
  through `--services exchange,sharepoint,teams,entra`.
  `MICROSOFT_365_SCOPE` lists the read-only scopes.

## Enterprise connectors (#300)

All enterprise connectors are read-only. OAuth connectors use the shared
token manager (`token_ref` as `file:PATH` or
`keychain:SERVICE/ACCOUNT` + `client_id` + optional `client_secret_ref`,
with default token endpoints for Salesforce
(`DEFAULT_SALESFORCE_TOKEN_URL`), Slack (`DEFAULT_SLACK_TOKEN_URL`),
Box (`DEFAULT_BOX_TOKEN_URL`), Dropbox (`DEFAULT_DROPBOX_TOKEN_URL`),
and Atlassian Jira/Confluence (`DEFAULT_ATLASSIAN_TOKEN_URL`);
ServiceNow derives `<api-base>/oauth_token.do` or accepts `--token-url`).
Expired tokens refresh once before the first request and again on `401`.
GitHub and GitLab authenticate only with a keychain-only personal access
token (`--credential-ref keychain:SERVICE/ACCOUNT`); `env:`, `file:`,
and inline credentials are refused without echoing the value.

| Kind | Mirror layout | Notes |
|---|---|---|
| `salesforce` | `salesforce/<Object>/<Id>.json`; `salesforce/ContentVersion/<Id>__<Title>.<ext>`; `salesforce/metadata/sobjects.json`; `salesforce/metadata/describe/<Object>.json` | SOQL `ORDER BY SystemModstamp ASC` with `nextRecordsUrl` pagination; delta `SystemModstamp > cursor`; deletions via `queryAll ... IsDeleted = true` become tombstones; `ContentVersion` binary downloads when `attachments` is enabled |
| `servicenow` | `servicenow/<table>/<sys_id>.json`; `servicenow/attachments/<table>/<record>/<file>` | Offset pagination; `sys_updated_on` cursor; deletions via `sys_audit_delete` (`documentkey`) tombstones; attachment listing/download per updated record; removed attachments tombstoned |
| `slack` | `slack/channels.json`, `slack/users.json`, `slack/channels/<channel>/<ts>.json`, `slack/files/<id>/<name>` | Cursor pagination (`response_metadata.next_cursor`); channel history uses `oldest` timestamp cursor; deleted/archived channels reconcile tracked messages and tombstone them; files list is reconciled every sync so removed files are tombstoned |
| `box` | `box/<relative path>`; `_limnium/box/<id>.json` | Recursive folder listing (`offset`/`total_count` pagination) then `events` `stream_position` deltas for upload/update/move/trash; folder trash removes every tracked item under that prefix |
| `dropbox` | `dropbox/<relative path>`; `_limnium/dropbox/<id>.json` | `files/list_folder` initial (with `page:` cursor pagination) then `files/list_folder/continue` cursor deltas; deleted entries tombstone the tracked file |
| `jira` | `jira/<project>/<KEY>.json`; `jira/attachments/<KEY>/<filename>` | `/search` with `updated` cursor (`>=`), `startAt`/`total` pagination; attachments downloaded via `content`; attachment deletions reconcile on issue updates |
| `confluence` | `confluence/<space>/<id>.json`; `confluence/attachments/<page>/<title>` | `/search` CQL `lastmodified >= "YYYY-MM-DD HH:MM"` per space with `startAt`/`totalSize` pagination; page body + metadata JSON; attachment deletions reconcile on page updates |
| `github` | `github/<owner>/<repo>/repo.json`, `issues/<n>.json`, `pulls/<n>.json`, `releases/<id>.json`, `files/<path>`, `lfs/<oid>.json` | Issues use `since` cursor; pulls/releases use `updated_at` pagination; repository tree is full-listed each sync (removed files and LFS objects tombstoned); Git LFS pointers are resolved through the batch API when `lfs` is enabled |
| `gitlab` | `gitlab/<group>__<project>/project.json`, `issues/<iid>.json`, `merge_requests/<iid>.json`, `releases/<tag>.json`, `files/<path>`, `lfs/<oid>.json` | Issues/MRs use `updated_after` + `updated_at` cursor; repository tree is full-listed each sync (removed files/LFS tombstoned); LFS objects resolved through the project LFS batch API |

## Export, verify, and cost estimates

* `limnium source verify --id <id>` cross-checks the mirror files, the
  tracked item map (`state.json`), the tombstone log, and the latest
  `source:<id>` snapshot. The report lists missing paths, size
  mismatches, tombstoned paths that reappeared, and snapshot gaps, and
  `ok` is false when any check fails (CLI exit status 1).
* `limnium source export --id <id> --to <dir> [--format ...]` restores the
  source snapshot into a private staging tree and copies files
  byte-identically into the destination. Formats: `native` (all files),
  `eml`, `ics`, `json` (extension filters), and `csv` (deterministic
  `manifest.csv` with `path,size,sha256` rows plus any mirrored `.csv`).
  `--dry-run` reports planned writes (`would_export`) and conflicts
  without touching the destination; existing identical files are counted
  unchanged, differing files are reported in `conflicts` and skipped
  unless `--overwrite` is passed. `--snapshot <seq>` exports an older
  source snapshot.
* `limnium source cost --id <id>` projects monthly storage cost from the
  mirror's logical file count/bytes using the documented hot/warm/cold
  price table (`SourceCostEstimate`).

## Daemon scheduled sync

Set `--sync-every-secs <n>` on a source (`sources.json`
`sync_every_secs`). `limniumd`'s schedule loop evaluates
`scheduled_source_ids(vault_dir, now_ms)` on each wake and syncs every
due source through the shared vault lock, emitting `source-sync`
telemetry (or an error event, fail-open). Sources without a cadence are
never contacted by the daemon; an air-gapped vault with no source
cadences does nothing.

## Scope and limitations

* Sources are read-only; nothing is written back to any provider. No
  tokens or raw credentials are persisted in `sources.json` or
  `state.json`; errors name references/status codes only.
* Google native documents export to `.docx`/`.xlsx`/`.pptx`/`.pdf` only;
  other Google Apps types (forms, sites, ...) are skipped. Drive
  permissions/revisions are metadata snapshots only (not restored to
  Google). Gmail attachments are downloaded for messages present in the
  sync; deleted messages remove their tracked attachments and metadata,
  while thread JSON files remain as historical metadata.
* Outlook/Exchange syncs the configured mail folders (default `inbox`)
  plus calendars/contacts when the `exchange` service is enabled;
  SharePoint/Teams/Entra require Graph scope consent for the read-only
  permissions listed in `MICROSOFT_365_SCOPE`.
* Nextcloud `PROPFIND` uses Depth 1 recursion under `remote_path`; very
  large trees cost one request per directory. A server rewrite of a file
  without changing its ETag/size will not be detected.
* **Salesforce**: `SELECT FIELDS(CUSTOM)` relies on modern API versions
  (v60.0); deleted records are detected with `queryAll ... IsDeleted =
  true`; attachments are the `ContentVersion` object (not arbitrary
  linked files).
* **ServiceNow**: deletion detection depends on `sys_audit_delete`
  retaining audit rows; attachment downloads are re-read for each
  updated record.
* **Slack**: `conversations.history` does not expose deleted messages;
  message deletions are only reconciled when a channel disappears from
  `conversations.list` (messages tombstoned) or via a full resync.
  Channel joins/leaves and reactions are metadata inside message JSON.
* **Box**: file moves update the mirror path (old path tombstoned);
  cross-folder folder move events rely on the events stream reporting
  child items; a full resync can be triggered by removing `state.json`.
* **Dropbox**: only the configured `remote_path` subtree is mirrored;
  paths outside it are ignored.
* **Jira**: Jira search does not report deleted issues; issue deletions
  are only detected on a full resync of a project. Attachment deletions
  are reconciled whenever the issue is updated. Comments are stored in
  the issue JSON; there is no separate comment download.
* **Confluence**: CQL `lastmodified` has minute precision, so updates in
  the same minute replay idempotently; page deletions are not reported
  by search (full resync required). Attachment deletions reconcile on
  page update.
* **GitHub / GitLab**: issue/MR deletions are not reported by `since` /
  `updated_after` search (full resync required); releases and repository
  trees are full-listed each sync, so removed files/LFS objects/releases
  are tombstoned. GitHub tree truncation (very large repositories) is an
  error rather than a silent partial sync. GitLab LFS uses the project
  `git` LFS batch endpoint.
* Sync is driven by `limnium source sync` (or the library API
  `sync_source` / `sync_all_sources`), an optional daemon cadence via
  `sync_every_secs`, and `limnium source export/verify/cost`; the
  desktop app UI does not yet expose SaaS sources.
* The OAuth authorization flows reuse `limnium provider oauth` (pass
  `--scope` with the read-only scope string above); there is no separate
  `source oauth` command.
