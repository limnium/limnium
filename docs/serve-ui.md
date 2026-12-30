# Browser restore portal (`limnium serve --ui`, #214)

`limnium serve --ui` serves a read-only browser portal next to the
existing repo/WebDAV bridge, so any device — including a phone — can
browse snapshots, search, preview text files, and download files or
folders with zero install. The portal is an embedded, dependency-free
single-page app (no CDN, no external requests) plus a small JSON API.

```sh
limnium serve --token phone=SECRET --tls-cert cert.pem --tls-key key.pem --ui
# human output: browser portal (read-only): https://<addr>/ui
# JSON output (--json): "ui": true, "ui_url": "https://<addr>/ui"
```

`--ui` can also be enabled persistently with `"ui": true` in
`<vault>/serve.json`. Client tokens are required (the portal refuses to
start without `--token name=token[:quota_bytes]` or configured hosts).

## Read-only by construction

- Only `GET` is accepted under `/ui` and `/ui/api`; every other method
  (`POST`, `PUT`, `DELETE`, `PATCH`) returns `405`.
- No restore-to-server, delete, or settings endpoint exists.
- The server reads the vault through a shared-lock, read-only handle;
  its own bookkeeping (`serve-stats.json`, `serve-audit.jsonl`) is the
  only file it writes.
- All `/ui/api/*` routes except the public locale catalog use the
  existing per-host bearer (or Basic) authentication and the existing
  download rate limiter from `serve.json` / `--download-bps`.

## Public assets

| Path | Content |
|---|---|
| `/ui`, `/ui/` | the single-page app (`text/html`; strict CSP `default-src 'none'` + same-origin script/style/connect) |
| `/ui/app.js`, `/ui/app.css` | the embedded SPA script and stylesheet |
| `/ui/api/i18n?locale=xx` | UI strings from the repository's existing locale catalogs (`locales/*.json`); unknown locales fall back to English |

## API (`Authorization: Bearer <token>`)

| Endpoint | Purpose |
|---|---|
| `GET /ui/api/snapshots` | snapshot picker list (seq, tag, source, created time, sizes) |
| `GET /ui/api/tree?seq=N&path=DIR` | one folder level (`limnium ls` view) |
| `GET /ui/api/search?q=TEXT[&seq_from=&seq_to=&limit=&content=1]` | `limnium find` semantics (filenames, paths, metadata; opt-in content) |
| `GET /ui/api/versions?path=P` | content-aware version runs for one path |
| `GET /ui/api/text?seq=N&path=P` | bounded text preview (64 KiB cap; binaries / non-UTF-8 refused with `415`) |
| `GET /ui/api/file?seq=N&path=P` | single-file download (`application/octet-stream`, audited) |
| `GET /ui/api/download?seq=N&path=P&format=zip\|tar` | on-the-fly folder or file archive — stored ZIP or USTAR TAR (128 MiB / 4096-file caps; audited) |

Paths are snapshot-relative; `..` segments are rejected with `400`.
Archives are generated in-process with no new dependencies (stored ZIP
with CRC-32; USTAR TAR with POSIX headers). Folder archives name entries
relative to the selected folder; single-file archives carry the file's
basename.

## Audit log

Every download (`/ui/api/file` and `/ui/api/download`) appends one JSON
line to `<vault>/serve-audit.jsonl`:

```json
{"ts_ms":1798456043888,"host":"phone","action":"download","seq":2,"path":"docs","format":"zip","files":3,"bytes":339}
```

If the audit line cannot be written the request fails (`500`) instead
of serving unaudited bytes.

## Scoped, expiring share tokens (#250)

Legacy `hosts` in `<vault>/serve.json` (and `--token name=secret`) remain
unrestricted admin tokens. For sharing, create scoped share tokens whose
secrets are stored only as SHA-256 hashes:

```sh
limnium --vault /srv/vault serve token add --label reader-docs \
  --snapshot 1 --path-prefix docs --expires-in-hours 24
limnium --vault /srv/vault serve token list
limnium --vault /srv/vault serve token revoke --label reader-docs
```

`add` prints the `lms_…` bearer secret once (`--json` includes it as
`token`); `list` and the at-rest `serve.json` never expose it. Each
token has a scope:

- `--write` permits `PUT /slabs/<name>` and `PUT /manifests/<name>`;
  read-only scoped tokens are refused on resumable upload session
  routes (`/uploads`) as well as the one-shot write routes.
  without it the token is read-only (`403`).
- `--snapshot N` (repeatable) restricts the token to those snapshot
  sequence numbers; omitted means all snapshots.
- `--path-prefix P` restricts the token to the subtree `P` inside each
  snapshot; omitted means the whole tree.
- `--expires-in-hours H` sets `expires_ms`; expired tokens return `403`.

Enforcement applies to the browser portal API (`/ui/api/*`: snapshot
list, tree, search, versions, text, file and archive downloads are
filtered to the scope; out-of-scope paths/snapshots return `403`), the
WebDAV bridge (`/dav/*`: out-of-scope snapshots return `403`, paths are
absent from files and listings, `/latest` and `/versions` use the
scoped view), and `/catalog` (filtered to allowed manifest sequences).
Scoped tokens with snapshot or path restrictions are refused on raw
vault protocol routes (`/index`, `/locate`, `/slabs/*`, `/manifests/*`).
Revocation and expiry take effect immediately without restarting the
server: token records are reloaded from `serve.json` per request.
Audit log entries use the token label as `host`. The same management is
available over daemon IPC via `Request::ServeTokens` and
`Request::ServeTokenUpdate`.

## Accessibility and mobile

The embedded SPA uses semantic landmarks, a skip link, visible
`:focus-visible` outlines, labeled controls, ARIA live status/error
regions, 44 px minimum touch targets, a responsive single-column layout
on narrow screens, `prefers-color-scheme` contrast pairs, and respects
`prefers-reduced-motion`. All DOM text is set via `textContent` (no
HTML injection), and the CSP forbids inline scripts/styles.

## Tests

- `limnium-core/src/serve_ui.rs` unit tests: CRC-32 check vector, ZIP
  local/central/EOCD records, USTAR header checksums and long-path
  prefixes, locale catalog lookup with English fallback.
- `limnium-core/tests/serve_ui.rs`: a real `Server` + vault — static
  SPA (self-contained, CSP, no external URLs, no write methods, `405`
  on POST), i18n from the existing catalogs, auth required on the API,
  snapshots/tree/search/versions/text (binary `415`), file download,
  folder ZIP and TAR downloads, single-file archive, audit log lines,
  traversal and bad-argument errors, write-method refusals with the
  vault unchanged, and the portal disabled by default.
