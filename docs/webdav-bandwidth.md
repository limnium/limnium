# Read-only WebDAV snapshot mount & transfer limits (#97)

Limnium serves any vault's snapshots as a **read-only WebDAV tree**
through `limnium serve --webdav`, and enforces configurable bandwidth
limits, UTC pause windows, day-scoped limit windows, and per-window rate
overrides on `serve`, `agent`, provider and daemon transfers. Everything
is pure Rust (std only, no new C dependencies, no subprocesses in product
paths).

## Why WebDAV by default, and the FUSE alternative

The default build keeps FUSE out of the dependency graph and works on
every platform, so WebDAV over the existing HTTP endpoint remains the
zero-dependency filesystem bridge:

- Finder (macOS), Windows Explorer and Linux `davfs2` all mount WebDAV
  natively or with a standard OS client.
- The server is the same std-only HTTP/1.1 listener as `limnium serve`:
  plain HTTP by default, with optional in-process TLS
  (`--tls-cert`/`--tls-key` or `serve.json` `tls_cert`/`tls_key`,
  optionally `--tls-client-ca`/`tls_client_ca` for mTLS, with live
  cert/key/client-CA reload on file change) or a TLS reverse proxy in
  front; stay on loopback/private networks when running plain HTTP.
- Every file byte is read through the vault's slab source with
  BLAKE3-verified decodes; only the drops intersecting a ranged read
  are decoded.

On Linux and macOS, a native read-only FUSE mount of one snapshot is
also available behind an opt-in Cargo feature:
`limnium mount <seq|latest> <mountpoint>` built with
`cargo build -p limnium-cli --features fuse` (pure-Rust `fuse3` crate,
no C build dependencies, no `unsafe`). It needs `/dev/fuse` plus
`fusermount3` on Linux or macFUSE on macOS at runtime, is read-only
(every mutation returns `EROFS`), and never locks or writes the vault.
Windows has no FUSE build — use `serve --webdav`. See
[`fuse-mount.md`](fuse-mount.md).

### macOS File Provider / Finder integration

- **Today — Finder WebDAV.** In Finder: *Go → Connect to Server…* →
  `http://<host>:<port>/dav/` (or `mount_webdav` from a terminal, which
  is an OS client tool, not part of Limnium). Use a bearer token via
  `Authorization: Bearer …`, or Basic auth with the host token as the
  password (`curl --user dav:<token>`; Finder prompts for user/password
  — any user name works, password is the token).
- **Native File Provider extension (embedded, #161).** A macOS
  `NSFileProviderReplicatedExtension` appex
  (`Contents/PlugIns/LimniumFileProvider.appex`) ships in the app bundle,
  compiled by `scripts/package-macos-app.sh` from the Objective-C sources
  under `packaging/macos/fileprovider/` (Apple SDK + clang, no Xcode
  project). It exposes the read-only `snapshots/<seq>/`, `latest/` and
  `versions/` containers backed by local daemon IPC. App-side
  `NSFileProviderDomain` registration ships in the app via Settings →
  Finder integration (`Contents/Frameworks/LimniumFileProviderDomain.dylib`,
  compiled from
  `packaging/macos/fileprovider/LimniumFileProviderDomain.m`). The WebDAV
  bridge remains the required non-extension deliverable and fallback;
  signed/notarized Finder verification remains the owner-secret-gated
  follow-up (see
  [design/app-ux.md](design/app-ux.md) §6.7).

## Quickstart

```sh
# Serve a vault read-only over WebDAV with bearer auth.
limnium --vault /srv/vault serve --bind 127.0.0.1:7878 \
  --token laptop=tok-laptop --webdav

# Read-only, no tokens: allowed on loopback only (anonymous mode).
limnium --vault /srv/vault serve --bind 127.0.0.1:7878 --webdav

# Browse from a terminal.
curl -u dav:tok-laptop -X PROPFIND -H 'Depth: 1' \
  http://127.0.0.1:7878/dav/snapshots/
curl -u dav:tok-laptop http://127.0.0.1:7878/dav/snapshots/00000001/notes.txt
curl -u dav:tok-laptop -r 100-199 \
  http://127.0.0.1:7878/dav/snapshots/00000001/big.bin
curl -u dav:tok-laptop http://127.0.0.1:7878/dav/versions/notes.txt/00000001
```

## Path mapping

| Path | Resource |
|---|---|
| `/dav/` | Root collection: `snapshots/`, `latest/`, `versions/` |
| `/dav/snapshots/` | Collection of snapshots: `00000001/`, `00000002/`, … |
| `/dav/snapshots/<seq>/<path…>` | The snapshot's tree (directories and files) |
| `/dav/latest/<path…>` | Alias for the newest snapshot's tree |
| `/dav/versions/` | Path-namespace tree of every recorded file path |
| `/dav/versions/<path>/` | Collection of `<seq>` files (each version's bytes) |
| `/dav/versions/<path>/<seq>` | The bytes of `<path>` at snapshot `<seq>` |

Snapshots are the `NNNNNNNN-<root>.lim` manifests in `snapshots/`
(zero-padded to 8 digits, parsed from the manifest name); if several
manifests share a sequence number the lexicographically last wins
(matching remote restore).

### Protocol support

- `OPTIONS` → `DAV: 1`, `Allow: OPTIONS, GET, HEAD, PROPFIND`,
  `MS-Author-Via: DAV`, `Accept-Ranges: bytes`.
- `PROPFIND` with `Depth: 0` or `Depth: 1` (absent `Depth` is treated
  as 1; `Depth: infinity` is refused with `403` and a
  `DAV:propfind-finite-depth` error). Empty body or `<allprop/>`
  returns the default property set; a `<prop>` request returns the
  requested known properties (`displayname`, `resourcetype`,
  `getcontentlength`, `getlastmodified`, `getcontenttype`, `getetag`,
  `supportedlock`, `creationdate`) and reports unknown properties in a
  `404` `propstat`.
- `GET` / `HEAD` for files: full `200`, single-range `206` (e.g.
  `Range: bytes=a-b`, `bytes=a-`, `bytes=-n`) or `416` with
  `Content-Range: bytes */<total>`. `HEAD` reports the length without a
  body. `ETag`, `Last-Modified`, `Accept-Ranges: bytes` and a
  by-extension content type are included.
- `GET` / `HEAD` for collections returns a small HTML directory
  listing.
- Every mutating method (`PUT`, `DELETE`, `MKCOL`, `MOVE`, `COPY`,
  `PROPPATCH`, `LOCK`, `UNLOCK`, `POST`, `PATCH`) is refused with
  `405 Method Not Allowed`, `Allow: OPTIONS, GET, HEAD, PROPFIND`, and
  a body naming the read-only boundary. Nothing is ever written to
  snapshots, manifests, the index, or slabs.

### Ranged reads through the vault

File bytes resolve from the parsed manifest (`path → inode`) through
the vault's locator registry (`LocatorSlabSource` over `vault.idx`).
A ranged `GET` walks the inode's slice map and calls `plaintext_for`
only for the drops intersecting the requested range; inline data is
sliced directly. Manifests and `vault.idx` are read locally (hot) and
cached by file stamp (size + mtime), so newly pushed snapshots/slabs
appear on the next request without restarting the server.

## Security boundary

- **Read-only only.** No write path exists in the bridge; all mutating
  HTTP methods are refused with `405`. There is no `PUT`/`DELETE`
  handler to reach snapshots.
- **Path validation.** Request paths are percent-decoded
  segment-by-segment; empty interior segments, `.`, `..`, NUL,
  backslash and embedded separators are rejected with `400`. Lookups
  go through the in-memory manifest path map — no request-derived
  filesystem path is ever opened, so traversal cannot escape the
  snapshot tree.
- **Authentication.** The serve token layer applies to `/dav/`: a
  configured host bearer token works via `Authorization: Bearer` or
  `Authorization: Basic` (password = host token). With **no tokens
  configured**, `--webdav` starts only if `--bind` is loopback
  (`127.0.0.1`, `::1`, `localhost`); a non-loopback anonymous bind is
  refused at startup. Anonymous mode opens only the read-only `/dav`
  tree — the rest of the serve API still requires a token, and
  `/health` stays unauthenticated as before.
- **Transport.** Plain HTTP by default; pass `--tls-cert <chain.pem>
  --tls-key <key.pem>` (or set `tls_cert`/`tls_key` in `serve.json`) for
  in-process HTTPS covering every serve route including `/dav/` (rustls
  0.23 + pure-Rust RustCrypto provider, ALPN `http/1.1`, key/cert
  validated at startup, keep the key `0600`). Alternatively terminate
  TLS at a reverse proxy (ACME/Let's Encrypt, nginx, Tailscale) and/or
  bind to loopback or a private interface; see
  [`providers.md`](providers.md#serve-tls-in-process-https-30).
- **Encryption.** `limnium serve` carries no vault identity, so sealed
  (encrypted) drops fail closed with an explicit error; do not expose
  an encrypted vault via WebDAV without a key-carrying reader.
- **Snapshot visibility.** All snapshots in the vault directory are
  visible to an authenticated WebDAV client; the token is the access
  boundary. Vault metadata (`serve.json`, `serve-stats.json`,
  `vault.idx`, `catalog.json`, …) is never exposed.

## Bandwidth limits, pause windows, and overrides

A shared token bucket enforces per-direction byte rates and UTC
time-of-day windows (pause or per-window rate overrides, optionally
day-scoped). The pure-Rust module lives in `limnium-core::ratelimit`.

### Semantics

- `upload_bps` / `download_bps`: bytes per second; absent = unlimited.
- `burst_bytes`: token-bucket capacity; default = one second of the
  effective rate (minimum 1 byte). Buckets start full.
- **Concurrent streams** reserve against the same bucket; reservations
  may drive the bucket negative so later callers receive distinct,
  fair wait durations instead of stampeding after one sleep.
- Transfers are moved in chunks (streaming I/O uses 16 KiB chunks;
  the limiter also splits at ≤ 64 KiB / burst) and sleeps between
  chunks. A transfer that crosses into a pause window pauses at the
  next chunk boundary.
- `pause_windows`: `HH:MM-HH:MM` ranges in **UTC**, start inclusive,
  end exclusive; `start > end` wraps past midnight (e.g.
  `22:00-06:00`); `24:00` is accepted as end-of-day.
  - **Day scope** (`days`, optional): UTC weekdays `mon`…`sun`; absent
    or empty means every day (the historical daily behavior). A wrapping
    window belongs to its listed start day: the pre-midnight portion
    applies on a listed day and the post-midnight portion belongs to the
    following day, so a Friday `22:00-06:00` window covers Friday night
    and Saturday 00:00-06:00 (not Friday morning).
  - **Pause window**: a window with neither `upload_bps` nor
    `download_bps` set. Transfers wait for it to close before
    continuing.
  - **Rate override window**: a window with `upload_bps` and/or
    `download_bps` set. While active, the configured direction uses the
    window rate instead of the global cap (its burst defaults to one
    second of the effective rate, or `burst_bytes` when set); an unset
    direction keeps the global rate (or unlimited). Pause windows always
    win over overlapping override windows; among overlapping override
    windows the first declared window that sets a direction wins for that
    direction.
- Zero rates/burst and empty/window-malformed literals are rejected at
  config load, daemon IPC, and CLI parse time; zero per-window rate
  overrides are rejected too.

### CLI flags

```sh
# Serve: throttle served downloads and accepted uploads + nightly pause.
limnium serve --webdav --bind 127.0.0.1:7878 --token laptop=tok \
  --download-bps 524288 --upload-bps 131072 --burst-bytes 65536 \
  --pause-window 22:00-06:00

# Agent: pace pushes to the serve endpoint.
limnium --vault http://lake:7878 agent --source ~/Documents --token tok \
  --upload-bps 262144 --download-bps 1048576 --burst-bytes 32768

# Daemon: persist limits in daemon.json (direct or --daemon IPC).
limnium schedule --upload-bps 1048576 --download-bps 262144 \
  --burst-bytes 65536 --pause-window 22:00-06:00
```

Flags override the corresponding config-file value; `--pause-window`
(repeatable) replaces the configured window list with daily pause windows
(day scope and per-window rate overrides live in the config files and in
`policy.json`).

### Config files

- `serve.json` (`limnium serve`):
  `{"webdav": true, "tls_cert": "/etc/limnium/server.pem", "tls_key": "/etc/limnium/server.key", "limits": {"upload_bps": 131072, "download_bps": 524288, "burst_bytes": 65536, "pause_windows": [{"start_minute": 1320, "end_minute": 360}, {"start_minute": 540, "end_minute": 1020, "days": ["mon", "tue", "wed", "thu", "fri"], "upload_bps": 50000}]}}`
  (`tls_cert`/`tls_key` are optional and must be set together; adding
  `tls_client_ca` enables mTLS client-certificate verification and
  `require_client_cert` states the requirement explicitly; the CLI
  `--tls-cert`/`--tls-key`/`--tls-client-ca` flags override them. TLS
  cert/key/client-CA changes are picked up on the next connection.
  Windows are stored as UTC `start_minute`/`end_minute`, minutes since
  midnight; the optional `days` list (`mon`…`sun`, absent = every day)
  scopes the window and the optional `upload_bps`/`download_bps` fields
  override the global rate for that direction while the window is
  active. A window with neither rate is a pause window; the legacy
  `{"start_minute": 1320, "end_minute": 360}` shape loads unchanged as a
  daily pause window. The CLI `--pause-window HH:MM-HH:MM` flag parses the
  clock form and produces a daily pause window).
- `daemon.json` (`limniumd`): top-level `limits` object with the same
  fields. Applied to the vault's provider router at daemon startup and
  live when updated via IPC.
- `providers.json` (routed provider transfers):
  top-level `limits` object; `ProviderRouter::from_config` builds a
  shared limiter used by `write_object` (upload) and `fetch`
  (download).

### Policy mapping

`limnium policy apply` maps `policy.bandwidth` onto `daemon.json`
`limits`: global `upload_kbps` / `download_kbps` become `upload_bps` /
`download_bps` (×1000), `bandwidth.burst_bytes` maps verbatim to
`burst_bytes` (bytes; an existing `daemon.json` value is preserved when
the policy leaves it unset), and every `bandwidth.windows` entry becomes
a limit window — UTC day scope from `days`, start/end minutes, and
per-window `upload_kbps` / `download_kbps` → `upload_bps` /
`download_bps` (×1000). A policy window with no rates is a pause window;
a `daily` or all-seven-day window maps to the day-unscoped form so the
written `daemon.json` keeps the legacy shape. Legacy migration copies
`daemon.json` `limits.burst_bytes` into `bandwidth.burst_bytes` (a `0`
value is ignored with a warning). See
[`policy.md`](policy.md#bandwidth-windows).

### IPC

`Request::ScheduleSet` carries an optional `limits` field (serde
defaulted; omitted leaves the daemon's current limits untouched). The
reply is the full updated config including `limits`. Invalid limits
(zero rate, malformed windows) are refused with an error and do not
change the saved config.

### Where limits apply

| Path | Upload | Download |
|---|---|---|
| `limnium serve` | request bodies (chunked requests after read) | response bodies (all routes, including WebDAV GET) |
| `limnium agent` (`HttpClient`) | request body chunks | response body chunks |
| Provider router (`Vault::set_rate_limits` / `providers.json`) | `write_object` | routed `fetch` |
| `limniumd` | `daemon.json` `limits` applied to provider transfers | same |
| Local `restore`/`cat` | not throttled | not throttled |

## NAS / SMB / WebDAV target pairing

Evaluated setups and their status:

| Setup | Status | Notes |
|---|---|---|
| WebDAV **read bridge** (`serve --webdav`) | **Supported + tested** | Read-only snapshot/version browsing, ranges, Finder/curl; refused writes. |
| WebDAV **provider target** (`provider add --webdav-url`, #105) | **Supported + tested** | Opt-in client push target: Basic auth from env/file refs (redacted), `PUT`/ranged `GET`/`HEAD`/`DELETE`, `PROPFIND` listing with `HEAD` probe fallback, `MKCOL` bootstrap, retries; see [`providers.md`](providers.md#webdav-provider-105). |
| Remote agent → `limnium serve` over HTTP/HTTPS | **Supported + tested** | The existing append-only serve protocol (`/slabs`, `/manifests`, `/catalog`, `/locate`) is the writable target; agents push idempotently. In-process TLS (`--tls-cert`/`--tls-key`) or a TLS-terminating reverse proxy / Tailscale covers transport; clients verify `https://` certificates against the OS trust store. |
| NAS/local share mounted as a filesystem | **Supported via OS mount** | Put the vault directory on the mounted share; slab/snapshot files are ordinary immutable files and `file:` locators read them. Advisory single-writer locking (`limnium.lock` / `vault.lock`) depends on the share honoring POSIX/Windows advisory locks; SMB/NFS lock semantics vary, so run one writer (daemon) per share and avoid concurrent writers across hosts. Not covered by an automated SMB/NFS test harness in this repo. |
| SMB provider transport | **Supported + tested** | Pure-Rust SMB2/3 client over the `smb2` crate (named-account NTLM, signed sessions by default, optional SMB3 encryption, no C/FFI, no subprocess `smbclient`, no OS mount, MSRV 1.85); see [`providers.md`](providers.md#smb-provider-wave-19). |
| SFTP/SSH target | **Supported + tested** | Shipped pure-Rust SSH-2 + SFTP v3 provider client (no subprocess `ssh`/`sftp` shim, no C/asm, MSRV 1.85); see [`providers.md`](providers.md#sftp-provider-105). |
| macOS File Provider native extension | **Shipped (unsigned validation)** | Embedded read-only `NSFileProviderReplicatedExtension` appex (#161), compiled by `scripts/package-macos-app.sh`, validated by `release-preflight.sh` and `Limnium --self-test`; app-side `NSFileProviderDomain` registration ships via Settings → Finder integration (`Contents/Frameworks/LimniumFileProviderDomain.dylib`); see the File Provider section above. Signed/notarized Finder verification remains the owner-secret-gated follow-up. |

## Tests

- `limnium-core` unit tests (`ratelimit.rs`, `webdav.rs`): pause window
  parse/wrap, day-scoped weekday attribution (including wrap windows
  spanning midnight into the next day), legacy window JSON
  compatibility, per-window rate override throttling, pause precedence,
  token-bucket reservation queues, concurrent stream fairness,
  simulated-clock throttle/pause timing (no real sleeps), path
  decoding/traversal rejection, href encoding, range parsing, PROPFIND
  property parsing, HTTP/ISO date formatting.
- `limnium-core/tests/webdav_provider.rs` and
  `limnium-cli/tests/webdav_provider.rs` (#105): the WebDAV *provider
  client* against the local mock server — Basic-auth credential refs +
  redaction, `PUT`/ranged `GET`/`HEAD`/`DELETE`/`PROPFIND`/`MKCOL`,
  retries, bootstrap/test/layout validation, cloud sync cost preview +
  resume + HEAD fallback, placement/routing/restore, CLI setup and
  daemon IPC + scheduled daemon sync.
- `limnium-cli/tests/webdav.rs` (local HTTP/WebDAV integration):
  `OPTIONS`, `PROPFIND` depth 0/1 and `infinity` refusal, `GET`/`HEAD`
  full + ranged + suffix + `416`, auth (bearer, basic, anonymous
  loopback, non-loopback refusal, `/dav` disabled without `--webdav`),
  read-only refusal for every mutating method with a vault-unchanged
  assertion, snapshot/latest/versions path mapping, traversal
  rejection, and measured download/upload/agent throttling (short,
  deterministic lower-bound assertions).
- `limnium-core/tests/provider_routing.rs`: `providers.json` `limits`
  load + measured provider upload throttle.
- `limnium-cli/tests/cli.rs`: daemon `ScheduleSet` limits round-trip
  over IPC, persistence to `daemon.json`, invalid-limit rejection and
  the CLI `schedule --upload-bps …` twin.
