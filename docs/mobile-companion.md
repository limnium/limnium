# Mobile companion

The Limnium mobile companion is a mobile-first, installable Progressive
Web App served by `limnium serve --companion` at `/companion`, backed by
a security-first scoped-token API. A native iOS/Android shell can wrap
the same PWA/API using the platform Keychain/Keystore for the token.

## Pairing

```sh
limnium serve token add --label phone --snapshot 1 --path-prefix docs \
  --expires-in-hours 24 --approve
limnium companion pair --label phone --url https://vault.example:7878 \
  --snapshot 1 --path-prefix docs --approve
```

`companion pair` creates a scoped, expiring share token in
`serve.json` (stored only as SHA-256) and prints a `limnium://pair?...`
URI once. Encode that URI as a QR code (any QR tool) for the device, or
paste it into the companion unlock screen. The server never stores or
logs the raw token.

Open `https://vault.example:7878/companion` on the phone, paste the
pairing link, and unlock. The app keeps the token in memory only — no
`localStorage`, `sessionStorage`, or cookies — so closing/reloading the
tab requires re-scanning/re-pasting. When the platform exposes a
WebAuthn platform authenticator (Face ID/Touch ID/Android biometrics),
the app performs a local `navigator.credentials.get` check before
unlocking.

## Capabilities

- **Snapshots** — list snapshots visible to the token's scope and browse
  folders via the existing read-only portal API (`/ui/api/*`).
- **Search** — `limnium find` semantics across snapshots.
- **Share / restore-to-device** — download a file (or folder archive)
  and hand it to the OS share sheet (`navigator.share` with files) or a
  normal download.
- **Alert center** — `GET /companion/api/alerts` lists alert-center
  records (redacted messages) with acknowledged state;
  `POST /companion/api/alerts/ack` with `{"ts_ms": ...}` acknowledges.
- **Approvals** — agent/MCP actions queued for human approval:
  - `POST /companion/api/approvals/{id}/decision` with
    `{"decision":"approve"|"deny","comment":"..."}`; requires a token
    with the `approve` capability (`serve token add --approve` or the
    unscoped legacy host token).
  - `GET /companion/api/approvals` lists requests; if a request carries
    a snapshot or path restriction, it is only visible/decidable when
    the token scope allows it (`403 forbidden` otherwise).
  - `GET /companion/api/capabilities` reports `approve`, `scoped`,
    `snapshots`, `path_prefix`, and the token label (never the secret).
  - Decisions append to `<vault>/companion-audit.jsonl`.

CLI equivalents: `limnium companion approvals request|list|decide` and
`limnium companion alerts list|ack`.

## Approvals workflow

```sh
limnium companion approvals request --action restore \
  --summary "Restore docs/note.txt" --snapshot 1 --path docs --expires-in-minutes 30
limnium companion approvals list --status pending
limnium companion approvals decide apr-... --decision approve --approver cli:approver
```

A pending request expires automatically (`expired`); expired or
already-decided requests return `409 conflict` on further decisions.

## Security

- Same bearer/Basic auth, scoped share-token semantics, snapshot/path
  filters, expiry, and revocation as `limnium serve` (`serve token
  revoke --label phone`).
- Tokens are generated from the OS CSPRNG and persisted only as
  SHA-256 hashes.
- `approve` is an explicit per-token capability; read-only tokens
  cannot approve.
- The companion API is disabled unless `limnium serve --companion` (or
  `"companion": true` in `serve.json`) is enabled; assets carry a strict
  CSP (`default-src 'none'; connect-src 'self'`), `no-store`, `nosniff`,
  and `X-Frame-Options: DENY`.
- No secrets are stored in the PWA; alert text is already redacted by
  the alert sanitizer and approval decisions are audited.
