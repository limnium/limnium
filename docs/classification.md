# Sensitive-data classification (DSPM, #299)

`limnium classify` is an opt-in, fully on-device data-security posture
layer over vault snapshots, live source directories, and the indexed
OCR/PDF extracted text. It finds PII, financial, health, credential,
and key material, stores a **redacted, encrypted** inventory, and feeds
the declarative policy engine so redaction/blocking decisions apply
consistently across search, display, share/portal downloads, exports,
agent operations, and MCP tools.

Nothing in this feature touches the network, spawns a subprocess, or
emits telemetry. The engine is deterministic: identical inputs and a
fixed `--now-ms` produce an identical inventory and an identical
report.

## Quick examples

```sh
# Scan the latest snapshot of every source into the sealed inventory.
# (Off by default: nothing is scanned until you run this.)
limnium classify scan --json

# Scan specific snapshots and/or live directories, bounded by budgets.
limnium classify scan --seq 12 --source ~/Documents \
    --path ~/work/project --max-file-bytes 4MiB --budget 128MiB

# Index state: fresh | stale | missing | unreadable | incompatible.
limnium classify status --json

# Deterministic, reproducible report (redacted; no secret values).
limnium classify report --json
limnium classify report --out report.json

# Deterministic redaction of text (stdin, --text, or --file).
printf 'contact alice@example.com\n' | limnium classify redact
limnium classify redact --text 'card 4111 1111 1111 1111'

# Search hits filtered by classification tags recorded in the index
limnium find invoice --classification financial --json
limnium find recipients --classification pii
limnium find any --classification credential,secret_key --content --json
```

## Detectors

Built-in detectors (all on-device, pure Rust):

| Rule | Category | What matches | Confidence |
|---|---|---|---|
| `email` | `pii` | `local@domain.tld` addresses | 0.90 |
| `phone` | `pii` | international `+CC …` (10–15 digits) and `(NNN) NNN-NNNN` / `NNN-NNN-NNNN` | 0.75 |
| `ssn` | `pii` | `NNN-NN-NNNN` with invalid area/group/serial rejected | 0.90 |
| `passport` | `pii` | passport-number shaped tokens with a `passport` label | 0.80 |
| `credit_card` | `financial` | 13–19 digit runs that pass the Luhn checksum (repeated-digit runs rejected) | 0.95 |
| `iban` | `financial` | country + check digits + BBAN verified by mod-97 = 1 | 0.95 |
| `api_key` | `credential` | prefixed keys (AWS `AKIA`/`ASIA`, GitHub `ghp_`/`github_pat_`, Slack `xox*`, Stripe `sk_live_`/`rk_live_`, Google `AIza`, `sk-`/`sk-ant-`) and long `Bearer` tokens | 0.85–0.95 |
| `jwt` | `credential` | three-part `eyJ…` JWT tokens | 0.95 |
| `private_key` | `secret_key` | PEM/PGP `-----BEGIN … PRIVATE KEY-----` blocks | 0.99 |
| `password` | `credential` | `password|passwd|pwd|passphrase|secret = value` assignments and DSN `://user:pass@` credentials (placeholders such as `required`, `env:…`, `${…}`, `***` are ignored) | 0.80–0.85 |
| `health_record` | `health` | `MRN`/`NPI`/patient/medical-record identifiers and `Patient:`, `Diagnosis:`, `Prescription:`, `Medication:`, `Allergies:`, `Blood type:` key/value pairs | 0.75–0.85 |
| `entropy` | `secret_key` | Shannon-entropy gate over 20+ char tokens: 3.0+ bits with secret context (`key`, `token`, `secret`, `password`, `auth`, `credential`, `api`, `bearer`, `private`) or 4.5+ bits, 32+ chars, mixed case/digits without context. Hex checksums, UUIDs, URLs, and `sha256:` digests are rejected | 0.70 |

**False-positive controls** (pinned in tests): Luhn and mod-97
validation for cards/IBANs; SSN area/group/serial validation; phone
numbers require formatting or `+`; passport/health rules require a
label; placeholder passwords are ignored; UUIDs, URL paths, and
hex digests are not treated as high-entropy secrets.

### User-defined rules (`<vault>/classify.json`)

```json
{
  "custom_rules": [
    {
      "name": "employee_id",
      "category": "pii",
      "pattern": "\\bEMP-[0-9]{5}\\b",
      "confidence": 0.9
    }
  ],
  "dictionary": [
    {
      "name": "project_codename",
      "category": "custom",
      "words": ["bluefin", "kestrel"],
      "confidence": 0.95
    }
  ],
  "stale_after_days": 180
}
```

`custom_rules` are case-insensitive regular expressions (capture group 1
is the redacted span when present; otherwise the whole match). Rule
names are restricted to `[A-Za-z0-9._-]`, must be unique, and appear as
`custom:<name>` in findings. `dictionary` words match case-insensitively
at word boundaries. Invalid regexes are rejected with a clear error; the
file is read on every scan/report and `classify redact`.

## The encrypted inventory

`limnium classify scan` writes `<vault>/classification/index.lmc`:

* A JSON envelope `{format: "limnium-sealed-classification", version,
  aead: "xchacha20-poly1305", nonce, ciphertext}`. The AEAD associated
  data is `limnium/classification/index/v1`.
* The plaintext is the inventory document: per-path entries (source,
  relative path, origin snapshot/live, size, mode, mtime, content
  identity key) and findings (category, rule, count, confidence, keyed
  HMAC-SHA256 **fingerprint**). It contains **no matched values** — not
  even redacted samples (reports synthesize `[REDACTED:<rule>]` markers).
* The key is a random 32-byte device-local key at
  `<vault>/classification/key` (owner-only `0600` on Unix, written
  atomically). It is independent of vault encryption so classification
  works on unencrypted vaults too; losing it makes the index
  unreadable (re-run `classify scan` to rebuild).
* A missing key, wrong key, tampered ciphertext, or truncated envelope
  fails closed with an authentication error. `classify status` reports
  `unreadable`/`incompatible` instead of guessing.
* `--rebuild` discards the history/baseline and starts a new one.

Fingerprints are HMAC-SHA256 over a domain string, category, rule, and
the sorted unique matched values, keyed by the classification key. The
same secret produces the same fingerprint across scans (growth and
newly-exposed detection), while an attacker holding only the index
cannot dictionary-attack the values.

## Reports

`limnium classify report` is derived only from the sealed index, the
classification policy, and `classify.json` (no wall clock): two runs
over the same index produce byte-identical JSON.

* **Inventory** — one row per `(path, category, rule)` with count,
  confidence, redacted sample, size, mode, mtime, stale and
  over-permissioned flags.
* **By path** — aggregate categories/rules and volume per path.
* **Growth** — delta findings and per-category deltas versus the
  previous scan summary (`history` keeps summaries over time, bounded
  to 200).
* **Newly exposed** — `(source, path, category, rule, fingerprint)`
  findings absent from the previous scan (empty on the first scan; it
  is the baseline).
* **Unexpected** — findings whose path matches
  `classification.unexpected_paths` from `policy.json`.
* **Stale** — sensitive files older than `stale_after_days` (measured
  against the scan generation time so the report stays reproducible).
* **Over-permissioned** — sensitive files with group/other read/write
  bits (`mode & 0044 != 0`).

`--source` (prefix or glob), `--seq` (exact snapshots; the default is
the latest snapshot per source), and `--path DIR` (live directory,
symlinks never followed) select what is scanned. The index and live
roots are recorded for freshness: `classify status` reports `stale`
when a source has a newer snapshot than the last scan.

## Policy integration

Add a `classification` section to `<vault>/policy.json` (see
[`docs/policy.md`](policy.md) and `limnium policy explain`):

```json
{
  "version": 1,
  "classification": {
    "enabled": true,
    "categories": ["pii", "financial", "credential", "secret_key"],
    "search": "redact",
    "display": "redact",
    "export": "block",
    "share": "block",
    "agent": "redact",
    "mcp": "redact",
    "unexpected_paths": ["public/**", "uploads/**"],
    "stale_after_days": 180,
    "alert_on_exfiltration": true
  }
}
```

* `categories` scopes which categories/rules count as sensitive
  (empty = all). Category names (`pii`, `financial`, `health`,
  `credential`, `secret_key`, `custom`) and rule names (`email`,
  `credit_card`, `api_key`, …) are accepted.
* Every surface takes `allow`, `redact`, or `block`:
  * `search` — `limnium find` (and the portal/MCP search backed by it):
    `redact` replaces sensitive spans in snippets with
    `[REDACTED:<rule>]`; `block` drops hits whose path is classified in
    scope. `find --classification` always filters by tags from the
    index and requires a scan.
  * `display` — report/display surfaces never print values; `redact`
    keeps reports redacted, `block` refuses value-bearing display
    helpers (CLI redaction still yields redacted text).
  * `share` — browser portal and scoped share-token downloads
    (`/ui/api/file`, `/ui/api/download`, `/ui/api/text`, `/ui/api/search`):
    `redact` returns redacted text (binary files with findings are
    refused), `block` returns `403 Forbidden`.
  * `export` — air-gap exports are a raw vault copy and cannot be
    redacted safely, so `redact` behaves like `block`: the export is
    refused with a `policy refused` error when the inventory has
    matching findings.
  * `agent` / `mcp` — MCP `read_text` / `search` and agent workspace
    reads redact or refuse classified content (governed agent
    operations, #296).
* `unexpected_paths` patterns (prefix or glob) raise an alert and mark
  report rows when sensitive data appears there.
* **Alerts** land in the vault alert center (`alerts.json`) and flow
  through the existing `limnium notify` webhooks:
  * `sensitive_data` — scan found sensitive data in an unexpected path.
  * `data_exfiltration` — a share/portal/export/MCP block refused
    classified data. Alert details never include matched values.
* **Compliance**: `limnium compliance report` includes
  `evidence.classification` (policy enabled, index state/freshness,
  findings, unexpected paths, newly exposed count, DLP alerts) and a
  `classification.inventory` control (pass when fresh/disabled, warn
  when the policy is enabled without a current scan).

### Privacy guarantees

* No matched secret value is ever written to stdout, stderr, JSON
  output, reports, the sealed index, the plaintext index fields, audit
  logs, or alerts. Tests read every vault file and every command output
  to verify this.
* Redaction is deterministic and idempotent: the same input and config
  always yield the same `[REDACTED:<rule>]` markers.
* The classification index is a local derived cache; it is never
  uploaded. The air-gap export DLP gate reads it locally and refuses
  the export when the policy requires. Remove the `classification/`
  directory to delete the inventory; re-run `classify scan` to rebuild.
