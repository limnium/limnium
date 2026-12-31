# Verifiable storage and engine 0.4 surface (#201)

Limnium consumes the LimniFS 0.4 engine (`limnifs-core/-write/-format`
`0.4.x`). This page tracks what is surfaced today, what is opt-in, and
what waits on engine work.

| Capability | Limnium status | Engine door |
|---|---|---|
| Selective disclosure: `limnium prove` / `limnium prove-verify` (membership + `size<=N` / `hash-prefix=<hex>` predicates) | **surfaced** (direct CLI, JSON + text) | `limnifs_core::prove` (already serializable) |
| Storage timestamp anchors: `limnium storage-anchor` / `limnium storage-anchor-verify` (OTS-compatible pending proofs + Bitcoin block-header verification) | **surfaced** (distinct from the catalog `anchor`; JSON + `.ots`) | `limnifs_core::anchor` |
| Profiles (`--profile max-speed\|balanced\|competitive\|web\|embedded\|max-ratio-fast\|balanced-solid\|max-ratio-seekable\|archive\|max-ratio-blocks\|max-ratio\|max-ratio-ultra\|max-read\|max-write\|max-write-rw\|max-read-rw\|balanced-rw`) | pass-through on `backup`; tier defaults: `balanced` active / `archive` cold (#273) | `limnifs-write` |
| PoR challenge/respond/verify (`por challenge|respond|verify`) | pending engine serde/JSON contracts | limnifs#591 |
| `verify --deep --repair` (self-healing EC repair) | **surfaced** (scrub `full`/`sample` route through the engine; JSON `deep` report follows `deep-repair-v1.schema.json`) | `limnifs_core::deep_repair` (0.4.7+) |
| `erase --drops <ids>` (per-drop key destruction) | pending engine `erase_drops` API | limnifs#593 |
| Network-first reads via remote locators in `sync` | **surfaced** (engine `Locator` over Limnium providers + credential-aware engine `S3Locator` with SigV4 for `s3://`, failover, prefetch, disk cache, budgets; JSON + logs + alerts) | `limnifs_core::fetch::Locator`, `S3Locator`, `open_manifest_only_store_with_locator_and_cache` |
| Signature verification / signing-mldsa | **surfaced behind opt-in** (never default): `limnium backup --ml-dsa` or `vault.toml` `signing.mldsa = true` with an ML-DSA-65 signing key (`key generate-signing --ml-dsa`); Ed25519 manifests still verify; `keys/signers.json` pins both schemes | `signing-mldsa` feature (enabled for the opt-in path) |
| Post-quantum key envelopes | **surfaced**: `limnium key generate --pq` (hybrid `MLKEM768-X25519` identity), `limnium key add --recipient <hybrid>` (mixed v3 readers), `limnium key rotate --pq` (v2 hybrid `vault.key`, old readers fail with a version error); defaults stay v1 X25519 | `key-wrap-pq` feature (enabled for the opt-in path) |

## Selective disclosure

```sh
# Membership proof for one file (bound to the snapshot manifest root)
limnium prove 1 docs/report.pdf --out report-proof.json

# Predicate proof: prove size <= 10 MiB, or a content hash prefix
limnium prove 1 docs/report.pdf --predicate 'size<=10485760' --out report-size.json
limnium prove 1 docs/report.pdf --predicate 'hash-prefix=ab12cd34' --out report-hash.json

# Verify against the expected manifest root (default: the proof's declared root)
limnium prove-verify report-proof.json --root <64-hex-or-b3-root> --json
```

A proof discloses only the path, the requested statement, and the
BLAKE3 inclusion path chunks needed to recompute the manifest Merkle
root — never the file content or other entries. For slice-backed files
the engine commits per-drop IDs rather than a whole-file digest; supply
`--content-hash <hex>` when using hash predicates on them.
A predicate that does not hold is refused at generation time (the
prover never emits a proof that would fail verification).

## Storage anchors (OpenTimestamps-compatible)

```sh
# Build a pending anchor proof for the latest (or --seq N) manifest root
limnium storage-anchor --seq 1 --calendar https://a.pool.opentimestamps.org \
  --out anchor.json --ots-out anchor.ots

# Verify: JSON or .ots; optional expected root and Bitcoin block header
limnium storage-anchor-verify anchor.json --json
limnium storage-anchor-verify anchor.ots --root <root> --header <160-hex> --json
```

Verification statuses: `pending` (calendar attestation only),
`path_verified` (ops path reaches the commitment, no block header
supplied), `verified` (ops path reaches the supplied/embedded block
header merkle root, reporting block height and block time). A digest
mismatch, conflicting headers, or a merkle-root mismatch fails
verification with a non-zero exit. The engine verifies proof structure
and header binding; it does not perform proof-of-work validation
against a chain — treat the Bitcoin header as the trust anchor you
supplied.

## Network-first reads (remote locators)

`limnium sync` reads a snapshot whose slabs have no local sidecar (a
manifest-only peer: manifests + vault index, slab copies on providers)
through the engine's manifest-only store
(`open_manifest_only_store_with_locator_and_cache`, engine 0.4.8/0.4.9).
Limnium's provider transports are plugged into the engine's `Locator`
extension point rather than a second fetch path:

- `limnium-core::remote_read::ProviderLocator` serves the
  `provider:<id>/<name>` replica locators by delegating range reads to
  the configured provider backend (S3-compatible range GETs, WebDAV,
  HTTP range, and every other range-readable provider transport) and
  keeps the provider usage/egress ledger current;
- it is registered in a `MultiLocator` alongside the engine's
  `HttpLocator`, so `http://` / `https://` slab locators get HTTP/1.1
  keep-alive and TLS session resumption, and a credential-aware engine
  `S3Locator` for `s3://` slab locators (#281). `s3://` reads are signed
  with AWS SigV4 when standard environment credentials
  (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional
  `AWS_SESSION_TOKEN`, region `AWS_REGION` / `AWS_DEFAULT_REGION`,
  optional endpoint `AWS_ENDPOINT_URL_S3` / `AWS_ENDPOINT_URL`) or a
  credentials file (`[remote] s3_credentials_file` / `s3_profile`, or
  `AWS_SHARED_CREDENTIALS_FILE` / `AWS_PROFILE`) are configured; without
  credentials the unsigned public-bucket/anonymous path is unchanged.
  `[remote] s3_region` / `s3_endpoint` and the `sync` flags
  `--s3-region`, `--s3-endpoint`, `--s3-credentials-file`,
  `--s3-credentials-profile` override region/endpoint/credential-file
  references (no secret flags; secrets never appear in `vault.toml`,
  logs, JSON or errors). Signing failures and missing credentials on a
  private bucket surface through the same `RemoteErrorClass` classes
  and report fields (`s3_region`, `s3_endpoint`, `s3_signed`);
- the snapshot's thin manifest is spliced with a dense slab index
  carrying the vault index's locators (local `file:` sidecars first,
  then the provider mirrors in recorded order). Existing local sidecars
  win; otherwise the mirrors are ordered failover targets.

```sh
# Rehearsal peer: slabs uploaded to two mirrors, local sidecars removed
limnium provider place --providers primary,mirror
limnium sync --from 1 --to 2 /Volumes/Restore --json \
  --cache-dir ~/.cache/limnium/remote --cache-max-bytes 64MiB \
  --remote-prefetch-frames 2 --max-attempts-per-locator 2 \
  --max-fetch-bytes 64MiB --max-total-bytes 1GiB
```

The read-side controls come from `vault.toml` `[remote]` (defaults
shown); the `sync` flags above override them for one invocation:

```toml
[remote]
cache_dir = "hydration/remote"     # relative to the vault; "" disables
cache_max_bytes = 67108864         # 64 MiB, Limnium's hydration cache policy
remote_prefetch_frames = 0         # bounded readahead after each file read
max_attempts_per_locator = 2       # retry a transient failure once, then fail over
max_fetch_bytes = 67108864         # per-request ceiling
max_total_bytes = 1073741824       # lifetime budget for one reader
s3_region = ""                     # s3:// SigV4 region; "" = AWS_REGION / AWS_DEFAULT_REGION
s3_endpoint = ""                   # s3:// endpoint; "" = AWS_ENDPOINT_URL_S3 / AWS_ENDPOINT_URL / AWS us-east-1
s3_credentials_file = ""           # AWS-style INI credentials file (path only); "" = AWS env only
s3_profile = ""                    # profile in that file; "" = AWS_PROFILE / default
```

The persistent disk cache is opt-in by directory (enabled by default
under `<vault>/hydration/remote`, owner-only `0700`), bounded by
`cache_max_bytes`, content-addressed by slab identity + range, and
checksummed by the engine (`BLAKE3`). Cache hits cost zero fetch budget
and make zero provider requests — repeat reads of the same snapshot
serve entirely from disk. `--no-cache` disables the cache for a run.

### Failover, budgets and `RemoteErrorClass`

Per-slab reads are ordered failover targets with bounded retry, the
engine's contract surfaced directly to operators:

| Class | Behaviour |
|---|---|
| `unavailable` | transient failure (I/O, HTTP 408/429/5xx, truncated body): retried on the same locator up to `max_attempts_per_locator`, then the next mirror is tried |
| `not_found` | not on this mirror: advance to the next mirror immediately |
| `budget_exhausted` | a per-fetch or lifetime budget refusal; returned immediately, never routed around (checked before any transport call) |
| `corrupt` | invalid response/data (e.g. HTTP 403); returned immediately, never masked |
| `unsupported` | malformed URI or a scheme no locator serves (no supported remote locator); returned immediately |

After a mirror serves one read, that slab's reader stays on it (sticky
preferred locator), so a dead primary is not re-hit on every page. The
`--json` output of `sync` includes a `remote` object recording the
effective controls, every `locator_attempts` entry (`locator`, `class`
= `ok` or a `RemoteErrorClass` name, `ok`, `bytes`, `error`),
`locator_classes` counts, `failover`, `bytes_fetched`, and
`final_error_class`. Failures also print class-tagged log lines to
stderr (`limnium: remote read: ... [unavailable] ...`) and record a
`remote_read_failure` alert (details carry `class`, `error_class`,
`failover`, `snapshot`, `failed_locators`) visible in
`limnium alerts list`. A failed `sync --json` returns `ok: false`,
`error_class`, and the `remote` report.

Encrypted (sealed) vaults keep the sealed-aware local slab source —
the engine's manifest-only store does not open vault-sealed drops. The
retrieval-tier ceiling is still enforced: locators above the ceiling
are dropped, and a slab left with no allowed locator fails closed with
`TierCeiling`.
## Deep verify and repair (`verify --deep [--repair]`)

`limnium verify --deep --repair` — and every `--scrub full` /
`--scrub sample` run, with or without `--repair` — delegates slab
classification, drop verification and `.ec` parity repair to
`limnifs_core::deep_repair::deep_verify_and_repair`:

```sh
limnium verify --deep --json                    # read-only: issues are "planned"
limnium verify --deep --repair --json           # repair from .ec parity
limnium verify --deep --sample 8 --seed 42 --json  # deterministic sampled pass
limnium verify --scrub full --json              # same engine path
```

The JSON output keeps Limnium's report fields (scrub mode, tier-aware
retrieval gate projection, journal/coverage updates, the mapped
`repaired` report) and adds the engine report under `deep`. That
object follows the published `deep-repair-v1.schema.json` contract
(version 1, `mode` `full`|`sampled`, `sample_seed`/`sample_count`,
`read_only`, `slabs_total`/`slabs_ok`, `drops_verified`,
`frames_verified`, `slabs_repaired`/`slabs_unrepairable`, and
`issues` with `ordinal`, `slab_hash`, `problem`
(`missing`|`truncated`|`corrupt`|`drop_corrupt`), `status`
(`planned`|`repaired`|`unrepairable`), `reconstructed`,
`failed_drops` and `detail`).

- `parity::RepairReport` is the product-facing mapping of the engine
  `DeepRepairReport` (`sidecars`, `repaired`, `shards_reconstructed`,
  `healthy`, `failed`); Limnium no longer classifies slabs or
  orchestrates parity rebuilds itself.
- Limnium keeps the verify-coverage journal (`verified.json`), the
  coverage ledger (`coverage.json`) and the tier-aware retrieval cost
  gate (`--max-retrieval-gb`, `--dry-run`, `--max-retrieval-tier`):
  the plan is computed by Limnium, then verification/repair runs in
  the engine.
- The engine orchestrator is local-`file:`-only and does not open
  sealed (encrypted) drops; encrypted vaults and remote-only slabs
  fall back to the locator-backed per-drop verification with the same
  journal and cost gate. `--scrub hashes` and `--dry-run` do not call
  the engine.

## Tests

- `limnium-core/tests/remote_locator.rs`: provider `Locator` adapter
  routing + error classification, dense synthetic manifest locators,
  failover across two mirrors with bounded retry, repeat reads served
  from the disk cache with zero provider calls, lifetime/per-fetch
  budget refusal (`budget_exhausted`), and unsupported-scheme
  classification.
- `limnium-core/tests/s3_locator_auth.rs`: in-process mock S3 that
  validates the `AWS4-HMAC-SHA256` signature (canonical request and
  signing key recomputed independently): signed range GETs with env
  credentials plus disk cache and fetch-budget refusal, STS session
  token header, wrong-secret rejection with class `corrupt` and no
  secret leakage, failover from a missing-bucket `s3://` replica to a
  signed replica, public-bucket anonymous path unchanged, helpful
  missing-credential error, credentials-file/profile and
  `AWS_SHARED_CREDENTIALS_FILE`/`AWS_PROFILE` indirection,
  region/endpoint env and config precedence, and partial-credential
  configuration errors.
- `limnium-cli/tests/remote_sync_cli.rs`: end-to-end `sync --json`
  against two WebDAV mirror mocks (one failing primary): failover
  attempts/classes in JSON, class-tagged stderr logs, alert-center
  record, cache-hit run with zero provider requests, budget refusal,
  `[remote]` config defaults, CLI flag overrides, and `--no-cache`.
- `limnium-cli/tests/s3_remote_cli.rs`: `sync --json` against a
  SigV4-validating mock S3: signed reads with env credentials and
  session tokens, `remote.s3_signed`/`s3_region`/`s3_endpoint` and
  `locator_attempts` classes, cache hits with zero mock requests,
  budget refusal and alert, `s3://` failover, credentials-file config
  and `--s3-*` flag overrides without env secrets, missing-credential
  error, public anonymous path, and no secrets in stdout/stderr/JSON.
- `limnium-cli/tests/engine_surface_cli.rs`: membership and predicate
  proofs for inline and slice-backed files, predicate refusal, tamper
  detection, wrong-root failure, `.ots` and JSON anchor round-trips,
  Bitcoin header verification (embedded and `--header`), header conflict
  refusal, and human output.
- `limnium-core/tests/deep_verify.rs`: healthy vault clean; corrupt
  slab detected read-only then repaired byte-identically; unrepairable
  damage reported without touching the slab; deterministic sampled
  mode; the JSON `deep` report validates against the published
  `deep-repair-v1.schema.json`.
- `limnium-cli/tests/scrub.rs`: `verify --deep [--repair] [--sample]`
  JSON and human output.
- Engine work tracked in limnifs/limnifs#591–#596 (serde/JSON
  contracts, deep verify/repair, `erase_drops`, locator extension,
  hardware-key custody, EROFS verifier); remote transport upgrades in
  limnifs#611, #612 and #617 (keep-alive/TLS resumption, prefetch,
  failover, persistent disk cache).
