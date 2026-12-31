# Providers — bring your own bucket (#20, #24)

Provider endpoint credentials and transport trust boundaries are
covered in the threat model
([`docs/security/threat-model.md`](security/threat-model.md#6-provider-credentials-and-remote-endpoints));
Limnium stores no cloud credentials itself.

For guided Time-Capsule-class targets (a mounted local volume or a
`limnium serve` endpoint paired once with credential references only),
see `limnium target add/list/test/remove` and the parity checklist in
[`docs/time-machine.md`](time-machine.md).

Existing Time Machine backups on a mounted Time Capsule-class volume, a
`Backups.backupdb` directory, a `*.backup` directory, or an HFS+
`*.sparsebundle`/`*.backupbundle` image can be attached read-only with
`limnium import time-machine --repo <path> --attach` (no provider
credentials and no storage cost) and copied into the vault with
`--into-vault`; see phase 3 of [`docs/migration.md`](migration.md#phase-3-time-machine-backups)
and the checklist in [`docs/time-machine.md`](time-machine.md).

The engine is open source (Apache-2.0/MIT), you pay only your storage
bill, and the format outlives any provider. This guide publishes what
that bill is *before* you upload a byte, and how to move between
providers without re-uploading anything.

All numbers come from the 2026 list-price table in
[`limnium-core/src/cost.rs`](../limnium-core/src/cost.rs)
(`PriceBook::default_2026`). Override any row per vault in
`<vault>/cost.json`.

## The 2026 price table

Sizes are decimal (1 TB = 10^12 bytes), matching provider billing.
Request fees use the AWS S3 list convention: $0.005 per 1,000 PUTs
($5 per million).

| Provider | id | $/TB-month | Egress | Retrieval | Minimums | Restore time |
|---|---|---:|---|---|---|---|
| Backblaze B2 | `b2` | 6.00 | free ≤ 3× stored/mo, then $10/TB | — | none | instant |
| Wasabi | `wasabi` | 7.99 | $0 | — | **1 TB**, **90-day** | instant |
| Cloudflare R2 | `r2` | 15.00 (→ **18.50 in 2027**) | $0 | — | none | instant |
| AWS S3 Glacier Instant Retrieval | `glacier-instant` | 4.10 | $92/TB | $10/TB | **90-day** | instant |
| AWS S3 Glacier Flexible Retrieval | `glacier-flexible` | 3.69 | $92/TB | $10/TB | **90-day** | minutes–hours |
| AWS S3 Glacier Deep Archive | `glacier-deep` | 1.01 | $92/TB | $20/TB | **180-day** | 12–48 h |
| Google Cloud Storage Standard | `gcs-standard` | 20.00 | $120/TB | — | none | instant |
| Google Cloud Storage Nearline | `gcs-nearline` | 10.00 | $120/TB | $10/TB | **90-day** | instant |
| Google Cloud Storage Coldline | `gcs-coldline` | 4.00 | $120/TB | $10/TB | **90-day** | instant |
| Google Cloud Storage Archive | `gcs-archive` | 1.21 | $120/TB | $50/TB | **365-day** | instant (no restore job) |
| Azure Blob Storage Hot | `azure-hot` | 18.40 | $87/TB | — | none | instant |
| Azure Blob Storage Cool | `azure-cool` | 10.00 | $87/TB | $10/TB | **30-day** | instant |
| Azure Blob Storage Archive | `azure-archive` | 0.99 | $87/TB | $10/TB | **180-day** | hours (rehydrate) |
| Local disk | `local` | 0.00 | $0 | — | none | local |

Notes and assumptions:

- **Request fees**: one PUT per slab object. The table applies a
  conservative $5 per million PUT-class rate (R2's row carries its 1M
  free Class A operations/month and $4.50/million list rate). Our
  design packs drops into slabs and inlines small files into metadata,
  so object count tracks **slabs**, not files.
- **Egress** is the fee for downloading bytes back. B2's free
  allowance is 3× stored bytes per month; R2 and Wasabi charge nothing
  for egress; Glacier classes charge $92/TB on top of retrieval fees.
- **Retrieval** is the Glacier-specific fee per TB restored.
- Object Lock (immutable snapshot manifests, #21) is available on B2
  and AWS S3; choose an S3-compatible provider with Object Lock when
  ransomware resistance is a requirement.
- Sovereign / self-hosted / EU options: MinIO, Ceph RGW, Garage, and
  Scaleway / OVH / Hetzner object storage — all S3-compatible, all
  data-residency controlling. Price them with `cost.json` overrides.

## The traps

1. **Wasabi minimums.** You are billed for at least 1 TB even if you
   store 500 GB, and every object has a 90-day minimum storage
   duration — early deletes are billed for the remaining days. With
   aggressive retention (#3), prune horizons must respect the billable
   horizon.
2. **R2's 2027 price rise.** R2 is $15/TB-month today and rises to
   $18.50/TB-month in 2027. It is still the zero-egress choice for
   restore-heavy workloads, but budget for the rise.
3. **Glacier is a trap for anything restored more than ~yearly.**
   Deep Archive storage is $1.01/TB-month, but a full restore costs
   $20/TB retrieval + $92/TB egress = **$112/TB** — more than a year
   of B2 storage on a single full restore. Glacier Instant/Flexible
   are $102/TB restored. Accept 12–48 h restores and the 180-day
   (90-day for Instant/Flexible) minimum on Deep Archive.
4. **Lifecycle transitions are billed per 1,000 objects.** Batch
   transitions; never transition slab-by-slab.
5. **Object count is a cost.** 1 TB at 1 MB objects is ≈ $5 per PUT
   pass; at 64 KB it is ≈ $80. Our 16–64 MB slab targets keep 1 TB
   under ~65k objects (≤ $0.33 per PUT pass). **Never shrink cloud
   slab targets below ~8 MB.**
6. **Never put manifests or the vault index on a retrieval-class
   tier.** A vault must open without a restore job — keep the index
   and latest manifests in the hot bucket (cost honesty law #11).

## Native Google Cloud Storage and Azure Blob transports (#206)

Two first-party object-store transports speak the providers' native APIs
instead of S3 interop. Both keep credentials out of `providers.json` as
credential references (`env:VAR`, `file:PATH`, or
`keychain:SERVICE/ACCOUNT`) and resolve them lazily at call time.

* **GCS JSON API** (`"gcs"`): service-account JWT (RS256, pure-Rust
  `rsa`) or external-account / workload-identity token exchange
  (`service_account_impersonation_url` supported), resumable uploads
  (`uploadType=resumable` with `308` resume), object holds
  (`temporaryHold` / `eventBasedHold`), bucket retention policies,
  soft-delete awareness (`softDeleted=true` listing and `/restore`),
  whole/ranged reads, list/stat/delete, and native storage classes
  (`STANDARD`, `NEARLINE`, `COLDLINE`, `ARCHIVE`).
* **Azure Blob REST** (`"azure"`): OAuth2 client credentials (Entra ID)
  or SAS, block blob staging (`Put Block` + `Put Block List`), legal
  holds (`comp=legalhold`), per-blob and container immutability policies
  (`comp=immutabilitypolicy`), archive-tier awareness (reads return an
  explicit archived error until `Set Blob Tier` rehydrates), whole/ranged
  reads, list/stat/delete, and access tiers (`Hot`, `Cool`, `Cold`,
  `Archive`).

```sh
# Google Cloud Storage (JSON API; fake-gcs-server endpoint or production)
limnium provider setup --id gcs-coldline \
  --gcs-bucket limnium-backups --gcs-prefix slabs/ \
  --gcs-storage-class COLDLINE --gcs-project my-project \
  --gcs-credentials-ref keychain:limnium/gcs-service-account \
  --create-bucket --write-probe --schedule

# Azure Blob Storage (OAuth2 client credentials; or --azure-auth sas)
limnium provider setup --id azure-cool \
  --azure-account mystorageaccount --azure-container limnium-backups \
  --azure-prefix slabs/ --azure-storage-class Cool \
  --azure-auth oauth2 --azure-tenant-id "$TENANT_ID" \
  --azure-client-id "$CLIENT_ID" \
  --azure-client-secret-ref keychain:limnium/azure-client-secret \
  --create-bucket --write-probe --schedule
```

For emulators pass `--gcs-endpoint` (fake-gcs-server) or `--azure-endpoint`
(Azurite, e.g. `http://127.0.0.1:10000/devstoreaccount1`). For workload
identity, `--gcs-credentials-ref` points at an `external_account` JSON
document and `--gcs-subject-token-ref` (optional) overrides its
`credential_source.file`. `limnium provider add/test/bootstrap/sync`
work unchanged for both transports, and the routed-read egress ledger
and provider usage counters price every read.

### Storage-class mapping per tier

Tier transitions map each logical tier to the target provider's native
storage class (overridable per tier in `policy.json`
`tiers.storage_class = { "hot": "...", "warm": "...", "cold": "..." }`;
invalid combinations are rejected at plan time):

| tier | S3-compatible | GCS | Azure Blob |
|---|---|---|---|
| `hot` | `STANDARD` | `STANDARD` | `Hot` |
| `warm` | `STANDARD_IA` | `NEARLINE` | `Cool` |
| `cold` | `GLACIER` / `GLACIER_IR` / `DEEP_ARCHIVE` | `COLDLINE` / `ARCHIVE` | `Archive` |

Transitions only move slabs colder (`hot → warm → cold`); `tier apply`
prints the resolved native class per target and a cold-tier restore-cost
warning (`≈ $X` retrieval + egress at the price-book rates), so a cold
copy is never mistaken for a free restore. Cold-tier rows in
`limnium providers` also list minimum-storage days and restore time:
GCS Archive is synchronous but bills `$50/TB` retrieval + `$120/TB`
egress (`$170/TB` full restore, 365-day minimum); Azure Archive bills
`$10/TB` retrieval + `$87/TB` egress (`$97/TB` full restore, 180-day
minimum) and requires a rehydration (`Set Blob Tier`, hours) before
reads.

## Recommended combos

| Profile | Recommendation | Why |
|---|---|---|
| Active backup, frequent restores | **Backblaze B2** | $6/TB-month, no minimums, egress free up to 3× stored/month — restores effectively free |
| Restore-heavy / unpredictable egress | **Cloudflare R2** | $15/TB-month, zero egress, 1M free Class A ops/month (rises to $18.50 in 2027) |
| Simple + zero egress, > 1 TB | **Wasabi** | $7.99/TB-month, zero egress — accept the 1 TB floor and 90-day minimum |
| Deep cold archive | **Glacier Deep Archive + tiny hot manifest bucket** | $1.01/TB-month; manifests/index stay on B2 so the vault is always openable; accept 12–48 h restores and the 180-day minimum |
| Sovereign / self-hosted / EU | **MinIO, Ceph RGW, Garage; Scaleway/OVH/Hetzner** | S3-compatible, data-residency control |
| Ransomware-hardened | **any S3 with Object Lock (B2, AWS)** | immutable snapshot manifests (#21) |

A large personal machine (~7–7.5 TB stored after compression/dedup)
costs ≈ $45/month all-hot on B2, or **≈ $2–18/month** split-tier:
keep the recent 1–2 TB hot on B2 and archive the rest to Glacier
Deep. The `mixed` profile in `limnium providers` models 20% hot /
80% archive.

## The estimator

```sh
limnium providers --size 2TB --profile active
limnium providers --size 2TB --profile archive --redundancy ec
limnium providers --size 7.5TB --profile mixed --redundancy mirror
limnium providers --size 2TB --json
```

- `--size`: human size (`2TB`, `500GB`, `1.5TB`, `64MiB`; decimal
  units match billing).
- `--profile`: `active` (all hot), `archive` (all cold), `mixed`
  (20% hot / 80% archive).
- `--redundancy`: `none`, `mirror` (2×), `mirror:N`, `ec` (4+2 =
  1.5×), `ec:K+M`.
- `--retrieval` / `--egress`: optional expected monthly volumes added
  to the retrieval/egress cost line.
- `--slab-size`: request-cost target (default 32 MiB).

Every row prints storage + request fees, full-restore cost, and
warnings for the traps above; `--json` emits the structured
`ProviderReport`. The website calculator is maintained outside this
repository (limnium.com) and should embed the same table via this
report shape.

### Projecting a vault's real bill

```sh
limnium costs            # alias: limnium cost
limnium costs --json
```

`limnium costs` reads the newest snapshot's live tree with the engine's
`stored_size_summary` (per-codec and per-storage-tier stored bytes),
applies the vault's `VaultSlabRecord.storage_class` mapping, and
multiplies by the vault's price configuration. The same report is
served by `limniumd` (`Request::Costs`) to the GUI Costs screen. The
`--json` shape is `CostsReport`: `snapshot`, `stored_bytes`,
`per_codec_bytes`, `tiers[]` (`tier`, `provider`, `bytes`, `slabs`,
`storage_usd`, `request_usd`, `month_usd`), `monthly_usd`,
`month_to_date_usd`, `projected_month_usd`, audit context, the
configured cold-tier restore price, and warnings.

## Per-vault price config (`<vault>/cost.json`)

```json
{
  "tier_providers": {
    "hot": "b2",
    "warm": "b2",
    "cold": "glacier-deep"
  }
}
```

- `tier_providers` maps storage classes (`hot`, `warm`, `cold`) to a
  provider row id. Unlisted tiers — and the default with no config
  file — price as `local` ($0/TB-month), because today's vault slabs
  are local/hot.
- `providers` may override any row from the default 2026 table by id
  (or append a new provider, e.g. a self-hosted MinIO price). Example:

```json
{
  "tier_providers": { "hot": "minio", "cold": "glacier-deep" },
  "providers": [
    {
      "id": "minio",
      "name": "MinIO (self-hosted)",
      "tier": "hot",
      "storage_per_tb_month": 2.0,
      "egress_per_tb": 0.0
    }
  ]
}
```

## Switching providers without re-uploading

Slabs are content-addressed: a slab's `SlabId` is its content hash and
drops are keyed by their BLAKE3 `DropId`. Provider identity is not part
of content identity, so moving a vault is a copy plus a re-point:

1. **Copy the slab files** to the new provider/bucket (any object
   store or local directory; names stay flat `slab-N.bin`).
2. **Re-point the vault index.** Each slab record carries a list of
   locators; add the new locator (or rewrite the old one) — the drop
   map is unchanged, so no re-chunking, re-compression, or re-upload
   of individual drops is needed.
3. **Keep manifests and the vault index on the hot tier.** Only slab
   bytes move to cold classes.
4. **Move one class at a time** (hot → warm → cold) and batch
   lifecycle transitions — they are billed per 1,000 objects.
5. **Verify after the move** (`limnium verify` / `--frames`): every
   drop is BLAKE3-checked on read, so a bad copy is caught before the
   old replica is dropped.

With replicas across two providers, restores route automatically to
the cheapest eligible replica: B2's free 3× egress allowance first,
then zero-egress providers (R2/Wasabi), and never a retrieval-class
replica unless explicitly asked (#20's egress-aware read routing).

## Multi-provider vaults (`<vault>/providers.json`)

A vault spans two providers by declaring endpoints in
`<vault>/providers.json` (or with the CLI):

```sh
limnium provider add --id b2 --dir /mnt/b2/slabs --latency-ms 5
limnium provider add --id r2 --dir /mnt/r2/slabs --latency-ms 20
limnium provider place --providers b2,r2
limnium provider list
```

`provider add` records an endpoint (`local-dir` root, a plain-`http`
range base URL, or an S3-compatible bucket — see below); the provider id must match a price row in
`cost.json`/the default table, so every read is priced. `provider
place` copies each slab object to every listed provider (`<root>/<name>`
layout) and writes `provider:<id>/<name>` replica locators into the
vault index. `--allow-archive` (or `--max-retrieval-tier cold+`) is
required before cold/archive replicas are eligible.

On every slab read the locator layer resolves the `provider:` replicas,
ranks them by effective read cost, fetches via the provider transport,
and records requests and bytes in `<vault>/provider-usage.json` (the
egress ledger and counters survive process restarts so exhausted
allowances stay exhausted). If the chosen replica fails, the next-ranked
replica is tried. `limnium cost` prices every replica: storage and PUT
requests are billed per provider that holds a slab (`Vault::costs()`
splits the storage-class bytes across replica providers by slab weight).

### Network-first reads through remote locators (#271)

When a snapshot's slabs have no local sidecar (a manifest-only peer:
manifests and vault index locally, slab copies on providers),
`limnium sync` reads them through the engine's manifest-only store and
its 0.4.8/0.4.9 transport upgrades instead of a second fetch path:

- Limnium's provider transports are exposed to the engine as a
  `limnifs_core::fetch::Locator` (`ProviderLocator`): the
  `provider:<id>/<name>` replica locators resolve a byte range through
  the configured provider backend — S3-compatible range GETs, WebDAV,
  HTTP range, and every other range-readable provider — and keep
  charging the provider usage/egress ledger.
- The provider locator is registered in a `MultiLocator` with the
  engine's `HttpLocator`, so `http://` / `https://` slab locators also
  get HTTP/1.1 keep-alive and TLS session resumption, and a
  credential-aware engine `S3Locator` for `s3://` slab locators (AWS
  SigV4 signing, #281). The snapshot's thin manifest is spliced with a
  dense slab index carrying the vault index's locators; an existing
  local `file:` sidecar wins, otherwise the provider mirrors are
  ordered failover targets in recorded locator order (`provider place`
  writes them in `--providers` order).

Read-side controls live in `vault.toml` `[remote]` and can be overridden
per invocation on `limnium sync`:

```toml
[remote]
cache_dir = "hydration/remote"     # relative to the vault; "" disables
cache_max_bytes = 67108864         # default 64 MiB (hydration cache policy)
remote_prefetch_frames = 0         # bounded readahead after each file read
max_attempts_per_locator = 2       # transient-failure retries before failover
max_fetch_bytes = 67108864         # per-request byte ceiling
max_total_bytes = 1073741824       # lifetime budget for one reader
s3_region = ""                     # s3:// SigV4 region; "" = AWS_REGION / AWS_DEFAULT_REGION
s3_endpoint = ""                   # s3:// endpoint; "" = AWS_ENDPOINT_URL_S3 / AWS_ENDPOINT_URL / AWS us-east-1
s3_credentials_file = ""           # AWS-style INI file path (never secret values); "" = AWS env only
s3_profile = ""                    # profile in the credentials file; "" = AWS_PROFILE / default
```

```sh
limnium sync --from 1 --to 2 /Volumes/Restore --json \
  --cache-dir ~/.cache/limnium/remote --cache-max-bytes 64MiB \
  --remote-prefetch-frames 2 --max-attempts-per-locator 2 \
  --max-fetch-bytes 64MiB --max-total-bytes 1GiB
# --no-cache disables the persistent slab cache for the run
```

### `s3://` locators and SigV4 signing (#281)

`s3://bucket/key` slab locators are served by the engine's `S3Locator`
(engine 0.4.10+ `s3-auth` feature, pure Rust, enabled in the workspace),
routed through the engine's keep-alive `HttpLocator` so retries,
failover, prefetch and the persistent disk cache apply unchanged.
limnium does not duplicate the fetch path:

- **Environment credentials (default).** Standard AWS variables are
  read exactly as the engine's `S3Locator::from_env` does:
  `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional
  `AWS_SESSION_TOKEN` (STS / IAM role), region from `AWS_REGION` /
  `AWS_DEFAULT_REGION`, and optional endpoint override from
  `AWS_ENDPOINT_URL_S3` / `AWS_ENDPOINT_URL` (default AWS `us-east-1`).
- **Credentials file indirection.** `[remote] s3_credentials_file` (or
  `AWS_SHARED_CREDENTIALS_FILE`) points at an AWS-style INI credentials
  file (`aws_access_key_id`, `aws_secret_access_key`, optional
  `aws_session_token`); `s3_profile` (or `AWS_PROFILE`, default
  `default`) selects the profile. Only the path is stored — secrets
  never live in `vault.toml`.
- **Region / endpoint overrides.** `[remote] s3_region` and
  `[remote] s3_endpoint`, or `limnium sync --s3-region` /
  `--s3-endpoint` / `--s3-credentials-file` /
  `--s3-credentials-profile` for one invocation. There are no secret
  flags: credentials come from the environment or the credentials file.
  An endpoint must be `http://` or `https://` and must not embed
  credentials.
- **Public buckets stay anonymous.** When no credentials are configured
  the unsigned `S3Locator` is used, so public buckets and anonymous
  MinIO gateways keep working. An unsigned `403` on a private bucket is
  reported with `class = corrupt` and an error pointing at
  `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`, `[remote]
  s3_credentials_file`, and `--s3-endpoint`. Partial credentials (for
  example `AWS_ACCESS_KEY_ID` without `AWS_SECRET_ACCESS_KEY`, or
  credentials without a region) surface as a clear `unavailable`
  configuration error naming the missing variable; other schemes
  (`provider:`, `http://`) are unaffected.
- **No secrets in logs/JSON/errors.** Signing keys, session tokens and
  server error bodies are never echoed: failures surface through the
  existing `RemoteErrorClass` logging and `remote_read_failure` alerts
  (`unavailable` / `not_found` / `corrupt` / `budget_exhausted` /
  `unsupported`). The `sync --json` `remote` object also carries
  `s3_region`, `s3_endpoint` and `s3_signed` (true when requests are
  signed), and `locator_attempts` records the `s3://` URIs with their
  class.

The persistent disk cache defaults to `<vault>/hydration/remote`
(owner-only, bounded; content-addressed by slab identity + range and
BLAKE3-checksummed by the engine). Cache hits cost zero fetch budget
and issue zero provider requests, so repeated reads of a snapshot are
served from disk. Failover follows the engine's `RemoteErrorClass`
contract: `unavailable` is retried on the same locator up to
`max_attempts_per_locator` and then advances to the next mirror;
`not_found` advances immediately; `budget_exhausted`, `corrupt` and
`unsupported` stop failover and are reported as-is. The `--json` report
carries a `remote` object with every `locator_attempts` entry (locator,
`class`, bytes, error), `locator_classes`, `failover`, `bytes_fetched`
and `final_error_class`; failures also log class-tagged lines to stderr
and record a `remote_read_failure` alert (`details.class`). Sealed
(encrypted) vaults keep the sealed-aware local slab source; locators
above the retrieval-tier ceiling are dropped and a slab with no allowed
locator fails closed with `TierCeiling`.

### Verifiable storage, profiles, and network-first status

What is enabled by default versus opt-in for the engine 0.4 surface on
provider-backed vaults (canonical table:
[`verifiable-storage.md`](verifiable-storage.md#enabled-versus-opt-in-status)):

| Capability | Enabled or opt-in | Provider-facing consequence |
|---|---|---|
| Network-first reads in `sync` via remote locators | **opt-in**: requires configured providers and remote-only slabs (`provider place`/`provider sync`; local `file:` sidecars win) | reads are ranged through the provider transport, failover ordered, budgeted (`max_fetch_bytes`, `max_total_bytes`), prefetch/cache controlled by `[remote]`; cache hits issue zero provider requests; sealed (encrypted) vaults keep the sealed-aware local source; successful/held replicas stay in the provider usage ledger |
| Provider replica placement and `provider sync` | **opt-in** per configured provider | uploads priced on `cost.json` / the 2026 table with `--dry-run`; remote locators `provider:<id>/<name>` recorded in the vault index |
| `verify --deep [--repair]` | **enabled**; maintenance `scrub` runs read-only deep verify in the scheduled window for unencrypted local vaults | local `file:` slabs only; encrypted vaults and remote-only slabs fall back to locator-backed per-drop verification with the tier-aware retrieval cost gate |
| PoR `por challenge\|respond\|verify` + scheduled sampled PoR | **enabled** (LMSK v2 drops with local `file:` slab copies) | **no provider request** (`local_only: true`, `provider_requests: 0`); remote-only drops are skipped and explicit `--drops` on one is refused. Free with local slabs; not a provider-side proof of possession |
| Per-drop key envelopes and `erase --drops` / `verify-erasure` | **opt-in** (`init --recipient ... --per-drop-keys` or `key per-drop`) | key destruction touches only local `<vault>/drop-keys/*.lkey` (`provider_operations: 0`, `projected_cost_usd: 0.0`); **provider copies, backups, and replicas still hold the envelope/ciphertext and must be erased or rotated there separately**; `verify-erasure` checks only the local vault directory |
| `backup --profile` | **enabled**; active default `balanced`, archive/cold default `archive` | affects stored bytes and therefore provider storage/egress cost; see [`retention-tiers.md`](retention-tiers.md) |
| `signing-mldsa` | **off** (opt-in Cargo feature per owner policy) | none unless the feature is explicitly enabled |

## Credential references and the OS keychain

Every provider/OAuth/SFTP/SMB/AI/webhook secret is configured as a
**credential reference** — Limnium never stores secret values in
`providers.json` (or `ai.json`, `targets.json`, `policy.json`,
`daemon.json`):

| Reference | Resolution |
|---|---|
| `env:VAR` | environment variable `VAR` (ASCII letters/digits/`_`, no leading digit) |
| `file:PATH` | trimmed contents of a file |
| `keychain:SERVICE/ACCOUNT` | OS keychain generic-password entry (`service`, `account`) |

Legacy S3/WebDAV `*_env` fields also accept a bare environment variable
name (e.g. `B2_ACCESS_KEY_ID`), equivalent to `env:B2_ACCESS_KEY_ID`;
raw secrets and malformed references are refused at validation time.
Resolved values are redacted from `Debug`/`Display` and errors name only
references, variables, paths, and OS status details.

### OS keychain backends

| OS | Backend | Entry layout |
|---|---|---|
| macOS | login Keychain via `Security.framework` generic passwords, through the bundled `LimniumKeychain.dylib` shim (`packaging/macos/keychain/LimniumKeychain.m`) | `kSecAttrService = SERVICE`, `kSecAttrAccount = ACCOUNT`; new items `AfterFirstUnlockThisDeviceOnly` (never iCloud-synced) |
| Linux | freedesktop.org Secret Service (`org.freedesktop.secrets`) over the session D-Bus (pure-Rust `zbus`) | default collection; attributes `service` and `account` |
| Windows | Credential Manager generic credential (`CredReadW`/`CredWriteW`/`CredDeleteW`) | target `limnium:SERVICE/ACCOUNT`, user name `ACCOUNT` |
| others | unavailable — explicit error | — |

Windows Credential Manager limits a generic-credential blob to 2560 bytes;
larger values (for example a large private key) return a clear error there —
use `file:PATH` or `env:VAR` for those.

There is **no plaintext fallback**: if the OS keychain is unavailable
(no session bus/Secret Service on Linux, locked keyring, missing macOS
shim in an unpackaged dev build), resolution fails with a clear error.
The first macOS access to an item created by another tool may prompt
once for Keychain access (choose Always Allow).

Store and delete entries with the CLI (the secret is read from STDIN
only, never echoed or logged):

```sh
printf '%s' "$SECRET" | limnium secret set keychain:limnium/s3-secret --stdin
limnium secret delete keychain:limnium/s3-secret
```

Only `keychain:SERVICE/ACCOUNT` references can be stored or deleted;
`env:` and `file:` references are read-only. Equivalent OS tools:

```sh
# macOS (may prompt Limnium for access on first read)
security add-generic-password -s limnium -a s3-secret -w
# Linux (GNOME Keyring / KWallet Secret Service)
secret-tool store --label='Limnium credential' service limnium account s3-secret
# Windows (note: /pass on the command line is visible in shell history;
# prefer `limnium secret set`)
cmdkey /generic:limnium:limnium/s3-secret /user:s3-secret /pass:<secret>
```

OAuth token files stay `file:PATH` for destination providers (they are
JSON documents with access and refresh tokens, rotated atomically on
refresh); SaaS backup sources (#219) additionally accept
`keychain:SERVICE/ACCOUNT` token references whose entry holds the same
JSON document, and require `keychain:SERVICE/ACCOUNT` for Nextcloud
share-scoped app passwords (see
[`docs/saas-sources.md`](saas-sources.md)). OAuth client secrets,
passwords, API keys, SSH/SFTP passwords/keys/passphrases, SMB passwords,
S3 keys, WebDAV passwords, serve bearer tokens, and alert webhook URLs
may all use `keychain:SERVICE/ACCOUNT`.

## S3-compatible transport (#89)

Providers can also be an S3-compatible bucket. The client is pure Rust
(std TCP HTTP/1.1 + AWS SigV4 + in-process TLS; no C, no subprocesses)
and speaks to AWS S3, Backblaze B2's S3 gateway, Cloudflare R2, MinIO,
Ceph RGW, and Garage through a path-style `http://host[:port]` or
`https://host[:port]` endpoint (`https://` defaults to port 443).
**Default builds stay air-gapped**: nothing is contacted until an S3
provider is configured and an explicit operation (`provider test`,
`bootstrap`, `sync`, or a restore read) is requested.

```sh
# AWS S3 / B2 / R2 / MinIO / Ceph RGW / Garage
limnium provider add --id b2 \
  --s3-endpoint http://127.0.0.1:9000 \
  --bucket limnium-backups --prefix slabs/ --region us-east-1 \
  --access-key-env B2_ACCESS_KEY_ID --secret-key-env B2_SECRET_ACCESS_KEY

# Or reference an AWS-style INI credentials file (only its path is stored)
limnium provider add --id r2 --s3-endpoint http://127.0.0.1:9000 \
  --bucket limnium --prefix vault/ --credentials-file ~/.aws/credentials \
  --credentials-profile backup

# Or keep the keys in the OS keychain (store once with `limnium secret set`)
limnium provider add --id b2 --s3-endpoint http://127.0.0.1:9000 \
  --bucket limnium-backups --prefix slabs/ \
  --access-key-env keychain:limnium/b2-access \
  --secret-key-env keychain:limnium/b2-secret
```

What lands in `<vault>/providers.json` is the endpoint/bucket/prefix
plus a **credential reference** — `env:VAR`, `file:PATH`, or
`keychain:SERVICE/ACCOUNT` (bare names in the `*_env` fields remain
environment variable names) and/or a credentials-file path. Secret
values are never written to `providers.json`, `provider-usage.json`,
logs, or error messages; `Debug` output for resolved credentials is
redacted. Each credential slot resolves from its reference first
(environment variable, file, or OS keychain), then the optional INI
file (`[profile]` section, profile from `--credentials-profile`,
`$AWS_PROFILE`, or `default`) when the environment-variable slots are
unset.

Supported operations: `ListObjectsV2` (paginated), `CreateBucket`, `PUT`
(single or multipart for objects at/above `--multipart-threshold`,
default 16 MiB, with `--part-size`, default 8 MiB), ranged `GET`
(`Range: bytes=a-b`), `HEAD`, `DELETE`, and archive restore hooks.
Requests are signed with AWS SigV4 (`Signature Version 4`, service
`s3`); retryable failures (connection errors, 408/429/5xx) are retried
with exponential backoff (`--max-attempts`, default 3;
`--retry-delay-ms`, default 200).

Multipart uploads are resumable (#249): an interrupted upload is not
aborted on transient/connection failures. A later attempt rediscovers
the in-progress upload via `ListMultipartUploads`, asks `ListParts` which
parts already exist, re-sends only the missing parts, and completes the
upload. Genuine failures (non-retryable 4xx responses, part-layout
mismatches, >10,000 parts) abort the multipart upload.

Optional S3 knobs on `provider add`: `--s3-object-class` (`STANDARD`,
`STANDARD_IA`, `GLACIER_IR`, `GLACIER`, `DEEP_ARCHIVE`),
`--session-token-env`, `--restore-poll-attempts` and
`--restore-poll-interval-ms`.

### Archive classes and restore requests (#89)

With `--s3-object-class GLACIER` or `DEEP_ARCHIVE` (or objects written
to those classes by a lifecycle rule configured for the same prefix),
routed reads go through the restore-request hook: the first read issues
one `POST ?restore` (`RestoreObject`, `<Days>` / `<Tier>`) recorded in
`<vault>/restore-jobs.json`, then polls `HEAD` (`x-amz-restore`) up to
`restore.poll_attempts` times per call. If the copy is not ready the
read returns an honest "restore pending" error; a later read resumes
polling without paying for a second restore request. Once
`ongoing-request="false"` is observed the job is marked available and
subsequent reads are direct ranged GETs. Cold/archive replicas still
require `allow_archive` / `--max-retrieval-tier` in routing, and
`provider sync` refuses to upload slabs to a retrieval-class pricing
tier unless `--allow-archive` is given.

### HTTPS and the TLS root store (#89, #105)

S3-compatible, `WebDAV`, and read-only HTTP-range provider endpoints
accept both `http://` and `https://`. HTTPS runs in-process over
rustls 0.23 with the pure-Rust RustCrypto crypto provider
(`rustls-rustcrypto`) — no C/assembly crypto (`aws-lc-rs`, `ring`,
`openssl`, `native-tls` are not in the core/CLI dependency tree). The
same HTTP/1.1 code path handles every method (SigV4-signed S3
list/put/ranged-get/head/delete/restore and WebDAV
PUT/GET/PROPFIND/MKCOL/DELETE), so `https://` changes only the stream
layer.

- **Server verification**: certificates are verified against the OS
  native trust store via `rustls-native-certs` 0.8.5 (macOS Keychain,
  Linux CA directories, Windows SChannel store) — no bundled root list
  and no CDLA-licensed root data. The endpoint host is used for SNI and
  hostname/IP verification; invalid server names are rejected at
  configuration time. Private/enterprise CAs can be installed in the OS
  trust store or supplied per endpoint as described below.
- **Custom CA and mTLS for HTTP-range endpoints**: `providers.json`
  `http` endpoints accept optional serde-defaulted `ca_file`,
  `client_cert`, and `client_key` path fields (CLI: `--tls-ca`,
  `--tls-client-cert`, `--tls-client-key` on `provider add`/`provider
  setup --url`). `ca_file` is a PEM file holding one or more CA
  certificates trusted *in addition to* the OS store (private/enterprise
  CA); `client_cert`/`client_key` (PEM certificate chain plus matching
  private key, both or neither) present an mTLS client identity. TLS
  options require an `https://` base URL. Files are validated before
  use (readable, well-formed PEM, valid trust anchor, key/certificate
  match); errors name files and reasons only and never include key
  material. Only paths are stored in `providers.json`, never key
  contents.
- **No insecure mode**: there is no skip-verify switch.
- **`http://` stays supported** for local proxies/gateways and private
  networks, unchanged from before.
- A failed TLS handshake (unknown issuer, wrong host, expired cert) is
  reported as a transport error and is not retried.

The pinned versions are deliberate: `rustls-rustcrypto` 0.1.0-pre.0
replaces the vulnerable `rsa 0.9`/`webpki 0.102` dependencies of the
older 0.0.2-alpha provider and compiles on MSRV 1.85 (CI-verified);
`rustls` and `rustls-native-certs` are pinned exact.

The opt-in AI model endpoint (`limnium ai config`, see
[`docs/ai.md`](ai.md)) follows the same rules: `http://` is accepted for
loopback hosts (`localhost`, `127.0.0.1`, `[::1]`) or with an explicit
`allow_insecure_http` opt-in for a trusted LAN server, `https://` uses
the same in-process TLS client, and credentials are stored only as
`env:VAR` / `file:PATH` / `keychain:SERVICE/ACCOUNT` references resolved
in memory at call time.

## Resumable chunked uploads (#249)

`limnium serve` accepts large objects through append-only upload
sessions in addition to the one-shot `PUT /slabs/<name>` and
`PUT /manifests/<name>` routes (which are unchanged):

| Request | Semantics |
|---|---|
| `POST /uploads` | Create a session with `{"kind":"slab"\|"manifest","name":...,"hash":<64-hex>,"length":<bytes>}`; returns `{id, next_offset, ...}` |
| `GET /uploads/<id>` | Session status, including the last acknowledged offset |
| `PATCH /uploads/<id>` | Append a chunk at an offset (`Content-Range: bytes a-b/total`, `Upload-Offset: N`, or `?offset=N`); returns `{next_offset, ...}` |
| `POST /uploads/<id>/complete` | Verify length + hash, atomically move the object into place, update index/catalog/stats/quota once |

- **Idempotent appends**: replaying an already-received range with the
  same bytes returns `200` without duplicating data; a conflicting
  overwrite, a gap (out-of-order offset), or exceeding the declared
  length is refused with `409`/`400`. Per-request chunks are bounded
  (16 MiB).
- **Verification**: completion requires `next_offset == length`, and the
  SHA-256 of the received bytes (or, for slabs, the embedded slab-id
  hash) must match the session hash. The object then follows the same
  append-only rules as `PUT`: identical existing bytes → `200
  created:false`, different bytes → `409`, quota enforced once, stats
  and drop index updated exactly once. Retrying completion is
  idempotent.
- **Durability and expiry**: session metadata and part files live in
  `<vault>/.uploads/` so a daemon restart resumes at the persisted
  offset; abandoned sessions expire after 24 hours (cleaned on startup
  and lazily). Upload routes require a write-capable token (read-only
  scoped share tokens are refused with `403`), and a session is only
  visible to the principal that created it.
- **Agent client**: `limnium agent` streams slabs through upload
  sessions in 1 MiB chunks and persists its last acknowledged offset in
  `<staging>/.agent-uploads.json`, so an interrupted push resumes after
  a WAN drop or daemon/CLI restart; manifests are still uploaded last
  via the one-shot CAS route.

## Serve TLS (in-process HTTPS) (#30)

`limnium serve` speaks plain HTTP by default. Pass `--tls-cert <chain.pem>
--tls-key <key.pem>` (or set `tls_cert`/`tls_key` in `<vault>/serve.json`)
to serve the same append-only endpoint over in-process HTTPS — no reverse
proxy needed. Add `--tls-client-ca <client-ca.pem>` (or `tls_client_ca`
in `serve.json`) for client-certificate authentication (mTLS):

```sh
limnium --vault /srv/vault serve --bind 0.0.0.0:7878 \
  --token laptop=tok-laptop --tls-cert /etc/limnium/server.pem \
  --tls-key /etc/limnium/server.key \
  --tls-client-ca /etc/limnium/client-ca.pem
```

- **Transport**: rustls 0.23 with the pure-Rust RustCrypto provider
  (`rustls-rustcrypto`) — no C/asm crypto, no `rustls-pemfile`
  dependency (PEM/base64 decoding is pure Rust on top of `base64`).
  Every route is identical over HTTPS: `/catalog`, `/index`, `/locate`,
  `/manifests/<name>`, full/ranged `/slabs/<name>`, the resumable
  `/uploads` session routes, `/health`, and the read-only WebDAV bridge
  at `/dav/`. `ALPN` advertises only `http/1.1`.
- **Certificate files**: `--tls-cert` / `tls_cert` is a PEM certificate
  chain (end-entity certificate first, intermediates after);
  `--tls-key` / `tls_key` is exactly one PEM private key block in
  `PKCS#8` (`PRIVATE KEY`), `PKCS#1` (`RSA PRIVATE KEY`), or `SEC1`
  (`EC PRIVATE KEY`) form. Paths are used as given (relative paths
  resolve against the process working directory). CLI flags override the
  corresponding `serve.json` fields.
- **Client certificates (mTLS)**: `--tls-client-ca <pem>` /
  `tls_client_ca` names a PEM file holding one or more CA certificates
  used as the mTLS trust-anchor store. When set, the server requests a
  client certificate in the TLS handshake and requires one signed by a
  configured CA (`rustls` `WebPkiClientVerifier`); an anonymous client,
  a certificate signed by another CA, or an expired/wrong-usage
  certificate fails the handshake before any HTTP request is parsed.
  `--tls-require-client-cert` / `require_client_cert` states the
  requirement explicitly (it is already implied by `tls_client_ca`; a
  `require_client_cert` without `tls_client_ca` is rejected at startup).
  The pure-Rust `RustCrypto` provider verifies client `CertificateVerify`
  signatures for ECDSA P-256/P-384, Ed25519, and RSA PKCS#1 v1.5/PSS
  (SHA-256/384/512); P-521/Ed448 client certificates are not supported.
  mTLS is an **additional gate**: every protected route still requires
  the per-host bearer token, and `/health` remains unauthenticated but
  sits behind the mTLS handshake when a client CA is configured. Keep
  the client CA file public (`0644` is fine); client private keys stay
  on the client.
- **Startup validation**: certificate/key and client-CA files are
  validated before the socket is bound and before the vault is touched.
  Unreadable files, missing PEM blocks, malformed base64, encrypted keys
  (`ENCRYPTED PRIVATE KEY` or legacy `Proc-Type` headers), unsupported
  OpenSSH keys, invalid CA DER, a client CA without TLS server
  cert/key, and a key that does not match the end-entity certificate
  are rejected with a clear error naming files and reasons only.
  Private-key material is never formatted or logged. Keep `serve.json`
  and the private key owner-only (`chmod 600`, e.g. `install -m 0600
  server.key /etc/limnium/server.key`); the certificate chain and client
  CA are public.
- **Live reload / rotation**: the certificate chain, private key, and
  client CA files are re-checked on each accepted connection by file
  size and mtime. When any of them changes, the complete TLS material is
  re-loaded and validated; on success new connections use the new
  configuration (existing connections keep the configuration they
  handshook with), on failure the previous configuration stays active
  and a warning is printed to stderr and recorded in `tls_info`
  (`reload_failures`/`last_reload_error`). No restart or `SIGHUP` is
  needed; there is no signal handler. Reload checks are stat-only
  (bounded per-connection cost), not a background watcher.
- **TLS diagnostics**: `limnium --json serve` reports `"tls": true`,
  `"mtls": <bool>`, and a `"tls_info"` object with `enabled`, `mtls`,
  `require_client_cert`, `cert_chain_len`, `client_ca_count`,
  `protocols`, `cipher_suites`, `alpn`, `reloads`, `reload_failures`,
  and (after a failed reload) `last_reload_error`. The human-readable
  startup log prints the same summary (chain length, mTLS mode/client CA
  count, protocols, cipher suites). No certificate subjects, key
  material, or tokens are included.
- **Server URL**: `Server::url()` and `limnium --json serve` report
  `https://<addr>` with JSON `"tls": true` when TLS is configured, so
  `limnium agent`, `limnium restore --from`, `limnium target
  add --serve-url`, and their library counterparts use HTTPS
  automatically. Clients verify the certificate against the OS native
  trust store (`rustls-native-certs`) with SNI and hostname/IP checks;
  there is no skip-verify switch. For a private/self-signed CA either
  install the CA in the OS trust store on every client or pass `--tls-ca
  <ca.pem>` (an extra trust anchor, validated before use). mTLS clients
  pass `--tls-client-cert <chain.pem> --tls-client-key <key.pem>` to
  `limnium agent`, `limnium restore --from <url>`, and `limnium target
  add --serve-url <url>`; the pair must be set together and the files are
  validated before any request (readable PEM, matching key/certificate).
  Target pairing stores the CA/certificate/key *paths* (never key
  contents) in `targets.json`, so `target test` and the daemon's
  scheduled serve pushes use the same TLS options; `limnium agent` and
  `limnium restore` take the flags per invocation. Private-server TLS
  options are rejected for `http://` URLs and for local restores/
  targets. Library callers use `ClientTlsOptions` with
  `HttpClient::new_with_tls`, or `with_client_auth` / `with_ca_file`
  (which compose); all paths share the same validation.
- **Plain HTTP stays the default** when neither TLS file is set. A plain
  HTTP client connecting to a TLS port fails the TLS handshake and
  receives no HTTP response; a TLS client that does not trust the
  server's CA fails verification. Each connection keeps the same
  read/write timeouts (120 s), header/body caps, and `Connection: close`
  behavior in both modes. Client authentication is the per-host bearer
  token layer plus mTLS when configured. Automatic ACME issuance
  remains out of scope (no external ACME client or dependency is used)
  and there is no OCSP/CRL checking; a reverse proxy remains supported
  for ACME/OCSP or in front of in-process TLS.

### Dev/self-signed certificate example

Use a local CA and a localhost SAN certificate for development — never
commit these keys. Clients can trust `dev-ca.pem` with `--tls-ca
dev-ca.pem` (or install it in the OS trust store), or use a publicly
trusted ACME certificate in production:

```sh
# 1. Local dev CA (keep dev-ca.key 0600 and offline)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout dev-ca.key -out dev-ca.pem -days 3650 -subj "/CN=Limnium Dev CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# 2. Server key (PKCS#8) + CSR with localhost/127.0.0.1 SANs
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout server.key -out server.csr -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

# 3. Sign the server certificate with the dev CA
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\n' > san.ext
openssl x509 -req -in server.csr -CA dev-ca.pem -CAkey dev-ca.key \
  -CAcreateserial -out server.pem -days 365 -extfile san.ext
chmod 600 server.key

limnium --vault /srv/vault serve --token laptop=tok-laptop \
  --tls-cert server.pem --tls-key server.key

# 4. Optional mTLS: client CA + client certificate (clientAuth EKU)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout client-ca.key -out client-ca.pem -days 3650 \
  -subj "/CN=Limnium Dev Client CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout client.key -out client.csr -subj "/CN=laptop"
printf 'extendedKeyUsage=clientAuth\n' > client.ext
openssl x509 -req -in client.csr -CA client-ca.pem -CAkey client-ca.key \
  -CAcreateserial -out client.pem -days 365 -extfile client.ext
chmod 600 client.key

limnium --vault /srv/vault serve --token laptop=tok-laptop \
  --tls-cert server.pem --tls-key server.key \
  --tls-client-ca client-ca.pem
```

Clients present the client certificate with `curl --cert client.pem --key
client.key`, or in Rust with
`HttpClient::with_client_auth("client.pem", "client.key")` (add
`with_ca_file("dev-ca.pem")` for a private CA, or pass both through
`ClientTlsOptions` and `HttpClient::new_with_tls`).

Clients point at the HTTPS URL with the bearer token; for a private CA
add `--tls-ca`, and for an mTLS serve endpoint add `--tls-client-cert`
and `--tls-client-key`:

```sh
limnium --vault https://localhost:7878 agent --source ~/Documents \
  --token tok-laptop --tls-ca dev-ca.pem \
  --tls-client-cert client.pem --tls-client-key client.key
limnium restore 1 --from https://localhost:7878 --path notes.txt \
  --to ./restored --token tok-laptop --tls-ca dev-ca.pem \
  --tls-client-cert client.pem --tls-client-key client.key
limnium target add nas --serve-url https://localhost:7878 \
  --token-file token.txt --schedule --tls-ca dev-ca.pem \
  --tls-client-cert client.pem --tls-client-key client.key
```

`target add` stores the TLS option paths in `targets.json`; subsequent
`target test` and daemon scheduled pushes reuse them. HTTP-range
provider endpoints use the same options via `providers.json` `ca_file` /
`client_cert` / `client_key` or `limnium provider add --url https://...
--tls-ca ... --tls-client-cert ... --tls-client-key ...`.

A reverse proxy (ACME/Let's Encrypt, Tailscale, nginx/Caddy) remains
supported instead of in-process TLS or in front of it, and
loopback/private binds remain the default recommendation for plain HTTP.

## WebDAV provider (#105)

A `WebDAV` collection (self-hosted NAS, Nextcloud/ownCloud, Apache
mod_dav, nginx dav) can be a provider endpoint alongside S3-compatible
buckets, local directories, and read-only HTTP range endpoints. The
client is pure Rust over the same std HTTP/1.1 primitives (no new
dependencies, no C, no subprocesses) and is opt-in: nothing is
contacted until an endpoint is configured and an operation is
requested.

```sh
# Environment-variable credential references
limnium provider add --id nas \
  --webdav-url http://127.0.0.1:8080/dav --webdav-prefix limnium/slabs/ \
  --webdav-username-env WEBDAV_USERNAME --webdav-password-env WEBDAV_PASSWORD

# OS-keychain credential references
limnium provider add --id nas \
  --webdav-url http://127.0.0.1:8080/dav --webdav-prefix limnium/slabs/ \
  --webdav-username-env keychain:limnium/webdav-user \
  --webdav-password-env keychain:limnium/webdav-password

# Or an INI credentials file (only its path is stored)
limnium provider add --id nas --webdav-url http://nas.lan:8080/dav \
  --webdav-prefix limnium/slabs/ \
  --webdav-credentials-file ~/.config/limnium/webdav.credentials \
  --webdav-credentials-profile backup

# One-command onboarding works for WebDAV too
limnium provider setup --id nas --webdav-url http://127.0.0.1:8080/dav \
  --webdav-prefix limnium/slabs/ \
  --webdav-username-env WEBDAV_USERNAME --webdav-password-env WEBDAV_PASSWORD \
  --create-bucket --write-probe --schedule
```

- **Configuration**: `providers.json` stores
  `"transport": {"webdav": {"endpoint": "http://host:port[/base]", "prefix": "…",
  "credentials": {"username_env": "…", "password_env": "…",
  "credentials_file": null, "profile": null}, "max_attempts": 3,
  "retry_delay_ms": 200}}`. The endpoint URL (explicit `--webdav-url` /
  `Endpoint` config) may carry a base path such as `/dav`. The
  credentials-file syntax is INI with `[profile]` sections and
  `username` / `password` keys (`$WEBDAV_PROFILE` or `default` selects a
  profile when `profile` is unset).
- **Credentials are references only**: credential references
  (`env:VAR`, `file:PATH`, `keychain:SERVICE/ACCOUNT`; bare names in the
  `*_env` fields remain environment variable names) and/or a
  credentials-file path are stored — never secret values. Values resolve
  at call time, `Debug` output for resolved credentials is redacted, and
  errors/logs name references/variables/paths only. Basic auth is sent
  per request (`Authorization: Basic …`), never URL-embedded.
- **Operations**: `PUT` (whole object), `GET` (whole or `Range: bytes=a-b`
  ranged, honoring `206`, `200`, and `416`), `HEAD` (length; `None` on
  404), `DELETE` (404 is idempotent success), and `PROPFIND` with
  `Depth: 1` asking for `resourcetype`/`getcontentlength` (a
  namespace-agnostic multistatus parser; percent-encoded hrefs are
  decoded and stripped of the endpoint base path and configured
  prefix). A server that refuses `PROPFIND` (`405`/`501`) returns a
  listing-unsupported error; `provider sync` resume then falls back to
  `HEAD` probes for the planned slab names instead of failing.
- **Bootstrap**: `provider bootstrap` lists the prefix collection;
  when it is missing and `--create-bucket` is given, the collection
  (and parents) are created with idempotent `MKCOL` (`405` on an
  existing collection counts as success). The same metadata-on-cold
  layout validation as S3 applies.
- **Test**: `provider test` lists the collection; `--write-probe` adds
  a `PUT` + `HEAD` + `DELETE` round-trip of a tiny probe object.
- **Retries**: connection errors and `408/429/5xx` statuses retry with
  exponential backoff (`--webdav-max-attempts`, default 3;
  `--webdav-retry-delay-ms`, default 200).
- **Routing/placement/sync/restore**: WebDAV endpoints go through the
  same provider router, placement, `provider sync`, cost preview,
  resume/failure reports, usage counters, egress ledger, and ranged
  restore path as S3/local providers. `provider place`/`provider sync`
  upload slab objects only. Object Lock is refused for WebDAV providers
  (WebDAV has no Object Lock API) with an explicit policy error.
- **TLS**: `https://` WebDAV endpoints are supported in-process
  through the same rustls + pure-Rust RustCrypto provider + Mozilla
  root store as S3 (see "HTTPS and the TLS root store" above);
  `http://` remains accepted for local proxies/gateways.
- **Other #105 backends**: the OAuth consumer storages (Dropbox,
  Google Drive, OneDrive) are implemented over the same HTTP/1.1 +
  in-process TLS client — see "OAuth consumer storage providers" below;
  SFTP/SSH is implemented with a self-contained pure-Rust SSH-2 + SFTP v3
  client — see "SFTP provider" below; SMB2/3 is implemented with a
  pure-Rust client over the `smb2` crate — see "SMB provider" below.
  The default build stays air-gapped until configured.

## Guided onboarding and cloud sync (#90)

`provider setup` is the one-command onboarding path: add/replace the
endpoint, bootstrap the bucket/layout, test connectivity, run the
initial slab sync with a cost preview, and optionally enable scheduled
sync in `daemon.json`:

```sh
limnium provider setup --id b2 \
  --s3-endpoint http://127.0.0.1:9000 --bucket limnium-backups \
  --prefix slabs/ --region us-east-1 \
  --access-key-env B2_ACCESS_KEY_ID --secret-key-env B2_SECRET_ACCESS_KEY \
  --create-bucket --write-probe --schedule

# Preview the initial sync without uploading anything
limnium provider setup --id b2 ... --dry-run
```

Individual steps are available too:

```sh
limnium provider test --id b2 --write-probe     # list bucket + PUT/HEAD/DELETE probe
limnium provider bootstrap --id b2 --create-bucket  # bucket + layout validation
limnium provider sync --providers b2 --dry-run  # plan + projected cost only, no network
limnium provider sync --providers b2            # resumable upload + cost preview + failure report
limnium provider sync --providers b2 --no-resume --max-objects 4 --bytes-per-second 10485760
```

- **Cost preview first.** Every sync computes and reports the projected
  first-month upload cost per provider (storage + one PUT-class request
  per object, from the same `cost.json`/2026 table) before/with its
  result; `--dry-run` performs zero uploads and zero network calls. The
  human output prints the preview before the summary.
- **Resume.** Even for a failed upload, or after a crash between upload
  and the index commit, the next `provider sync` lists remote objects,
  records locators for objects already present, and uploads only what
  is missing. `--max-objects` bounds a run; rerun to continue.
- **Failure report.** Per-slab/per-provider failures are collected (a
  failed slab does not abort the run); `complete` is false and the
  report lists each `{slab, provider, error}`. Retryable HTTP/transport
  errors are retried first per `max_attempts`.
- **Bounded work.** Uploads are sequential (concurrency 1) with an
  optional `--bytes-per-second` throttle and `--max-objects` cap.
- **Slabs only.** `provider sync` uploads content-addressed slab
  objects only — snapshot manifests and the vault index never leave the
  hot vault tier. `provider bootstrap` flags metadata-like objects
  (`.lim` / manifest / index) found under the prefix and fails layout
  validation if they sit on a retrieval-class tier.

### Scheduled sync in the daemon

`limnium schedule` configures cloud sync after each successful
snapshot (and its retention prune):

```sh
limnium schedule --cloud-sync-providers b2 --cloud-sync-max-objects 64 \
  --cloud-sync-bytes-per-second 52428800
limnium schedule --list
limnium schedule --clear-cloud-sync
```

`limniumd` runs the sync after the snapshot+prune telemetry event with
the same `CloudSyncOptions` (resume on by default, sequential bounded
uploads, optional caps). A sync error is telemetry and never fails the
snapshot. Over daemon IPC, `Request::CloudSync { providers, dry_run,
resume, allow_archive, max_objects }` runs sync on demand and
`Request::CloudSyncSchedule { enabled, providers, ... }` persists the
schedule; `--daemon` maps the `limnium schedule --cloud-sync-*` flags
onto it.

### GUI Settings → Provider setup (#90, #105)

The GPUI app's Settings screen has a **Provider setup** card driven
entirely over daemon IPC (IPC-first law — no second vault
implementation in the GUI):

- **List**: configured endpoints (`ProviderList`), transport kind
  (`local-dir` / `http` / `s3` / `webdav` / `sftp` / `smb` / consumer backends), location/prefix/detail,
  credential-reference summary (references, env var names, or
  credentials-file path only), latency, per-provider upload/read
  counters, and the current cloud-sync schedule.
- **Add / edit**: a provider form with kind selection and fields for
  every transport (`ProviderSet`; saving an existing id replaces it).
  S3, WebDAV, OAuth, SFTP, and SMB fields are **credential references
  only** (`env:VAR` / `file:PATH` / `keychain:SERVICE/ACCOUNT`); the
  SFTP form also exposes SSH config reference, host alias, `ProxyJump`,
  and ssh-agent toggle fields; the SMB form exposes host, port, share,
  username, share-relative prefix, password reference, domain, and
  require-signing / require-encryption toggles; the form has no raw
  secret inputs, and validation errors (missing id, empty bucket/path,
  bad scheme, invalid endpoint/TLS host, invalid latency/storage class)
  appear as toasts.
- **Test / test + write probe / Bootstrap**: `ProviderTest` (list +
  optional PUT/HEAD/DELETE probe), `ProviderBootstrap` (bucket,
  WebDAV collection, SFTP directory, or SMB share prefix plus layout
  validation, creating it if needed).
- **Sync / dry-run**: `CloudSync` for one provider or all configured
  providers, with a dry-run cost preview that performs no uploads, and
  a result toast reporting uploads, skips, deferrals, projected cost, or
  the first failure.
- **Status / schedule controls**: toggle scheduled cloud sync per
  provider (`CloudSyncSchedule`, preserving max-objects/bytes-per-second
  bounds), disable the schedule, and see the schedule state inline.
- **Remove**: `ProviderRemove`.

CLI parity for the new IPC requests: `limnium --daemon provider list`,
`provider add …` (mapped to `ProviderSet`), `provider remove --id …`,
`provider test`, `provider bootstrap`, and `provider sync` (mapped to
`CloudSync`). `provider setup` remains a direct multi-step CLI command
and reports that it is not available over `--daemon`.

### Tests and the local mock

- **S3**: the transport and sync flow are covered by integration tests
  against a std-TCP mock S3 server (`limnium-core/tests/common/mod.rs`)
  covering SigV4 request shape (including the published AWS GET Object
  test vector), list/put/ranged-get/head/delete, multipart, retry and
  exhaustion, credential redaction, archive restore request/poll
  journaling, air-gapped defaults, provider-router placement/routing,
  cost-preview math, failure/resume, and the daemon's scheduled sync.
- **TLS**: local TLS mocks (`MockS3::start_tls` / `MockWebDav::start_tls`)
  reuse the same mock servers through rustls with a static test CA/leaf
  fixture (`limnium-core/tests/fixtures/tls`; the client-certificate,
  second client CA, second server certificate, and their keys are
  generated once with OpenSSL and committed for the local
  `127.0.0.1` tests only — test-only keys, never production
  material). Tests cover untrusted-CA
  handshake failure (verification stays on), S3
  list/PUT/HEAD/ranged-GET/full-GET/DELETE and 404 over HTTPS, WebDAV
  MKCOL/PUT/ranged-GET/HEAD/PROPFIND/DELETE and not-found over HTTPS,
  and HTTPS provider-range routing. Server TLS (`limnium serve
  --tls-cert/--tls-key` and `serve.json`) is covered against
  `127.0.0.1:0` with PEM fixtures derived from the same test
  CA/leaf/key: catalog/locate/ranged slab GET/WebDAV over HTTPS, HTTPS
  agent push + remote restore + target probe, plain-HTTP rejection on a
  TLS port, untrusted-cert rejection without the test root, and clear
  errors for missing/invalid/mismatched cert/key files, plus CLI
  flag/`serve.json` smoke tests. mTLS is covered end to end (trusted
  client certificate succeeds with the bearer token and still gets 401
  without it; missing and untrusted client certificates fail the
  handshake, verified through both `HttpClient::with_client_auth` and a
  raw rustls test client), together with certificate/key reload on file
  change (new certificate served without restart), client-CA reload
  (trust anchor rotation), reload-failure fallback to the previous
  configuration with a recorded warning, and TLS diagnostics in
  `serve` JSON (`tls`, `mtls`, `tls_info`). Private-CA trust through a
  `ca_file`/`--tls-ca` is covered without installing the test root (a
  separate test binary rejects the server until the CA file is passed),
  along with HTTP provider `ca_file`/`client_cert`/`client_key` config
  validation and mTLS reads, and CLI `agent`/`restore`/`target add`/
  `target test`/`provider add` client-certificate and custom-CA flags
  over a local mTLS server (including missing/invalid/mismatched file
  rejection and key contents never persisted or echoed).
- **WebDAV**: a std-TCP mock WebDAV server (`MockWebDav` in the same
  common module) speaks Basic auth, `PROPFIND` depth 0/1, `MKCOL`,
  `PUT`, ranged/full `GET`, `HEAD`, `DELETE`, optional `PROPFIND`
  refusal, and failure injection. Tests cover CRUD/ranges/auth/retries,
  credential-reference redaction, bootstrap/test/write-probe, layout
  validation, cloud sync cost preview + uploads + failure/resume,
  HEAD-fallback resume when `PROPFIND` is unsupported, provider
  placement/routing, restore through the WebDAV replica, CLI setup/add/
  test/bootstrap/sync/remove, daemon IPC provider requests, CLI
  `--daemon` parity, and scheduled daemon sync after a snapshot.
- **SFTP**: a std-TCP mock SSH-2/SFTP v3 server (`MockSftp` in
  `limnium-core/tests/common/sftp.rs`) speaks
  curve25519-sha256, ECDH P-256/P-384
  (`ecdh-sha2-nistp256`/`ecdh-sha2-nistp384`),
  Ed25519/ECDSA-P-256/P-384/RSA host keys,
  AES-128/256-CTR and AES-128/256-GCM ciphers,
  `zlib@openssh.com`/`zlib` compression,
  password, Ed25519/ECDSA/
  RSA publickey (including OpenSSH user certificates) and
  keyboard-interactive auth, `EXT_INFO`/
  `server-sig-algs`, one session channel, SFTP v3 operations (including
  `posix-rename@openssh.com`/`fsync@openssh.com` extensions) over a temp
  directory jail with failure injection. Tests cover
  CRUD/ranges/listing, cipher and host-key negotiation, ECDH P-256/P-384
  KEX negotiation, zlib compression negotiation, publickey auth
  for every key type (including bcrypt-encrypted keys), user-certificate
  auth (explicit file and ssh_config `CertificateFile`) and agent
  certificate identities, keyboard-
  interactive prompts, hashed/negated/`@revoked` known_hosts, atomic
  overwrite and fallback rename, both auth methods, wrong host key
  fingerprint / known_hosts failures, credential redaction,
  bootstrap/test/write probe/layout validation, cloud sync cost preview
  + uploads + failure/resume/adoption, router placement/routing, restore
  through the SFTP replica, WORM refusal, CLI add/setup/test/bootstrap/
  sync/list/restore/remove, daemon IPC provider requests, and CLI
  `--daemon` parity.
- **SMB**: a std-TCP loopback mock SMB2 server (`MockSmb` in
  `limnium-core/tests/common/smb.rs`) speaks SMB2 negotiate/session/
  tree connect with NTLMv2 auth, signing, encryption negotiation, and
  failure injection. Tests cover CRUD/ranges/listing/retries,
  credential-reference redaction, auth failures, signing/encryption
  requirements, bootstrap/test/write probe/layout validation, cloud
  sync cost preview + uploads + failure/resume, provider placement/
  routing, restore through the SMB replica, and WORM refusal.
- **GUI**: app model tests cover provider form validation/endpoint
  building/round-tripping for every transport including SFTP and SMB,
  provider-list reply parsing (locations, credential-reference
  summaries, stats, schedule), and offline sample-client behavior.

## OAuth consumer storage providers (#105)

Dropbox, Google Drive, and OneDrive are opt-in consumer-storage provider
transports alongside S3-compatible buckets, WebDAV collections, local
directories, and read-only HTTP range endpoints. They speak each
provider's HTTPS REST API over the same pure-Rust HTTP/1.1 client (no
new dependencies, no C, no subprocesses) and plug into the existing
router, placement, `provider sync`, cost preview, usage ledger, and
ranged restore path. Nothing is contacted until a provider is configured
and an operation is requested.

### OAuth helper and token references

`limnium provider oauth <provider>` runs an OAuth 2.0 authorization flow
and writes a token file atomically with `0600` permissions (temp file in
the same directory + fsync + rename):

```sh
# Device-code flow (Google Drive, OneDrive) — prints the URL and user code
limnium provider oauth google-drive --client-id <id> \
  --client-secret-ref env:GOOGLE_OAUTH_CLIENT_SECRET

# Loopback authorization-code + PKCE (Dropbox; works for all three)
limnium provider oauth dropbox --client-id <id> --flow loopback \
  --token-file ~/.config/limnium/oauth/dropbox.token.json
```

- Flows: `--flow device-code` (default; RFC 8628 with bounded polling,
  `authorization_pending` / `slow_down` handling) and `--flow loopback`
  (RFC 7636 S256 PKCE over a `127.0.0.1:0` callback listener). Dropbox
  has no device-code endpoint and returns an actionable error pointing
  at `--flow loopback`.
- Default token file: `<vault>/oauth/<provider>.token.json` when neither
  `--token-file PATH` nor `--token-ref file:PATH` is given. The helper
  prints only non-secret metadata (`provider`, `flow`, `token_ref`,
  `has_refresh_token`, `expires_at_ms`); URL/code prompts go to stderr.
- Token file JSON: `{"access_token": "...", "refresh_token": "...",
  "expires_at_ms": 1767225600000, "token_type": "Bearer"}`. The loader
  also accepts `expiry` / `expiry_ms` / `expires_at` aliases for the
  expiry field. Unknown fields are ignored.
- **References only**: `providers.json` stores only `token_ref`
  (`file:PATH`, validated — raw tokens are rejected with an error that
  names the field) plus `client_id` and an optional `client_secret_ref`
  (`env:VAR`, `file:PATH`, or `keychain:SERVICE/ACCOUNT`). The provider transport structs deny
  unknown fields (`access_token` / `refresh_token` keys in
  `providers.json` fail deserialization). `Debug` for resolved tokens,
  `TokenManager`, and client wrappers redacts token strings.
- **Refresh and expiry**: the token manager reloads the token file on
  each operation, refreshes proactively when `expires_at_ms` is within
  60 s (skew), refreshes once and retries on a `401`, and writes the
  rotated token back atomically (preserving the old `refresh_token` when
  the provider does not rotate it). Refresh exchanges run over
  `HttpClient` with bounded timeouts (default 30 s, `timeout_secs`) and
  exponential-backoff retries (`max_attempts` default 3,
  `retry_delay_ms` default 200). Error messages carry status codes and
  the provider's `error` field only — never access/refresh tokens.
- All API requests use `Authorization: Bearer <access_token>` and retry
  retryable transport/status failures (408/429/5xx) within the same
  attempt bound.

### Provider add and configuration

The provider id must match a price-book row (`cost.json` or the default
table) so reads/writes stay priced; add a row for a custom id. Example:

```json
{ "providers": [ { "id": "dropbox", "name": "Dropbox", "tier": "hot",
  "storage_per_tb_month": 10.0, "egress_per_tb": 0.0 } ] }
```

```sh
# Dropbox
limnium provider add --id dropbox \
  --dropbox-token-ref file:~/.config/limnium/oauth/dropbox.token.json \
  --oauth-client-id <app-key> --oauth-prefix limnium/slabs/

# Google Drive (optional --google-drive-folder-id restricts to a folder)
limnium provider add --id gdrive \
  --google-drive-token-ref file:~/.config/limnium/oauth/google-drive.token.json \
  --oauth-client-id <id> --oauth-prefix limnium/slabs/

# OneDrive / Microsoft Graph
limnium provider add --id onedrive \
  --onedrive-token-ref file:~/.config/limnium/oauth/onedrive.token.json \
  --oauth-client-id <id> --oauth-prefix limnium/slabs/
```

Shared `provider add` / `provider setup` flags for the consumer kinds:
`--oauth-client-id` (required), `--oauth-client-secret-ref`,
`--oauth-prefix`, `--oauth-token-url`, and per-backend endpoint overrides
`--dropbox-api-base`, `--dropbox-content-base`, `--google-drive-base`,
`--google-drive-upload-base`, `--google-drive-folder-id`,
`--onedrive-graph-base`. The overrides are serde-defaulted fields in
`providers.json`; production defaults are the real HTTPS URLs
(`https://api.dropboxapi.com`, `https://content.dropboxapi.com`,
`https://www.googleapis.com/drive/v3`,
`https://www.googleapis.com/upload/drive/v3`,
`https://graph.microsoft.com/v1.0`, and the provider token endpoints).
Pointing them at local plain-HTTP mock servers gives zero-network tests.

### Backend operations

- **Dropbox** (`api.dropboxapi.com` + `content.dropboxapi.com`):
  `list_folder` + `list_folder/continue` pagination (direct children of
  the prefix folder; returns `NotFound` until the folder exists),
  `files/download` with `Range` (200/206/416 handling),
  `files/get_metadata`, `files/delete_v2` (missing is idempotent),
  `files/upload` for objects below `upload_session_threshold` (default
  150 MiB — the Dropbox simple-upload limit), and
  `upload_session/start` + `append_v2` + `finish` (8 MiB chunks) at or
  above it. `provider bootstrap --create-bucket` creates the prefix
  folder with `create_folder_v2` (conflict counts as existing).
- **Google Drive** (`www.googleapis.com/drive/v3` +
  `upload/drive/v3`): `files.list` pagination with `name`/prefix
  filtering (optional `folder_id` parent constraint); metadata
  `files.get?fields=size`; whole/ranged media `files.get?alt=media`
  with `Range`; delete (missing is idempotent); uploads use
  `uploadType=media` for overwrites below the threshold,
  `uploadType=multipart` for new small files, and resumable
  `uploadType=resumable` sessions (`POST`/`PATCH` + session `PUT`) at or
  above `resumable_threshold` (default 5 MiB). Existing files with the
  same object name are updated in place.
- **OneDrive / Graph** (`graph.microsoft.com/v1.0`): path-addressed
  `/me/drive/root:/{prefix}/{name}` operations — `children` listing
  with `@odata.nextLink` pagination, item metadata (`size`), whole/ranged
  `:/content` downloads (following one pre-authenticated `302`), delete
  (missing is idempotent), and simple `PUT` uploads up to Graph's
  250 MiB cap (slab targets stay below 64 MiB; larger objects return a
  clear config error). `prefix` is a folder path;
  `provider bootstrap --create-bucket` creates each folder segment
  (idempotent `409`). Missing prefix folders report `NotFound` from
  listing.
- **Common**: flat slab object names only (`prefix` + name), bounded
  retries/backoff, the same `PROVIDER_USAGE_FILE` counters and egress
  ledger, `provider place`/`provider sync`/routing/ranged restore, and
  `provider test --write-probe` PUT + HEAD/metadata + DELETE cleanup.
  `provider bootstrap` validates the same metadata-on-cold-tier layout
  rule as S3/WebDAV (`manifest.lim` etc. must not sit on a
  retrieval-class tier).
- **WORM / Object Lock**: none of the three consumer APIs exposes an
  Object Lock API; `provider sync`/`place` with a WORM-eligible provider
  id refuse them with `PolicyRefused` ("cannot enforce Object Lock").
- **Endpoints overrides and tests**: integration tests use local
  std-TCP mocks (`MockOAuth`, `MockDropbox`, `MockGdrive`, `MockOneDrive`
  in `limnium-core/tests/common/mod.rs`) covering token refresh/rotation/
  retry/redaction, device-code and loopback PKCE flows, CRUD/ranges/
  listing/pagination/upload sessions/resumable uploads/redirects,
  cloud sync + resume + restore, bootstrap/layout/test probes, credential
  redaction, and WORM refusal. No real network or credentials are used.
- **GUI**: Settings → Provider setup offers Dropbox, Google Drive, and
  OneDrive kinds with token-reference (`file:PATH`), OAuth client id,
  client-secret reference, and prefix fields; adding/editing saves via
  `ProviderSet` over daemon IPC (`provider test/bootstrap/sync/remove`
  parity). The app performs no OAuth flow itself — `provider oauth` is a
  CLI helper (the GUI shows the command).

## SaaS backup sources (#219)

Destination providers above push Limnium slabs to object storage. SaaS
backup sources are the reverse direction: they pull Google Workspace
(Drive `changes.list` deltas, Gmail messages + labels as `.eml` +
metadata, Calendar events as `.ics`), Microsoft 365 (Graph delta queries
for `OneDrive` and Outlook mail as `.eml` + metadata), and Nextcloud
(`WebDAV` `PROPFIND` + chunked ranged reads, share-scoped app passwords
from the OS keychain) into a per-source mirror and snapshot it into the
vault.

```sh
limnium source add --id work --kind google-workspace \
  --token-ref keychain:limnium-source/google-token \
  --client-id <oauth-client-id> \
  --client-secret-ref keychain:limnium-source/google-secret
limnium source sync --id work
limnium source status --id work
limnium source list
limnium source remove --id work
```

- Configuration lives in `<vault>/sources.json` (credential references
  only; `deny_unknown_fields` refuses raw `access_token` fields).
- State lives in `<vault>/sources/<id>/`: `state.json` (resumable
  cursors + item map + tombstones), `tombstones.json`, and `mirror/`
  (the snapshot source tree). Each sync takes a snapshot tagged
  `source:<id>`.
- Resumable cursors per service: Drive `startPageToken`, Gmail
  `historyId`, Calendar `nextSyncToken`, Graph delta links, Nextcloud
  ETag/size fingerprints. A cursor advances only after its delta was
  materialized; failed runs replay the same delta.
- Remote deletions remove the mirror file and record a tombstone; older
  snapshots keep restoring the deleted bytes.
- Rate-limit/quota handling: HTTP 429 and quota 403 responses
  (`rateLimitExceeded`, `TooManyRequests`, ...) back off with
  `Retry-After` (clamped by `max_retry_after_ms`) or exponential backoff
  within `max_attempts`.
- Stored formats are open: `.eml` + JSON metadata (Gmail, Outlook),
  `.ics` + JSON metadata (Calendar), Office exports (`.docx`/`.xlsx`/
  `.pptx`) for Google native documents, original OneDrive/Nextcloud
  files, and raw JSON metadata sidecars. No telemetry.

Full configuration, layouts, credential references, and mock-server test
coverage are documented in [`docs/saas-sources.md`](saas-sources.md).

## SFTP provider (#105)

An SFTP server (OpenSSH `internal-sftp`, NAS, self-hosted host) can be a
provider endpoint alongside S3-compatible buckets, WebDAV collections,
OAuth consumer storages, local directories, and read-only HTTP range
endpoints. The client is a **self-contained pure-Rust SSH-2 + SFTP v3
implementation** (`limnium-core/src/ssh.rs`, `limnium-core/src/sftp.rs`);
it adds no C/assembly crypto and no subprocesses, and it is opt-in:
nothing is contacted until an endpoint is configured and an operation is
requested.

```sh
# Password auth via an environment-variable reference
limnium provider add --id nas \
  --sftp-host nas.lan --sftp-port 22 --sftp-username backup \
  --sftp-prefix /srv/limnium/slabs \
  --sftp-password-ref env:LIMNIUM_SFTP_PASSWORD \
  --sftp-host-key-fingerprint SHA256:...

# Publickey auth (OpenSSH private key — Ed25519, ECDSA, or RSA; optional
# passphrase ref); known_hosts may hold plain, wildcard, negated, @revoked,
# or hashed (|1|salt|hash) entries
limnium provider setup --id nas \
  --sftp-host nas.lan --sftp-username backup \
  --sftp-prefix /srv/limnium/slabs \
  --sftp-key-ref file:$HOME/.ssh/id_ed25519 \
  --sftp-key-passphrase-ref env:LIMNIUM_SFTP_KEY_PASSPHRASE \
  --sftp-known-hosts-ref file:$HOME/.ssh/known_hosts \
  --create-bucket --write-probe --schedule

# User-certificate auth: pair the private key with an OpenSSH user
# certificate (`*-cert-v01@openssh.com`). `CertificateFile` in a matched
# ssh_config alias supplies the same reference.
limnium provider setup --id nas \
  --sftp-host nas.lan --sftp-username backup \
  --sftp-prefix /srv/limnium/slabs \
  --sftp-key-ref file:$HOME/.ssh/id_ed25519 \
  --sftp-key-cert-ref file:$HOME/.ssh/id_ed25519-cert.pub \
  --sftp-known-hosts-ref file:$HOME/.ssh/known_hosts
```

- **Pure-Rust protocol subset** (`limnium-core/src/ssh.rs`):
  SSH-2 version exchange, binary packet framing with padding, sequence
  numbers, bounded packet sizes/timeouts, `KEXINIT` negotiation (client
  preference order), `curve25519-sha256` (RFC 8731, plus the
  `curve25519-sha256@libssh.org` alias) and ECDH P-256/P-384
  (`ecdh-sha2-nistp256`/`ecdh-sha2-nistp384`, RFC 5656, SEC1
  uncompressed points, SHA-256/SHA-384 exchange hash and key
  derivation) key exchange + exchange hash,
  RFC 8308 `EXT_INFO` parsing (`server-sig-algs` drives RSA signature
  algorithm choice), `NEWKEYS`, `SERVICE_REQUEST ssh-userauth`, and a
  single `session` channel with the `sftp` subsystem plus bounded
  channel window/`WINDOW_ADJUST` handling. Algorithms outside this set
  are refused at negotiation.
- **Compression**: `zlib@openssh.com`, `zlib`, and `none` are offered
  (client preference order: `zlib@openssh.com`, `zlib`, `none`).
  `zlib@openssh.com` activates only after successful authentication
  (the `SSH_MSG_USERAUTH_SUCCESS` exchange stays uncompressed);
  plain `zlib` activates immediately after `NEWKEYS`. Each packet
  payload is compressed with a zlib `Z_SYNC_FLUSH` boundary in a
  stateful per-direction stream (RFC 4253 §6.2), and decompressed
  payloads are bounded to the SSH packet payload limit so a
  compression bomb is refused.
- **Ciphers/MACs**: `chacha20-poly1305@openssh.com` (OpenSSH's two-key
  ChaCha20 + Poly1305 construction: 64-byte key split into the payload
  key and length-field key, 64-bit big-endian sequence-number nonce,
  length-field key block 0 encrypts the 4-byte packet length, payload
  key block 0 derives the Poly1305 one-time key and block 1 encrypts the
  packet body, Poly1305 covers encrypted length || encrypted body, no
  separate MAC), `aes256-gcm@openssh.com` and `aes128-gcm@openssh.com`
  (RFC 5647 AEAD: 4-byte packet length as AAD, 12-byte nonce = 4-byte
  fixed field + 8-byte invocation counter, 16-byte tag, no separate
  MAC), and `aes256-ctr`/`aes192-ctr`/`aes128-ctr` with `hmac-sha2-256`,
  `hmac-sha2-512`, and the encrypt-then-MAC variants
  (`hmac-sha2-256-etm@openssh.com`/`hmac-sha2-512-etm@openssh.com`;
  RFC 4253/6668 key derivation and ETM packet authentication). The client
  offers them in that order and both directions negotiate independently
  from the KEXINIT lists; CTR, ChaCha20 and AEAD packet
  lengths/paddings are bounded and AEAD tag/AAD tampering is rejected (a
  tampered tag, ciphertext, or encrypted length drops the connection).
- **Host keys**: `ssh-ed25519`, `ecdsa-sha2-nistp256`,
  `ecdsa-sha2-nistp384`, `rsa-sha2-512`, and `rsa-sha2-256` (SHA-2 RSA
  host signatures; legacy `ssh-rsa` SHA-1 signatures are refused), plus
  OpenSSH host certificates (`ssh-ed25519-cert-v01@openssh.com`,
  `ecdsa-sha2-nistp256-cert-v01@openssh.com`,
  `ecdsa-sha2-nistp384-cert-v01@openssh.com`,
  `rsa-sha2-512-cert-v01@openssh.com`,
  `rsa-sha2-256-cert-v01@openssh.com`). The server's signature over the
  exchange hash is always verified with the negotiated algorithm.
  Configure `host_key_fingerprint` (`SHA256:<unpadded base64>` of the
  host key—or certificate—blob over any supported key type, as printed
  by `ssh-keygen -lf host_key.pub -E sha256`) and/or `known_hosts_ref`
  (`env:VAR`, `file:PATH`, or `keychain:SERVICE/ACCOUNT` containing
  OpenSSH known_hosts lines for the host / `[host]:port`). known_hosts
  entries may be plain, wildcard (`*`/`?`), comma-separated, negated
  (`!host`), `@revoked` (always fails verification), `@cert-authority`
  (trusted CA key for host certificates), or hashed (`|1|salt|hash`
  HMAC-SHA1 entries); comments and trailing fields are ignored and
  unsupported key-type lines are skipped. A host certificate is
  accepted only when it parses cleanly, its CA signature verifies
  (RustCrypto Ed25519/ECDSA P-256/P-384/RSA SHA-2), it is a host
  certificate, the current time is inside its validity window, a
  certificate principal matches the target host (shell-style wildcards
  allowed), and its signing CA is listed by a matching `@cert-authority`
  line (or the certificate blob itself matches a pinned
  `host_key_fingerprint`). Certificate algorithms are offered after the
  plain host-key algorithms, or before them when a `@cert-authority`
  entry matches the host, so servers offering both use their
  certificate in that case. Both a fingerprint and known_hosts entries
  are enforced when present. The transport refuses to validate without
  a fingerprint or known_hosts reference — **there is no trust-on-first-use
  mode**; provision the fingerprint or known_hosts out of band.
- **Credentials are references only.** `providers.json` stores
  `password_ref`, `key_ref`, `key_passphrase_ref`, `key_cert_ref`, and
  `known_hosts_ref`
  as `env:VAR`, `file:PATH`, or `keychain:SERVICE/ACCOUNT` references —
  raw values are rejected by
  validation (`SftpTransport` denies unknown fields, so a raw
  `"password"` key fails deserialization). Values resolve in memory at
  connection time, `Debug` output for resolved auth/transport is
  redacted, and errors name variables/paths, never secrets. OpenSSH
  private keys (`openssh-key-v1`) are supported for `ssh-ed25519`,
  `ecdsa-sha2-nistp256`/`nistp384`, and `ssh-rsa` (SHA-2 signatures),
  unencrypted or passphrase-protected (`bcrypt` KDF with
  `aes128-ctr`/`aes256-ctr` via pure-Rust `bcrypt-pbkdf`); only
  single-key files are accepted. `key_cert_ref` pairs the private key
  with an OpenSSH user certificate (`ssh-ed25519-cert-v01@openssh.com`,
  `ecdsa-sha2-nistp256-cert-v01@openssh.com`,
  `ecdsa-sha2-nistp384-cert-v01@openssh.com`, or
  `rsa-sha2-512-cert-v01@openssh.com`/`rsa-sha2-256-cert-v01@openssh.com`
  lines); the certificate is validated locally (CA signature, user
  certificate type, validity window, principal exactly matching the
  username, subject key matching the private key) before it is presented
  as the `publickey` key blob.
- **Authentication**: `publickey` (Ed25519, ECDSA P-256/P-384, and RSA
  with `rsa-sha2-256`/`rsa-sha2-512`; RSA algorithm chosen from
  `server-sig-algs` when advertised, defaulting to `rsa-sha2-256`),
  `publickey` with an OpenSSH user certificate (`user_certificate` /
  `key_cert_ref` or ssh_config `CertificateFile`; the certificate blob
  is sent as the key blob and signed by its private key),
  `publickey` via a local **ssh-agent** (`agent: true` / `--sftp-agent`),
  `password`, and `keyboard-interactive` (when offered by the server,
  every prompt is answered with the configured `password_ref`; plain
  password auth is attempted first and keyboard-interactive is used as
  a fallback). `none` auth is not used.
- **ssh-agent**: on Unix connects to `SSH_AUTH_SOCK` (or an explicit
  `agent_socket` / `--sftp-agent-socket` path) with a pure-Rust
  `UnixStream`; on Windows connects to the OpenSSH agent named pipe
  `\\.\pipe\openssh-ssh-agent` (or `SSH_AUTH_SOCK` / an explicit
  `agent_socket` pipe path when set) through an audited Win32
  overlapped-I/O client (`CreateFileW`/`ReadFile`/`WriteFile`,
  `WaitNamedPipeW`, bounded per-operation timeouts that cancel and
  await pending I/O before returning). Both speak the OpenSSH agent
  protocol (`SSH_AGENTC_REQUEST_IDENTITIES` / `SSH_AGENTC_SIGN_REQUEST`),
  pick supported identities from the agent's list (unsupported key
  types, and user certificates that fail local validation, are
  skipped), and ask the agent to sign the userauth data
  (`rsa-sha2-512`/`rsa-sha2-256` flags selected from `server-sig-algs`
  for RSA keys; plain signatures for Ed25519 / ECDSA P-256/P-384). A
  user-certificate identity advertised by the agent is validated
  locally and presented with the matching
  `*-cert-v01@openssh.com` request algorithm while the agent signs with
  the certified key. The
  private key never leaves the agent. A missing
  `SSH_AUTH_SOCK`/socket or unreachable pipe yields a clear
  configuration/auth error.
- **OpenSSH client config (`ssh_config` subset)**: `config_ref`
  (`file:PATH` or `env:VAR`) points at an OpenSSH client config parsed by
  the pure-Rust `ssh_config` module. Supported directives: `Host` blocks
  with `*`/`?` wildcards, comma/whitespace pattern lists, and `!`
  negation; `Match` blocks with the criteria `all`, `host`,
  `originalhost`, and `user` (comma/whitespace pattern lists, `*`/`?`
  wildcards, `!` pattern negation, criterion-level `!` negation, and
  multiple criteria combined with AND); `HostName`; `Port`; `User`;
  `IdentityFile` (accumulated in file order, `~`/`%d` expanded);
  `CertificateFile` (first matched value, tokens expanded);
  `ProxyJump`; and `Include` when loaded from a file (relative include
  paths resolve against the including file's directory — not `~/.ssh` —
  `~/` resolves against the home directory, a trailing `*`/`?` in the
  file name is expanded in sorted order, and missing includes are
  skipped). `Match` criteria are evaluated in file order against the
  resolution context: `host` matches the effective hostname (updated as
  preceding `HostName` directives take effect), `originalhost` matches
  the lookup alias, and `user` matches the target username supplied out
  of band (`--sftp-username` / the app's username field) or the first
  matching `User` directive seen so far. `Match` criteria `exec`,
  `canonical`, `final`, `localuser`, `localnetwork`, and `tag` are
  rejected with explicit unsupported-criterion errors. Resolution uses
  OpenSSH's deterministic first-match semantics per scalar parameter;
  tokens `%h`, `%p`, `%r`, `%%` are expanded. `ProxyCommand` is parsed
  only so it can be refused with an explicit "not supported (no
  subprocesses)" error when no `ProxyJump` overrides it, and unknown
  directives are ignored. Nothing is logged. `--sftp-config <file>` +
  `--sftp-host-alias <alias>` (or the GUI config-reference / host-alias
  fields) resolve `HostName`/`Port`/`User`/`IdentityFile`/
  `CertificateFile`/`ProxyJump`
  into the stored endpoint at `provider add`/`setup` time; `config_ref`
  and `host_alias` are also stored so jump-hop aliases resolve at
  connection time.
- **ProxyJump**: `proxy_jump` (or `--sftp-proxy-jump`, or `ProxyJump`
  from the resolved alias) accepts one hop or a comma-separated chain
  `[user@]host[:port]` (max 16 hops; `none` disables jumping). Each hop
  is reached through an SSH `direct-tcpip` channel opened on the
  previous authenticated connection and a nested SSH session runs over
  that channel using the same transport (so protocols/keys/ciphers are
  identical at every hop). Hop `host` values that match a `config_ref`
  alias resolve through it for `HostName`/`Port`/`User`/`IdentityFile`;
  otherwise hops reuse the transport's `password_ref`/`key_ref`/
  `key_passphrase_ref`/`agent` credentials and host-key references. Use
  `known_hosts_ref` for multi-hop chains (a single `known_hosts` file
  normally lists target and jump hosts); a single
  `host_key_fingerprint` is applied to every hop and therefore only
  suits setups where hops share that key. Nested `ProxyJump` in a hop's
  config block is rejected (list the full chain explicitly), and
  `ProxyCommand` is deliberately unsupported (no subprocesses in product
  paths). A server refusing `direct-tcpip` yields a clear
  "direct-tcpip channel open refused (reason …): …" error. No
  port-forwarding listeners or remote forwarding are implemented.
- **Configuration**: `providers.json` stores
  `"transport": {"sftp": {"host": "nas.lan", "port": 22,
  "username": "backup", "password_ref": "env:…"|null,
  "key_ref": "file:…"|null, "key_passphrase_ref": null,
  "key_cert_ref": null,
  "prefix": "/srv/limnium/slabs", "host_key_fingerprint": "SHA256:…",
  "known_hosts_ref": null, "timeout_ms": 30000, "max_attempts": 3,
  "retry_delay_ms": 200, "config_ref": null, "host_alias": null,
  "proxy_jump": null, "agent": false, "agent_socket": null}}`.
  Prefixes are POSIX paths (absolute or relative; empty means the SSH
  user's home); object names stay flat and `..`/backslash/control-
  character traversal is rejected. `agent_socket` is an optional Unix
  socket or Windows named-pipe path override and implies agent
  authentication when set.
- **Operations** (`limnium-core/src/sftp.rs`): SFTP v3 `INIT`/`VERSION`
  (parsing server extensions), `REALPATH`, `OPEN`/`READ`/`WRITE`/`CLOSE`,
  `STAT`/`LSTAT`, `OPENDIR`/`READDIR`/`CLOSE`, `REMOVE`, `MKDIR`/`RMDIR`,
  `RENAME`, and `EXTENDED` (`posix-rename@openssh.com`,
  `fsync@openssh.com`). Whole/ranged GET reads chunks of at most 32 KiB;
  PUT writes chunks of at most 32 KiB to a hidden `.limnium-tmp-*`
  sibling, calls `fsync@openssh.com` when advertised, and commits with
  `posix-rename@openssh.com` (atomic overwrite) when advertised, falling
  back to v3 `RENAME` (removing an existing destination first). Temp
  files are cleaned on failure and hidden from listings; listing filters
  `.`/`..`, temp files, and non-file entries and is sorted
  deterministically by name.
- **Bootstrap**: `provider bootstrap` lists the remote root; when it is
  missing and `--create-bucket` is given, the root path (and parents) is
  created segment-by-segment with idempotent `MKDIR`. The same
  metadata-on-cold layout validation as S3/WebDAV applies.
- **Test**: `provider test` lists the root; `--write-probe` adds a
  `PUT` + `STAT` + `DELETE` round-trip of a tiny probe object.
- **Retries / timeouts**: connect/read/write operations use
  `timeout_ms` (default 30 s); retryable transport/status failures
  reconnect and retry with exponential backoff (`--sftp-max-attempts`,
  default 3; `--sftp-retry-delay-ms`, default 200).
- **Routing/placement/sync/restore**: SFTP endpoints go through the same
  provider router, placement, `provider sync`, cost preview,
  resume/failure reports, usage counters, egress ledger, and ranged
  restore path as S3/WebDAV providers. `provider place`/`provider sync`
  upload slab objects only. Object Lock / WORM is refused for SFTP
  providers with an explicit `PolicyRefused` error (SFTP v3 has no
  Object Lock API).
- **Limitations**: SSH-2 only; KEX is `curve25519-sha256` (plus the
  `@libssh.org` alias), `ecdh-sha2-nistp256`, or `ecdh-sha2-nistp384`
  (no `diffie-hellman-group*`, `ecdh-sha2-nistp521`, or
  hybrid/post-quantum KEX). Compression is `zlib@openssh.com` (delayed
  until after authentication), `zlib` (immediate after `NEWKEYS`), or
  `none`, offered in that order. Ciphers offered:
  `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`,
  `aes128-gcm@openssh.com`, `aes256-ctr`, `aes192-ctr`, `aes128-ctr`
  (with HMAC-SHA2-256/512 and encrypt-then-MAC variants). Not
  offered/refused at negotiation: AES-CBC (`aes128-cbc`/`aes256-cbc`;
  disabled by default in modern OpenSSH), `3des-cbc`, UMAC, and
  SSH-1/none. Host certificates are limited to Ed25519, ECDSA
  P-256/P-384, and RSA (RSA SHA-2) certificate algorithms; P-521 is
  unsupported. User certificates are supported for Ed25519, ECDSA
  P-256/P-384, and RSA (RSA SHA-2) subject keys, presented via
  `key_cert_ref` / ssh_config `CertificateFile` or accepted from an
  ssh-agent identity; they are validated locally (CA signature, user
  type, validity window, exact principal match, key match) and
  certificates with non-empty critical options or a non-empty reserved
  field are refused. Agent identities whose key blob is a supported user
  certificate are accepted; plain identities are `ssh-ed25519`,
  `ecdsa-sha2-nistp256`/`nistp384`, and `ssh-rsa`. Host certificates
  with non-empty critical options or a non-empty reserved field are
  refused. DSA/`ssh-dss` and legacy
  `ssh-rsa` SHA-1 host-key or CA signatures are refused. `ProxyCommand`
  is unsupported (no subprocesses in product paths); `ssh_config`
  `Match` criteria other than `all`/`host`/`originalhost`/`user`
  (`exec`, `canonical`, `final`, `localuser`, `localnetwork`, `tag`)
  are rejected; relative `Include` paths resolve against the including
  file's directory; unknown config keywords are ignored. Host keys are
  never auto-trusted (configure a fingerprint or known_hosts reference).
- **Tests**: pure unit tests cover SSH packet framing/padding/sequence/
  MAC and AEAD (GCM tag/AAD) tamper detection, AES-256-CTR and AES-GCM
  round-trips, RFC 4253 key-derivation reference vectors and
  cipher-specific KDF lengths, curve25519/ECDH P-256/P-384 key-exchange
  preference, SEC1 point encoding, shared-secret agreement and
  SHA-256/SHA-384 exchange hashes, zlib compression round-trips
  (`zlib` and post-auth `zlib@openssh.com`) and the decompression bomb
  bound, OpenSSH key parsing (Ed25519, ECDSA
  P-256/P-384, RSA; encrypted and unencrypted), ECDSA/RSA host-key
  signature verification and legacy `ssh-rsa` refusal, host
  certificate parsing/verification (Ed25519/ECDSA/RSA certificates;
  CA signature with Ed25519/ECDSA/RSA CA keys; validity window, host
  type, wildcard principals; tampered signature, untrusted CA, expired
  and wrong-type rejection; an OpenSSH-generated `always:forever`
  fixture), user certificate parsing/validation (Ed25519/ECDSA subject
  keys, CA signature, user type, validity window, exact principal
  match, key mismatch, redaction), `CertificateFile` config parsing,
  known_hosts verification (ECDSA/RSA, wildcard, negation,
  `@revoked`, `@cert-authority`, hashed `|1|` entries), credential
  redaction, SFTP packet encode/decode, status mapping, attrs/name
  parsing bounds, and path safety; integration tests use a local
  loopback mock SSH/SFTP server (`MockSftp` in
  `limnium-core/tests/common/mod.rs`) that speaks
  curve25519-sha256 and ECDH P-256/P-384 KEX,
  AES-128/256-CTR, AES-192-CTR, AES-128/256-GCM and
  `chacha20-poly1305@openssh.com`, HMAC-SHA2-256/512 and ETM MACs,
  `zlib@openssh.com`/`zlib` compression,
  Ed25519/ECDSA-P-256/P-384/RSA host keys,
  password/Ed25519/ECDSA/RSA publickey (including user-certificate
  publickey) and keyboard-interactive auth,
  `EXT_INFO`/`server-sig-algs`, the
  `posix-rename@openssh.com`/`fsync@openssh.com` SFTP extensions, and an
  opt-in loopback `direct-tcpip` channel forwarder for ProxyJump chains
  (refusal is the default). A local Unix-socket mock ssh-agent
  (`MockSshAgent`) exercises agent identity listing/signing (including
  user-certificate identities). Tests cover
  the ChaCha20-Poly1305 reference vector (computed from OpenSSH's own
  cipher code) and tamper rejection, cipher/MAC/KEX/compression
  preference negotiation, all publickey key types (including encrypted
  and user-certificate auth via file, ssh_config `CertificateFile`, and
  agent), agent auth (including
  unsupported-identity skipping and missing-socket errors), single and
  two-hop ProxyJump chains plus config alias `ProxyJump`/`ProxyCommand`
  refusal and `direct-tcpip` refusal, config parsing (wildcards,
  negation, first-match, Include order, `Match` criteria and
  unsupported-criterion rejection), hashed known_hosts, atomic
  overwrite and fallback rename, CRUD/ranges/listing, retries,
  bootstrap/test probes, cloud sync/resume/restore, router
  placement/routing, and WORM refusal. No real network hosts or
  credentials are used.

## SMB provider (wave 19)

An SMB2/3 file server (Windows share, Samba, NAS appliance) can be a
provider endpoint alongside S3-compatible buckets, WebDAV collections,
OAuth consumer storages, SFTP servers, local directories, and read-only
HTTP range endpoints. The client is pure Rust
(`limnium-core/src/smb.rs`) over the `smb2` crate (MIT OR Apache-2.0,
`#![forbid(unsafe_code)]`, MSRV 1.85, no C/FFI): no `libsmbclient`, no
subprocesses, and no OS mount. It is opt-in: nothing is contacted until
an SMB endpoint is configured and an operation is requested.

```sh
# Password via an environment-variable reference (default port 445)
limnium provider add --id nas \
  --smb-host nas.lan --smb-share backups --smb-username backup \
  --smb-prefix limnium/slabs \
  --smb-password-ref env:LIMNIUM_SMB_PASSWORD \
  --smb-require-encryption

# One-command onboarding with keychain credentials
limnium provider setup --id nas \
  --smb-host nas.lan --smb-port 445 --smb-share backups \
  --smb-username backup --smb-domain CORP --smb-prefix limnium/slabs \
  --smb-password-ref keychain:limnium/smb-backup \
  --smb-require-signing true --smb-require-encryption \
  --create-bucket --write-probe --schedule
```

- **Credentials are references only.** `providers.json` stores
  `password_ref` as `env:VAR`, `file:PATH`, or
  `keychain:SERVICE/ACCOUNT`; raw values are rejected by validation
  (`SmbTransport` denies unknown fields, so a raw `"password"` key fails
  deserialization with an error naming the field). Values resolve in
  memory only when a connection is opened, `Debug` output for the
  transport/client is redacted, and errors name references, hosts,
  users, and shares — never secrets.
- **Authentication and transport security**: named-account NTLM
  (optional `domain` / `--smb-domain` for a NetBIOS/NT domain). The
  `smb2` client signs every request on a named-account session
  (HMAC-SHA256 on SMB 2.x, AES-CMAC/GMAC on SMB 3.x) and verifies every
  response signature. `require_signing` (default **true**,
  `--smb-require-signing`) refuses a guest/anonymous session that would
  be unsigned. `require_encryption` (default false,
  `--smb-require-encryption`) refuses a share/session that did not
  negotiate SMB 3 encryption (AES-128/256-CCM/GCM). Encryption
  otherwise follows what the server offers; there is no client-side
  "force plaintext" switch.
- **Configuration**: `providers.json` stores `"transport": {"smb":
  {"host": "nas.lan", "port": 445, "share": "backups", "username":
  "backup", "password_ref": "env:…", "domain": null,
  "prefix": "limnium/slabs", "require_signing": true,
  "require_encryption": false, "timeout_ms": 30000, "max_attempts": 3,
  "retry_delay_ms": 200}}`. The prefix is share-relative (`""` is the
  share root) and rejects `..`/`.` segments, backslashes, `:` and
  control characters. Object names stay flat (no `/`, `\`, `:`, NUL,
  control characters).
- **Operations** (`limnium-core/src/smb.rs`): directory listing
  (directories and temp/non-file entries skipped, sorted
  deterministically by name), whole-object put (`CREATE` overwrite +
  chunked `WRITE` + `FLUSH`), whole/ranged get (`CREATE` + offset
  `READ`s — chunks capped at 512 KiB or the server's `MaxReadSize`),
  `HEAD` (`CREATE` + `QUERY_INFO` compound for size), delete (`CREATE`
  + `SET_INFO` disposition + `CLOSE`; not-found is idempotent success),
  segment-by-segment idempotent directory creation, and object probes
  for sync resume. Each operation opens a fresh SMB2 connection/session/
  share tree on a current-thread runtime, closes it, and retries
  retryable failures (`max_attempts`, default 3; exponential backoff
  from `retry_delay_ms`, default 200 ms; `timeout_ms`, default 30 s).
- **Bootstrap**: `provider bootstrap` lists the share prefix; when it is
  missing and `--create-bucket` is given, the directory path is created
  segment-by-segment. The same metadata-on-cold layout validation as
  S3/WebDAV/SFTP applies.
- **Test**: `provider test` lists the prefix; `--write-probe` adds a
  `PUT` + `HEAD` + `DELETE` round-trip of a tiny probe object.
- **Routing/placement/sync/restore**: SMB endpoints go through the same
  provider router, placement, `provider sync`, cost preview,
  resume/failure reports, usage counters, egress ledger, and ranged
  restore path as S3/WebDAV/SFTP providers. `provider place`/`provider
  sync` upload slab objects only. Object Lock / WORM is refused for SMB
  providers with an explicit `PolicyRefused` error (SMB has no Object
  Lock API).
- **CLI**: `provider add` / `provider setup` accept `--smb-host`,
  `--smb-port`, `--smb-share`, `--smb-username`, `--smb-password-ref`,
  `--smb-domain`, `--smb-prefix`, `--smb-require-signing`,
  `--smb-require-encryption`, `--smb-timeout-ms`, `--smb-max-attempts`,
  and `--smb-retry-delay-ms`. `--smb-require-signing` takes a boolean
  (`true` default; pass `--smb-require-signing false` to allow an
  unsigned session). `--daemon provider add` maps the same fields onto
  `Request::ProviderSet` (the endpoint's `smb` transport is carried in
  the IPC JSON).
- **GUI**: Settings → Provider setup offers an SMB kind with host,
  port, share, username, share-relative prefix, password-reference,
  domain, and require-signing / require-encryption toggles; saving goes
  through `ProviderSet` over daemon IPC and the form has no raw
  password field.
- **Limitations**: SMB2/3 only (no SMB1/CIFS); no DFS referrals
  (`dfs_enabled: false`), no SMB compression (`compression: false`), no
  multi-channel, and no continuous change notifications. Each operation
  opens a new session (no persistent connection pool). `smb2` is
  pinned to `=0.28.0` (the newest release declaring MSRV 1.85 that
  accepts the workspace's `ctutils`/`crypto-bigint` tree). Only
  named-account username/password NTLM is wired (no Kerberos/SSO).
- **Tests**: unit tests in `limnium-core/src/smb.rs` cover prefix/name
  safety, transport validation, unknown-field/raw-password rejection,
  and redaction; integration tests in
  `limnium-core/tests/smb_provider.rs` run against a local loopback
  mock SMB2 server (`MockSmb` in `limnium-core/tests/common/smb.rs`) —
  CRUD/ranges/listing/retries, auth failures, signing/encryption
  requirements, credential redaction, bootstrap/test/write probe/layout
  validation, cloud sync cost preview + resume/restore, router
  placement/routing, restore through the SMB replica, and WORM refusal.

### Consumer/object backends beyond S3 (#105) — status

The provider layer (`SlabProvider` / provider router + `ProviderTransport`
enum) remains the extension point, and `cloud_sync` operates on the
router's list/write/head interface. **Implemented and tested**: WebDAV,
Dropbox, Google Drive, OneDrive, SFTP/SSH, and SMB2/3. SaaS backup
*sources* (#219) — Google Workspace, Microsoft 365, and Nextcloud — are
implemented separately in [`docs/saas-sources.md`](saas-sources.md).

## Cloud workloads, VMs, and Kubernetes (#301)

Cloud workloads and application-consistent VM/Kubernetes backups have
their own provider adapters and CLI in `docs/cloud-workloads.md`
(`limnium workload`): AWS/Azure/GCP snapshots, VMware/Proxmox/Hyper-V/
libvirt images, Kubernetes CSI VolumeSnapshot + namespace manifests,
cost previews before snapshot calls, quiesce hooks, and verified
raw/QCOW2/VMDK/VHDX restore/export. Workload snapshots use the same
vault storage, dedup, and retention machinery as file snapshots.
