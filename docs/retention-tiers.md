# Retention policies, per-path rules, and tier transitions (#18)

## GFS policy

`limnium retention --hourly 24 --daily 30 --weekly 12 --monthly 24 --yearly 7`
persists the global GFS policy in `<vault>/daemon.json`; `limniumd`
applies it after each snapshot and `limnium prune --dry-run` previews
the exact deletion set. Buckets are absolute UTC periods (weeks start
Monday, months are calendar months); each granularity keeps the newest
snapshot per bucket among the last N buckets. `--keep-latest N` adds a
floor and `--hold SNAP` (repeatable) is a legal hold exempt from GC.

The global policy is a no-op when it has no fields at all (a
misconfigured prune keeps everything, never wipes).

## Per-path rules

`limnium retention --path PATTERN <gfs flags>` adds or replaces a
per-path rule in `daemon.json`:

```json
{
  "retention": {
    "keep_latest": 1,
    "paths": [
      { "path": "databases", "policy": { "keep_latest": 2 } },
      { "path": "/srv/media/**", "policy": { "monthly": 12 } }
    ]
  }
}
```

Semantics (also documented on `limnium_core::retention`):

* `path` matches each snapshot's **source path** (the canonical tree
  root recorded on the catalog entry) — prune keeps or deletes whole
  snapshots, since a snapshot is one tree.
* No glob metacharacters → path prefix on component boundaries. An
  absolute prefix matches from the root; a relative prefix (`databases`)
  matches at any component boundary (`/data/databases`,
  `/data/databases/prod`, not `/data/databases2`).
* `*` (any sequence, including `/`) and `?` (one character) → glob
  against the whole source path; a relative glob is also tried at every
  component boundary. Windows `\` normalizes to `/`.
* A snapshot's **effective policy** is the **first** rule (declaration
  order) whose pattern matches; snapshots matching no rule use the
  global GFS fields. Buckets and `keep_latest` are evaluated within
  each rule's group with the same UTC bucket math, so rules never steal
  buckets from each other.
* A rule with no GFS field of its own (an empty `policy`) **falls back
  to the global policy** — the safe default. An empty effective policy
  keeps its whole group.
* Legal holds (`hold` on the global policy or on any rule) are
  unconditional: a held snapshot is never pruned regardless of which
  rule matches it.

With no `paths`, behavior is exactly the pre-#18 global GFS policy.
Setting the global GFS flags preserves existing per-path rules;
`--clear-paths` removes only the rules and `--clear` removes everything.

## Tier transitions + warm-back

Tiering trades restore latency for storage cost:

```toml
# vault.toml
[tiers]
hot_days = 7
warm_days = 30
```

A slab's age is `now - oldest snapshot referencing it` (its birth; slabs
referenced by no snapshot stay hot until pruned). Younger than
`hot_days` → hot; up to `warm_days` → warm; older → cold. `limnium
status` shows the schedule, effective bytes/slabs per class, and the
projected monthly storage cost; `limnium status --json` carries the
same under `tiers`.

```sh
limnium tier plan      # per-class horizons, proposed transitions, cost projection
limnium tier apply     # dry-run: per-transition target provider + projected transfer/storage cost
limnium tier apply --execute             # copy, verify, update placement, remove hot copies
limnium tier apply --execute --keep-hot-copy  # keep the local hot copy alongside the target
limnium warm-back --all                  # dry-run: estimate retrieval cost
limnium warm-back --all --execute        # inverse fetch back to local placement
limnium warm-back --slab slab-2-abcd1234 --execute
```

* `tier plan` is pure and deterministic; transitions only move slabs
  colder and are sorted by slab key. Each slab's bytes, age, from/to
  class and the monthly cost before/after are printed.
* `tier apply` is a **dry-run** unless `--execute` is passed (an
  explicit `--dry-run` is also accepted and conflicts with
  `--execute`). For each proposed transition the dry-run resolves the
  target provider, names the provider object, and prints cost-honest
  projections: monthly storage before/after from the indicative price
  table, the target provider's first-month storage price row (from
  `cost.json` or the default 2026 book), PUT-class request fees, and
  their total. It mutates nothing — no transfer, no placement change,
  no `tiers.json` write.
* **Provider/class mapping.** A transition's target class is resolved
  against `<vault>/providers.json` + the price book: each configured
  endpoint's effective storage class is its `storage_class` override
  when set, else its price row's `tier` (`hot`/`warm`/`cold`). A
  provider named by `cost.json`'s `tier_providers` map is preferred
  when it matches; otherwise the first matching endpoint in
  `providers.json` declaration order wins. If no configured provider
  matches the target class, the transition is reported as unavailable
  and no bytes move. Archive-class providers need `allow_archive:
  true` in `providers.json` (or `--max-retrieval-tier cold`) for
  normal restores to be routed to them.
* `tier apply --execute` processes transitions in deterministic
  slab-key order, one slab at a time:
  1. read the slab from its current placement and verify its BLAKE3
     content hash against the slab id;
  2. write the slab object to the target provider
     (`provider:<id>/<slab-object-name>`);
  3. **read the target object back** and verify its hash before
     touching placement;
  4. update the slab's locators and storage class in the vault index
     (`set_slab_placement`), then record the tier override in
     `<vault>/tiers.json`;
  5. remove the local hot copy (and its `.ec` parity sidecar, if any)
     only after the target copy is verified durable, unless
     `--keep-hot-copy` is set (`HotCopyPolicy::Retain`), in which case
     the local `file:` locator stays alongside the target replica.
  Placement is cold-only after the default executed transition (the
  slab record holds only the target `provider:` locator), and a
  re-run is idempotent: already-transitioned slabs are no longer in
  the plan and no extra objects are written.
* **Failure isolation.** A failed target write, read-back hash
  mismatch, or placement update reports a `TierTransferFailure`
  (slab, label, from/to, provider, error) and leaves the prior
  locators, placement, tier override, and data intact; the unverified
  target object is removed. Other transitions in the same run still
  proceed, so re-running after fixing the provider retries only the
  failed slabs.
* `limnium warm-back` defaults to a dry-run that selects the tiered
  slabs and prints the estimated retrieval cost using the indicative
  retrieval price table (`limnium-core/src/cost.rs`). With
  `--execute` it performs the inverse fetch: read each slab from its
  current placement, verify the hash, atomically write and verify the
  local sidecar, re-point placement to its `file:` locator at the
  previous class, update `tiers.json`, then remove the remote copy
  once the local copy is durable (unless `--keep-remote-copy` is
  passed). Failures are reported per slab with prior placement intact.
  Selecting an unknown slab or an un-tiered slab is an error, never a
  silent no-op. Warm-back is reversible: the plan becomes available
  again afterwards.
* The daemon maintenance action and the legacy
  `Vault::tier_apply_at` path remain metadata-only overrides; the
  CLI's `tier apply --execute` / `warm-back --execute` paths are the
  executed transfer modes.

## Storage classes per tier (#206)

Every tier transition targets a provider-native storage class, defaulting
per provider family:

| tier | S3-compatible | GCS | Azure Blob |
|---|---|---|---|
| `hot` | `STANDARD` | `STANDARD` | `Hot` |
| `warm` | `STANDARD_IA` | `NEARLINE` | `Cool` |
| `cold` | `GLACIER` / `GLACIER_IR` / `DEEP_ARCHIVE` | `COLDLINE` / `ARCHIVE` | `Archive` |

Override any tier in `policy.json`:

```json
{
  "tiers": {
    "storage_class": {
      "hot": "STANDARD",
      "warm": "STANDARD_IA",
      "cold": "DEEP_ARCHIVE"
    }
  }
}
```

The override is validated against the target provider's family when
the plan is computed (S3: `STANDARD`, `STANDARD_IA`, `GLACIER_IR`,
`GLACIER`, `DEEP_ARCHIVE`; GCS: `STANDARD`, `NEARLINE`, `COLDLINE`,
`ARCHIVE`; Azure: `Hot`, `Cool`, `Cold`, `Archive`); an invalid pairing
is reported as a transition error and no bytes move. The resolved
native class is shown on each `tier apply` transfer row. Transitions
still only move colder, and `tier apply` prints an honest restore-cost
warning for cold targets (retrieval + egress at the price book's
rates) alongside the monthly storage projection.

## Compression profiles per tier (#273)

`limnium backup --profile NAME` accepts every compression profile the
LimniFS 0.4.13 engine defines (`limnifs_write::config::profile::select`),
and `limnium backup --help` lists them all.
`limnium_core::profile::PROFILES` is the single catalog the CLI
validates against; a unit test pins it to the engine's profile set so
drift fails CI.

| profile | family | summary |
|---|---|---|
| `max-speed` | fast | fastest create (LZ4, no tournament) |
| `balanced` | fast / **active-tier default** | ZSTD q6 over 8 MiB solid-window groups + LZ4, fast create with good ratio |
| `competitive` | fast | fast create with ratio competitive against SquashFS and DwarFS |
| `web` | fast | static-site serving: 32 KiB chunks and 64 KiB decode frames |
| `embedded` | fast | constrained readers: 16 KiB chunks, bounded decode, no categorizers |
| `max-ratio-fast` | ratio | ZSTD-19 over 8 MiB solid-window groups |
| `balanced-solid` | ratio | `max-ratio-fast` + `max-ratio` metadata encoding |
| `max-ratio-seekable` | ratio | ratio tier with 4 MiB LMSK frames for bounded random reads |
| `archive` | ratio / **archive-tier default** | `max-ratio` ratio with 4 MiB LMSK frames |
| `max-ratio-blocks` | ratio | block-indexed archive: `max-ratio` with 32 MiB LMSK frames |
| `max-ratio` | ratio | smallest output: xz-5 + zstd-19 tournament, 64 MiB solid groups, word/XML/shuffle transforms, dictionaries |
| `max-ratio-ultra` | ratio | maximum ratio: `max-ratio` with xz `-9e`-class encoder effort |
| `max-read` | read/write image | read-optimized read-only image |
| `max-write` | read/write image | write-optimized read-only image |
| `max-write-rw` | read/write image | write-optimized read-write image |
| `max-read-rw` | read/write image | read-optimized read-write image |
| `balanced-rw` | read/write image | balanced read-write image |

### Tier defaults

When `--profile` is omitted, the snapshot takes a tier default (#273):

* **active tier** (hot placement, the default): `balanced`;
* **archive tier / cold snapshot**: `archive`.

A snapshot is archive-tier when it explicitly writes cold slabs
(`SnapshotOptions.slab_storage_class = STORAGE_CLASS_COLD`) or when the
vault's placement policy makes every freshly written slab cold
(`tier.json`: `hot_slabs = 0` with `cold_class = cold`). An explicit
`--profile` always wins over the tier default.

`archive` is the engine's role preset for cold storage: `max-ratio`'s
ratio-tier policy (xz-5 + zstd-19 tournament, 64 MiB solid groups,
`metadata-xform`, `ml-xform`, precomp-deflate/jpeg v2, word/XML/shuffle
transforms, corpus dictionary) with each solid group emitted as 4 MiB
LMSK frames, so a cold random read decodes one 4 MiB frame instead of a
64 MiB group. `max-ratio` is the alternative for absolute smallest
output when whole-group decode cost is acceptable;
`max-ratio-blocks` (32 MiB frames) and `max-ratio-seekable` (4 MiB
frames without the role name) are the intermediate read bounds.

### Workload / tier map

| workload / tier | profile |
|---|---|
| active tier, frequent incremental snapshots | `balanced` (default) |
| ephemeral / high-churn trees, fastest create | `max-speed` |
| static-site / web asset trees with small cold reads | `web` |
| constrained readers (small decode footprint) | `embedded` |
| archive tier / cold snapshots (default) | `archive` |
| cold snapshots needing the absolute smallest output | `max-ratio` |
| cold snapshots with 32 MiB bounded decode groups | `max-ratio-blocks` |
| intermediate ratio between `balanced` and `max-ratio` | `max-ratio-fast` / `balanced-solid` |
| maximum ratio, create CPU is not a constraint | `max-ratio-ultra` |
| read-write image presets (not vault snapshots) | `max-read`, `max-write`, `max-write-rw`, `max-read-rw`, `balanced-rw` |

### Measured CPU / ratio trade-off

Measured by the vault benchmark (`bench/results/2026-12-31.json`, engine
0.4.11, the `limnium[balanced]` / `limnium[archive]` rows on the 16 MiB
deterministic profile-comparison corpus — half repetitive text, half
incompressible noise — with 2 incremental mutation rounds):

| profile | cold backup wall / CPU-s | cold image bytes | incr Δ bytes (2 rounds) | restore latest wall / CPU-s |
|---|---|---|---|---|
| `balanced` (active-tier default) | 0.19 / 0.09 | 8,422,068 | 585,049 | 0.05 / 0.02 |
| `archive` (archive-tier default) | 0.30 / 0.65 | 8,393,335 | 1,385,129 | 0.08 / 0.04 |

Two measured costs matter for the daemon maintenance window:

* **Create CPU.** `archive` (the ratio-tier tournament) used ~7× the
  create CPU of `balanced` (0.65 s vs 0.09 s) on this mixed corpus;
  wall time was 0.30 s vs 0.19 s because the incompressible half is
  stored verbatim. The ~0.34% image-size gain here is muted because
  half the corpus is incompressible noise; the create CPU gap is the
  cost to budget for. If an archive-tier snapshot would exceed the
  maintenance window, keep it on `balanced`/`max-ratio-fast`, or
  schedule the archive-tier snapshot off-peak — the tier default only
  applies when `--profile` is omitted, so a `max-ratio-fast` override
  is a one-flag mitigation.
* **Incremental update transfer.** `archive`'s 128 KiB chunks and
  4 MiB incompressible-drop coalescing re-upload more on small updates
  (1.32 MiB vs 571 KiB across the two rounds on noise files); the
  active tier stays on `balanced`'s 64 KiB chunks for this reason.

The engine 0.4.11 `balanced` profile adds an 8 MiB solid-window pass at
ZSTD quality 6 (limnifs#637), so `balanced`'s create CPU on this corpus
rose from 0.07 s to 0.09 s while archive's stayed at ~0.65 s; on real
mixed source trees the pass recovers cross-file long-range redundancy
(engine scorecard: silesia 43.96% → 29.88%, php 19.28% → 11.42%,
python 35.65% → 24.74%, linux 26.53% → 13.85% at ~2× the chunk-only
create CPU). Warm-start gating, `ml-xform`, `precomp-deflate`/
`precomp-jpeg` v2 (predictors, PNG IDAT, progressive JPEG), the
shuffle+xz item_size 2/8 probe, the unified-omnizip codec fixes
(PPMd7, FLAC, Deflate64, Brotli, GLZA, LZ4/libdeflate), the
`catalog`/corpus dictionary and the `s3-auth` S3 signer are engine
0.4.7–0.4.11 wins that apply to real workloads (PDFs, deflate/JPEG
containers, ML checkpoints, source trees, private S3 buckets) and are
not exercised by the synthetic corpus; the benchmark numbers above are
what the harness measured, not extrapolations.

## Enabled-versus-opt-in status (#201)

| Capability | Enabled or opt-in | Notes |
|---|---|---|
| Compression profiles (`backup --profile`) | **enabled** | all 17 engine 0.4.13 profiles validated on the CLI; active-tier default `balanced`, archive-tier/cold default `archive`; explicit `--profile` always wins |
| Deep verify / repair (`verify --deep [--repair]`, maintenance `scrub`) | **enabled** | engine `deep_verify_and_repair`; maintenance runs read-only deep verify for unencrypted local vaults and records `detail.deep` plus `verify_failure` alerts |
| Sampled PoR challenges (`por`, maintenance `audit`) | **enabled** (LMSK v2, local slabs) | LMSK v2 is set for Limnium vault snapshots; a per-drop-key (opt-in) or vault-encrypted snapshot disables seekable containers, so its drops are not PoR-challengeable |
| Per-drop key envelopes | **opt-in** | `limnium init --recipient <pub> --per-drop-keys` or `limnium key per-drop`; stored in `keys/state.json`; one `.lkey` per drop; rewrapped by `key add`/`key remove`/`rewrap` |
| Cryptographic erasure (`erase --drops`, `verify-erasure`) | **opt-in** (requires per-drop envelopes) | plan + exact `--confirm <plan_id>`; legal holds and WORM-locked manifests/slabs block; `slab_bytes_freed: 0` (no storage reclaimed, ciphertext stays) |
| Network-first remote locator reads (`sync`) | **opt-in** | requires providers / remote-only slabs; see [`providers.md`](providers.md#network-first-reads-through-remote-locators-271) |
| `signing-mldsa` / `key-wrap-pq` | **off** | opt-in Cargo features per owner policy; not enabled in the workspace build |
