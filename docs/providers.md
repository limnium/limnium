# Providers — bring your own bucket (#20, #24)

Provider endpoint credentials and transport trust boundaries are
covered in the threat model
([`docs/security/threat-model.md`](security/threat-model.md#6-provider-credentials-and-remote-endpoints));
Limnium stores no cloud credentials itself.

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

`provider add` records an endpoint (`local-dir` root or a plain-`http`
range base URL); the provider id must match a price row in
`cost.json`/the default table, so every read is priced. `provider
place` copies each slab object to every listed provider (`<root>/<name>`
layout) and writes `provider:<id>/<name>` replica locators into the
vault index. `--allow-archive` (or `--max-retrieval-tier cold+`) is
required before cold/archive replicas are eligible.

On every slab read the locator layer resolves the `provider:` replicas,
ranks them by effective read cost (free egress allowance, then
zero-egress, then cheapest paid egress; ties break on latency then
provider id), fetches via the provider transport, and records requests
and bytes in `<vault>/provider-usage.json` (the egress ledger and
counters survive process restarts so exhausted allowances stay
exhausted). If the chosen replica fails, the next-ranked replica is
tried. `limnium cost` prices every replica: storage and PUT requests are
billed per provider that holds a slab (`Vault::costs()` splits the
storage-class bytes across replica providers by slab weight).
