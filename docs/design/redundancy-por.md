# Multi-provider redundancy (#21) and PoR-lite audits (#22)

This note documents the product-side models implemented in
`limnium-core/src/redundancy.rs` and `limnium-core/src/por.rs`, their
CLI surface, and the integration points with the provider layer
(issues #2 tiered locator, #20 providers).

## Redundancy policy (`<vault>/redundancy.json`)

`limnium redundancy set` writes a `RedundancyConfig`:

- `providers`: modelled provider records — `name`, `failure_domain`
  (the unit that fails together: provider account, region, or the
  local machine), `media` (`local`, `object`, `cold-archive`, ...),
  `local` (counts toward the 3-2-1 local rule), `object_lock` (the
  provider supports S3/B2-compatible Object Lock for snapshot
  manifests).
- `topology`: one of
  - `mirror { replicas }` — N full replicas in distinct failure domains;
  - `stripe-parity { k, m }` — k data shards + m Reed-Solomon parity
    shards per slab (the existing `.ec` `SlabParitySet`), with parity
    placed in failure domains disjoint from the data shards and no
    failure domain holding more than `m` shards, so any single
    provider loss leaves at least `k` shards;
  - `tiered { hot, cold }` — a hot replica plus a cold-archive replica;
  - `three-two-one` — every slab has >= 3 copies on >= 2 media
    classes, including a local copy and an offsite copy, across >= 2
    failure domains.
- `object_lock { mode, retention_days }` — `none` | `governance` |
  `compliance`. Snapshot manifests on providers flagged `object_lock`
  must be uploaded with the provider's bucket Object Lock. The flag is
  policy metadata only; no cloud SDK is required here.
- `placements`: the modelled inventory — for each slab (keyed by the
  lowercase hex of its 40-byte `SlabId`), which provider holds each
  full replica or shard index (`0..k` data, `k..k+m` parity).

The planner (`plan_placements`) is a pure, deterministic function over
the provider list; the provider layer (#2/#20) materialises it by
uploading slab files / `.ec` shards and reporting the actual layout
back. The CLI uses a modelled layout for audit and restore planning.

### CLI

```sh
limnium redundancy set --topology 3-2-1 \
  --providers local:local:nvme:local,b2:b2-acct:object:object-lock,r2:r2-acct:object \
  --object-lock compliance --lock-days 30

limnium redundancy set --topology stripe-parity --k 4 --m 2 \
  --providers a:domain-a:object,b:domain-b:object,c:domain-c:object

limnium redundancy set --topology tiered --hot b2 --cold s3-deep \
  --providers local:local:nvme:local,b2:b2-acct:object,s3-deep:aws:cold-archive

limnium redundancy set --topology mirror --replicas 3 \
  --providers local:local:nvme:local,b2:b2-acct:object,r2:r2-acct:object

limnium redundancy audit        # lists non-compliant slabs with reasons
limnium redundancy restore-plan --failed b2   # modelled restore plan
limnium status                  # includes a compliance summary when configured
```

Provider specs are `name:domain:media[:local][:object-lock]`.

## Parity regeneration after a loss

Two documented paths, both exposed by `limnium parity regenerate`:

- **parity-from-data** (`--from data --k K --m M`): rebuild missing or
  undeserializable `.ec` sidecars from the healthy data slab
  (`SlabParitySet::encode`). Healthy sidecars are skipped.
- **parity-from-parity** (`--from parity`): reconstruct damaged or
  missing shards from the surviving shards in the `.ec` sidecar (plus
  any intact slab shards) via the engine's `repair_shards`, without
  reading any other copy of the data slab. With `m >= k` a completely
  missing slab file is rebuilt from the sidecar alone.

For the per-provider shard layout used by `stripe-parity`, the core
module exposes `split_slab_shards`, `all_slab_shards`
(`k + m` shards: data `0..k`, parity `k..k+m`) and
`reconstruct_slab_from_shards` — rebuild the slab bytes from any
`>= k` surviving shards and re-encode the parity bundle, so a lost
provider's shards are regenerated from the surviving parity shards
without re-reading the lost data slabs (integration point for #2/#20).

Parity policy is restored when the re-encoded `SlabParitySet` matches
the original shard hashes and the placement audit reports compliant
again.

## PoR-lite spot-check audits

### Commitment manifest

`limnium audit --export FILE` (or `build_manifest`) walks local slab
files once and extracts, per seekable LMSK v2 drop, every frame's
absolute byte range in the slab file, compressed/uncompressed length,
and `BLAKE3(frame plaintext)` commitment from the footer. The result is
a **hash-only** `CommitmentManifest`: no keys, no plaintext, safe to
hand to a third-party auditor. Its Merkle root binds every frame
commitment (leaf identity includes slab id, drop id, frame index, and
commitment) so a sampled commitment is membership-checked before its
bytes are fetched.

`commitments are over plaintext frame bytes already in the container
footer; for vault slabs this works on raw container bytes` — the
auditor never needs decryption keys.

### Challenge

An audit pass picks `ceil(percent% × slabs)` slabs and
`frames_per_slab` frames per slab (deterministic per seed), then for
each frame:

1. verifies the commitment's Merkle membership against the manifest
   root;
2. issues one **ranged GET** for exactly the frame's compressed byte
   range (local file slices via `LocalSlabLocator`, counting bytes and
   GETs; object-store ranged GETs via the provider layer);
3. decompresses only that frame and checks
   `BLAKE3(plaintext) == commitment`.

Cost = bytes fetched × retrieval price per GB. Failing checks are
reported per slab/drop/frame; one pass covers every slab, drop, and
snapshot in the manifest (multi-file batching).

### Sampling discipline and coverage math

- **Least-recently-verified first**: slabs are ordered by
  `(times_audited, last_run)` from `audit-history.json`, so unverified
  slabs are always picked before recently verified ones; `k` slabs per
  run sweep the whole set in `ceil(n/k)` runs.
- **Adversarial rotation**: within equal-history tiers, slabs are
  ordered by a keyed BLAKE3 permutation of `(seed, run, slab)`, and
  frames are sampled per `(seed, run, slab)`. A fresh seed rotates the
  order; an adversary cannot predict unvisited targets.
- **Coupon-collector math**: with uniform sampling of fraction `p` per
  run, `P(slab missed after T runs) = (1 - p)^T ≈ e^{-pT}`. For 1-
  alpha coverage, `T >= ln(alpha) / ln(1 - p)` (`coverage_runs`): 1%
  per run needs ~459 runs for 99% coverage, ~299 for 95%. Covering all
  `n` items drawing one per run takes `n·H_n ≈ n ln n` draws in
  expectation. A single corrupted frame among `M` frames with `m`
  frames sampled per run is missed with probability `1 - m/M` per run,
  so `T >= ln(alpha) / ln(1 - m/M)` runs detect it with probability
  `>= 1 - alpha` (`detection_bound_runs`).

### Third-party auditor CLI

```sh
# Trusted side: export the hash-only manifest.
limnium audit --export commitments.json

# Auditor side: raw slab files + manifest only, no vault, no keys.
limnium audit --manifest commitments.json --root slabs_dir \
  --percent 1 --seed 7 --frames-per-slab 4 --history auditor-history.json
limnium audit --manifest commitments.json --root slabs_dir --markdown
```

The JSON/Markdown report contains the seed, run number, root, sampled
slabs/frames, Merkle proofs verified, failures, bytes fetched, ranged
GET count, fraction of the vault fetched, and the estimated retrieval
cost in USD (`--price-per-gb`, default $0.01/GB).

### Acceptance mappings

- 1% audit of a 10 TB mocked vault fetches <= 1% of bytes and costs
  < $0.50: `por::tests::one_percent_audit_of_ten_tb_mock_vault_is_cheap`.
- injected corrupted frame detected within the documented sampling
  bound: `por::tests::injected_corrupted_frame_caught_within_sampling_bound`.
- audits never require decryption keys: the manifest is hash-only and
  the audit API takes only manifest + ranged locator;
  `por::tests::real_vault_frames_audit_by_ranged_local_reads`.
- deterministic seed: same manifest + seed + history yields an
  identical report.
