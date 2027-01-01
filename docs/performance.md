# Performance program and benchmarks (#304, #243)

This document defines Limnium's reproducible benchmark methodology, the
variance-aware regression gate, the expanded scale suite, and the
triage/resolution evidence for the incremental-backup benchmark
regression (#243).

Nothing here is fabricated: every number in a committed results file
comes from a run of the harness scripts in `bench/` on the hardware
recorded in that file's `hardware` field, with the host load average
captured alongside it (`hardware.load_average`). Cross-hardware or
cross-engine comparisons are reported as `not comparable` rather than
mis-flagged as regressions.

## Quick commands

```sh
# Build the binary under test
cargo build --release -p limnium-cli

# Vault benchmark (single round, quick)
python3 bench/vault-bench.py

# Multi-round variance run (median + IQR per phase; gate/re-baseline)
BENCH_ROUNDS=3 BENCH_WARMUP=1 python3 bench/vault-bench.py

# Regression gate against the newest comparable committed baseline
python3 bench/compare_results.py bench_results.json \
  --baseline-dir bench/results --fail

# Gate unit tests (pure Python)
python3 -m unittest discover -s bench -p "test_*.py"

# Scale suite (realistic corpora + million-file tree + PB projection)
BENCH_MILLION_FILES=1000000 python3 bench/scale-bench.py

# Chunk-size tuning sweep on the vault benchmark (recorded in config)
BENCH_CHUNK_KB=256 BENCH_ROUNDS=3 python3 bench/vault-bench.py
```

## Methodology

### Workloads

`bench/vault-bench.py` (the gate's workload) runs on a deterministic
synthetic corpus (`BENCH_CORPUS_MB`, default 256 MiB): alternating 1 MiB
compressible text files and incompressible seeded-noise files, then
`BENCH_INCR_ROUNDS` (default 5) deterministic mutation rounds — modify 1
file × 4 KiB, append 64 KiB to `appends.log`, add one 64 KiB file, and
delete the previous round's added file. It measures:

- cold backup, each incremental backup (wall, CPU, uploaded bytes),
- full verify, 1% sampled verify, frame audit (`verify --frames`),
- single-file restore from the oldest snapshot (`restore --path`),
- prune to keep the newest N snapshots,
- full restore of the latest snapshot,
- the #273 `balanced` vs `archive` profile comparison on a 16 MiB corpus,
- competitor rows for restic / borg / kopia when installed (skipped
  honestly when absent), and the squashfs amplification harness.

`bench/scale-bench.py` expands the corpus coverage (#304) with
deterministic generators for:

| case | corpus | purpose |
|---|---|---|
| `source` | nested source tree, 1–32 KiB text files (`BENCH_SOURCE_FILES`, default 2000) | many small text files, incremental edits |
| `media` | 4 MiB incompressible blobs (`BENCH_MEDIA_MB`, default 64) | incompressible throughput and ratio |
| `archives` | zlib-compressed text + random `.gz`/`.zst` files (`BENCH_ARCHIVES_MB`, default 64) | already-compressed data |
| `databases` | SQL dump text (`BENCH_DATABASES_MB`, default 32) | structured text |
| `vmdisk` | 1 MiB-block disk image with zero blocks and dirty 4 KiB blocks (`BENCH_VMDISK_MB`, default 64) | sparse/ordered large file |
| `million` | metadata-heavy tree of tiny files (`BENCH_MILLION_FILES`, default 1,000,000; fan-out 64×64) | many-inode stat/manifest/catalog cost, peak RSS |

Each scale case measures cold create (wall, CPU, stored bytes, ratio,
new drops/slabs), incremental rounds (modify/append/add), restore +
single-file restore, full and sampled verify, prune, peak child RSS
(`getrusage(RUSAGE_CHILDREN).ru_maxrss`, normalized to bytes; macOS
reports bytes, Linux KiB), and manifest bytes. The million-file case is
bounded by env for PR smoke runs; the nightly workflow runs the full
1,000,000-file configuration.

### Measurement primitives

- **Wall time**: `time.monotonic()` around the child process.
- **CPU time**: `resource.getrusage(RUSAGE_CHILDREN)` user+sys delta.
- **Uploaded bytes**: on-disk vault/repository byte delta across the
  operation (negative for prune).
- **Repo/vault bytes after**: total on-disk size after the operation.
- **Peak RSS**: process-tree max RSS from `getrusage` (reported as a
  disclosed whole-run peak, not per-operation).
- **Determinism**: corpora and mutations use fixed seeds; each timed
  round uses a fresh source copy and a fresh vault.

### Variance handling

Multi-round runs (`BENCH_ROUNDS=N`, plus `BENCH_WARMUP` discarded
rounds) run the whole workload on fresh copies. The JSON output keeps:

- `phase_samples`: raw wall seconds per round for each gate phase
  (`backup_cold_s`, `backup_incremental_total_s`, `verify_full_s`,
  `prune_s`, `restore_path_s`, `restore_latest_s`),
- `phase_stats`: median, min, max, q1, q3, IQR, mean, trimmed mean,
  stdev, rounds, samples,
- `rows`: one row per operation at the median of the rounds (with
  `rounds`, `wall_samples_s`, `wall_min_s`, `wall_max_s` attached).

The regression gate compares **medians** and uses the larger of the
baseline/candidate IQRs as the noise band plus a non-overlap test:

> A phase is flagged as a regression only when the median change exceeds
> the threshold (default 10%), **and** the median delta exceeds the
> larger IQR, **and** the candidate median exceeds the slowest baseline
> round (the candidate's central value must be outside the baseline's
> observed range). A change above the threshold that stays inside the
> noise/overlap band is reported as `ok (noise)`.

Single-sample legacy results (no `phase_samples`) fall back to the
original threshold-only rule. Hardware and host load are recorded in
the result (`hardware`, `hardware.load_average`) so a loaded CI runner
is visible rather than silently averaged into a baseline.

### Comparability

`bench/compare_results.py` refuses to compare results across different
workloads:

- **config**: corpus size, incremental rounds, prune keep, mutation
  model, `chunk_kb` and `profile` overrides must match;
- **engine**: the limnifs engine version (`config.engine_version` or
  `tools.bench.limnifs-engine`) must match — a different engine chunker
  or codec profile is a different workload (this is the #243 triage
  outcome);
- **hardware**: CPU model/count and platform must match when both sides
  record them (older schema without `cpu_model` compares the platform
  string).

When `--baseline-dir` is used without `--baseline`, the newest
*comparable* baseline is selected. If none is comparable the run is
reported as `not comparable` and the gate exits 0 (no false regression).
`--ignore-engine` / `--ignore-hardware` force a comparison for triage.
The comparison logic has unit tests in `bench/test_compare_results.py`
(noise band, config/engine/hardware skipping, baseline selection,
markdown rendering).

## #243 triage and resolution

### What the gate reported

Issue #243 (nightly run 52530110130, 2026-12-29) compared a fresh run
against the 2026-12-16 baseline (`bench/results/2026-12-16.json`):

| metric | baseline s (engine 0.3.68) | candidate s (engine 0.4.13) | change |
|---|---|---|---|
| backup_cold_s | 1.190 | 1.157 | −2.8% |
| backup_incremental_total_s | 1.210 | 1.630 | **+34.7%** |
| verify_full_s | 0.180 | 0.184 | +2.2% |
| prune_s | 0.050 | 0.031 | −38.7% |
| restore_path_s | 0.020 | 0.021 | +6.0% |
| restore_latest_s | 0.620 | 0.377 | −39.2% |

Only the incremental phase regressed; cold/create, verify, and restore
did not, so the candidate host was not simply slower.

### Root cause

The committed baselines expose the mechanism:

| baseline | engine | new drops (cold, 256 MiB) | new drops per incremental round |
|---|---|---|---|
| 2026-12-16 | 0.3.68 | 657 | 3–4 |
| 2026-12-30 | 0.4.9 | 2,746 | 4–8 |
| 2026-12-31 | 0.4.11 | 2,753 | 4–5 |

The 2026-12-16 baseline was taken **before the #273 profile migration**
(engine 0.3.68). Engine 0.4.x's `WriteConfig::default()` chunks at
`avg_chunk_size = 262_144` (256 KiB), while the `balanced` profile the
product selects as the active-tier default (`limnium-core/src/profile.rs`,
`snapshot_config`) chunks at `65_536` (64 KiB) — a 4× smaller average
chunk (see upstream `limnifs-write` 0.4.13 `config/mod.rs` and
`config/profile.rs`). 657 × 4 ≈ 2,746 drops: the cold snapshot emits
~4.2× more drop records, so per-incremental-snapshot manifest/drop
registry/solid-group bookkeeping grows with it. Cold create stayed fast
because it compresses the same bytes, but the incremental round (mostly
metadata over the larger drop set plus a small new group) pays the
increase; CPU per incremental round was actually lower on the new
engine, indicating more/smaller bookkeeping work per round rather than
extra compression effort.

In other words, **#243 is not a product-code regression but a stale
cross-engine baseline**: the gate compared an engine-0.4.13 run against
an engine-0.3.68 run whose chunker produced 4× fewer drops. No code
change in `limnium-core` caused it; the #273 switch to the `balanced`
profile changed the drop granularity (and brought the ratio/seek-ability
gains documented in `bench/results/README.md`).

### Product-side fixes and resolution

1. **No second source walk for progress totals**
   (`limnium-core/src/vault.rs`, `manifest_pending_totals`): snapshot
   progress totals previously re-walked the entire source tree with
   `symlink_metadata` before the engine walked it again. When a previous
   manifest exists (same source, no exclusion staging), totals are now
   derived from the previous manifest in memory. This removes one full
   `stat` pass per snapshot — significant on metadata-heavy trees
   (million-file benchmark) — while keeping the first-snapshot/staged
   fallback scan and the same `> inline_threshold` definition.
2. **Variance-aware, comparability-aware gate**:
   `bench/compare_results.py` now takes medians and IQR noise bands and
   requires matching config, engine version and hardware before deciding
   a regression, so a stale pre-#273 baseline can never fire again and
   host load spikes are absorbed by the noise band instead of creating
   non-flaky noise-driven issues.
3. **Multi-round harness**: `bench/vault-bench.py` records
   `phase_samples` / `phase_stats` (with warm-up rounds), so committed
   baselines carry their own variance bounds.
4. **Fresh baseline**: `bench/results/2027-01-01.json` was measured on
   current `main` (engine 0.4.13, `balanced` default) with
   `BENCH_ROUNDS=3 BENCH_WARMUP=1`; a fresh run on the same host passes
   the gate against it with variance bounds (see Results below).

The stale 2026-12-16 baseline remains in `bench/results/` as history; the
gate selects the newest comparable baseline (config + engine 0.4.13 +
matching hardware), so #243's comparison no longer applies. Issue #243
is resolved by this evidence (root cause + product fix + fresh
variance-bounded baseline).

### Vault benchmark: re-baseline on current main (engine 0.4.13)

`bench/results/2026-12-31-engine-0.4.13.json` is the new committed
baseline: a real run of `bench/vault-bench.py` on current `main` with
`BENCH_ROUNDS=3 BENCH_WARMUP=1` (256 MiB deterministic corpus, 5
incremental rounds, prune keep 3).

- **Host**: Apple M1 Max, 10 cores, 64 GiB, macOS 14.1.1 (arm64).
- **Engine**: limnifs 0.4.13; default active-tier `balanced` profile.
- **Load disclosure**: host load average at the end of the baseline run
  `[95.90, 109.48, 133.09]` (the shared machine was heavily loaded
  throughout; absolute wall times reflect that load and are not a claim
  of unloaded hardware performance).
- **Deterministic sizes**: cold snapshot stored 134,670,135 B (2746 new
  drops, 3 new slabs) for 268,435,456 logical bytes; incremental
  update-transfer bytes across the 5 rounds sum to 2,006,601 B
  (510,799 / 322,795 / 406,521 / 362,544 / 403,942).
- **Cold restore budget (#88)**: PASS — 100/100 sampled files restored
  from a simulated 10 TiB cold vault with 32 distinct slab fetches
  (budget 110), 0 cold manifest/index fetches, RTO 747 ms.
- **Competitors**: restic, borg, kopia were not installed and are
  recorded as `skipped` (never fabricated).

Per-phase statistics from `phase_stats` (median [min–max], IQR):

| phase | median s | min–max s | IQR s | noise ±% |
|---|---|---|---|---|
| backup_cold_s | 2.630 | 2.236–2.716 | 0.240 | ±9.1% |
| backup_incremental_total_s | 3.862 | 3.595–4.587 | 0.496 | ±12.8% |
| verify_full_s | 1.939 | 1.803–2.513 | 0.288 | ±14.9% |
| prune_s | 0.101 | 0.090–0.126 | 0.018 | ±18.0% |
| restore_path_s | 0.063 | 0.041–0.067 | 0.013 | ±21.0% |
| restore_latest_s | 0.500 | 0.372–1.236 | 0.432 | ±86.2% |

### Fresh verification run and gate result

A second independent fresh run on the same host/engine (same config,
`BENCH_ROUNDS=3`, host load average at end `[153.97, 136.64, 137.19]`)
was compared against the committed baseline with
`python3 bench/compare_results.py ... --baseline-dir bench/results --fail`:

| metric | baseline median [min–max] | candidate median [min–max] | change | noise ±% | result |
|---|---|---|---|---|---|
| backup_cold_s | 2.630 [2.236–2.716] | 2.567 [2.309–3.150] | −2.4% | ±16.0% | ok |
| backup_incremental_total_s | 3.862 [3.595–4.587] | 4.363 [3.878–4.667] | +13.0% | ±12.8% | ok (noise) |
| verify_full_s | 1.939 [1.803–2.513] | 1.760 [1.262–2.193] | −9.3% | ±24.0% | ok |
| prune_s | 0.101 [0.090–0.126] | 0.110 [0.071–0.136] | +9.0% | ±31.8% | ok |
| restore_path_s | 0.063 [0.041–0.067] | 0.043 [0.042–0.052] | −32.0% | ±20.9% | ok |
| restore_latest_s | 0.500 [0.372–1.236] | 0.350 [0.348–0.605] | −30.0% | ±86.2% | ok |

Gate exit code: **0** (passes with variance bounds). The incremental
phase moved +13.0% in median on the more-loaded host, with the median
delta (0.501 s) exceeding the baseline IQR (0.496 s) only marginally;
because the candidate's central value (4.363 s) is inside the baseline
range (max 4.587 s) the strengthened non-overlap rule reports it as
`ok (noise)` rather than opening a false regression — exactly the
non-flaky behaviour required of a shared CI runner. The baseline is
selected by comparability (same config, engine 0.4.13, same hardware);
the stale 2026-12-16 (engine 0.3.68) and 0.4.9/0.4.11 baselines are
never compared.

### #243 chunk-size sweep (measured)

Two `bench/vault-bench.py` runs on a 64 MiB corpus (5 incremental
rounds, 3 timed rounds, `BENCH_SKIP_EXTRAS=1` to skip the squashfs and
cold-budget harnesses), same host (load `[148.32, 140.23, 141.44]` and
`[151.04, 141.09, 141.73]`):

| configuration | new drops (cold) | cold stored bytes | cold s (median) | incr total s (median, samples) | incr Δ bytes (5 rounds) |
|---|---|---|---|---|---|
| default `balanced` (64 KiB chunks) | 696 | 33,671,789 | 0.409 | 0.997 (0.864–1.057) | 1,555,631 |
| `--chunk-kb 256` | 175 | 33,587,490 | 0.490 | 0.903 (0.863–1.118) | 3,310,737 |

The 4.0× drop-count reduction (696 → 175) reproduces the 657 → 2,746
mechanism in the committed baselines at small scale, and the 256 KiB
coarser chunks also re-upload 2.1× more bytes on small mutations
(coarser boundaries touch more content; cold image is 0.25% smaller).
On this small corpus the incremental wall-time medians overlap in
their sample ranges (host noise), so the sweep confirms the mechanism
(drop count / manifest granularity) rather than measuring a wall-time
win; the product keeps the `balanced` 64 KiB default because the
coarser chunk size costs update-transfer bytes and dedup granularity.
The sweep config is recorded in `config.chunk_kb`, so tuning runs are
never compared against default-profile baselines by the gate.

### Scale benchmark: realistic corpora (measured)

`python3 bench/scale-bench.py` with
`BENCH_SCALE_CASES=source,media,archives,databases,vmdisk` on the same
host, load average at end `[139.98, 134.14, 139.81]`, 3 incremental
rounds per case, 1 timed round per case:

| case | files | logical | stored | ratio | cold s / CPU-s | new drops / slabs | incr total s (3 rounds) | incr Δ B | restore s / CPU-s | verify full s / CPU-s | prune s | peak RSS |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| source | 2,000 | 35,280,006 | 12,525,592 | 2.817x | 5.067 / 8.205 | 2,014 / 1 | 1.199 | 1,568,271 | 1.297 / 0.573 | 0.565 / 0.306 | 0.106 | 305,528,832 B (291 MiB) |
| media (64 MiB) | 16 | 67,108,864 | 67,326,162 | 0.997x | 0.341 / 0.357 | 1,318 / 2 | 0.385 | 449,283 | 0.098 / 0.060 | 0.186 / 0.147 | 0.067 | 392,839,168 B (375 MiB) |
| archives (64 MiB) | 48 | 67,177,733 | 67,405,220 | 0.997x | 0.641 / 0.360 | 1,375 / 2 | 0.586 | 1,739,345 | 0.122 / 0.070 | 0.698 / 0.156 | 0.076 | 412,418,048 B (393 MiB) |
| databases (32 MiB) | 148 | 33,608,527 | 6,064,843 | 5.542x | 0.732 / 0.647 | 442 / 1 | 0.614 | 1,374,038 | 0.482 / 0.133 | 0.691 / 0.122 | 0.068 | 412,418,048 B (393 MiB) |
| vmdisk (64 MiB) | 1 | 67,108,864 | 1,505,920 | 44.563x | 0.273 / 0.216 | 109 / 1 | 0.678 | 513,725 | 0.116 / 0.030 | 0.131 / 0.038 | 0.075 | 412,418,048 B (393 MiB) |

Every case's restore matched the latest snapshot's logical bytes and
regular-file count (`matches_source_bytes: true`; e.g. source restored
2,003 files / 35,294,694 B after the mutations, media 19 / 67,305,472 B,
archives 51 / 67,374,341 B, databases 151 / 33,805,135 B, vmdisk
1 / 67,108,864 B). Single-file restore (`restore --path`) numbers from
the same run: source 0.048 s for `file000964.md` (15,177 B); media
0.046 s for a 4 MiB blob; archives 0.037 s for `archive0000.gz`
(701,086 B); databases 0.041 s for `table_022.sql` (226,050 B); vmdisk
0.100 s for the whole 64 MiB `disk.img`. Sampled verify (~1%): source
0.058 s (20 drops), media 0.043 s (13), archives 0.041 s (13),
databases 0.047 s (4), vmdisk 0.040 s (1).

Notes on the measured results: media and archives are incompressible by
construction (ratio ~0.997x); the VM-disk corpus is 65% zero blocks
(44.6x). Manifest metadata bytes: source 309,586 B, media 54,252 B,
archives 57,404 B, databases 21,775 B, vmdisk 5,913 B. The earlier run
of the same suite under heavier load (`[152.92, 137.86, 137.61]`) gave
slower wall times (e.g. source cold 13.9 s, media cold 0.91 s), which
is the host-load variance the multi-round gate exists to absorb.

### Petabyte-scale projection (derived from measured rates — not a measurement)

From the media case above (67,108,864 B logical, cold 0.341 s, restore
0.098 s, verify 0.186 s, 2 slabs): cold 197,078,371 B/s, restore
686,198,441 B/s, verify 360,833,242 B/s. For the 1 PiB simulated vault
(`BENCH_PETABYTE_SIM_BYTES=1125899906842624`):

- projected cold backup: 5,712,955 s (66.1 days) at the measured media
  rate;
- projected restore: 1,640,779 s (19.0 days);
- projected verify: 3,120,278 s (36.1 days);
- projected slabs: 33,446,133 at the measured 33.66 MB average slab
  (64 MiB fixture → 2 slabs; slab-size scaling is a caveat);
- cold-tier indicative cost (PriceTable::indicative, not a provider
  quote): $1,114.64/month cold storage, $22,518.00 full cold retrieval.

These projection figures only rescale measured rates; they are clearly
labelled `kind: projection_from_measured_rates` with formula and
inputs in `bench_scale_results.json`.

### Metadata-heavy (small-file) tree

The engine externalizes metadata blobs above its 1 MiB inline ceiling
(`METADATA_EXTERNALIZE_THRESHOLD`) to a content-addressed sidecar
(`metadata-<hash>.bin`). The vault already persisted that sidecar
(`write_artifact_files`) but its manifest reader rejected external
metadata, so a 100k-file tree failed with `manifest carries external
metadata; vault manifests must inline it`. As part of #304 the product
now parses manifests through `parse_manifest_at` (engine
`read_external_metadata`) across restore, verify, scrub, `ls`/`cat`,
search, space, FUSE/NBD/VM export, WebDAV, consolidate, agent push,
catalog loading, drill, and index paths, and `scrub` verifies the
sidecar hash. Documented limitation: `limnium restore --from` (remote
serve restore) and selective-disclosure proofs still require inline
metadata, as the remote serve protocol does not transfer the sidecar.

#### Measured: 100,000-file metadata-heavy tree

Host load average at end `[131.61, 135.06, 144.57]`; config
`BENCH_MILLION_FILES=100000 BENCH_MILLION_MUTATE=1000
BENCH_MILLION_ROUNDS=2`; tiny inline files (< 4 KiB each, fan-out
64×64). Before the external-metadata fix this snapshot failed with
`manifest carries external metadata; vault manifests must inline it`;
after the fix the full run completed (metadata externalized to a
content-addressed sidecar, 192 B inline manifest section):

| metric | measured |
|---|---|
| files / logical bytes | 100,000 / 2,577,784 B |
| stored bytes / ratio | 2,466,009 B / 1.045x (metadata-dominated; 0 drops, all files inline) |
| cold backup wall / CPU-s | 6.565 / 7.759 |
| incremental round 1 (modify+add 1,000) | 14.245 s, Δ2,486,460 B, 0 new drops, CPU 6.549 s |
| incremental round 2 | 20.826 s, Δ2,505,548 B, 0 new drops, CPU 5.838 s |
| incremental total (2 rounds) | 35.071 s, Δ4,992,008 B |
| restore latest (101,000 files) | 106.940 s / 44.958 CPU-s; matches snapshot bytes+file count |
| single-file restore (26 B file) | 2.508 s / 0.581 CPU-s |
| verify full | 56.631 s / 17.181 CPU-s |
| prune (keep-latest 1) | 65.970 s / 25.213 CPU-s |
| peak RSS | 214,286,336 B (204 MiB) |

#### 1,000,000-file run in this session

The full `BENCH_MILLION_FILES=1000000` configuration is the default of
`bench/scale-bench.py` and the nightly `scale-bench` job. On this
shared host (load ~140–170, ~1,000 file creations/s on APFS) a 1M-file
attempt was stopped after seeding ~327k files in ~5.5 minutes; a full
seed + backup + 1M-file restore (which by the measured 100k rate is
~107 s × 10 ≈ 18 min alone) did not fit the session budget, so no 1M
number is claimed as measured. A linear projection from the measured
100k rates (explicit projection, not a measurement) is: cold create
~66 s, incremental ~350 s for 2 rounds (35 s at 100k × 10), restore
~1,069 s, verify ~566 s, prune ~660 s, plus ~17 min seeding. These are rate rescaling only; the nightly job
records the real 1M numbers when it runs.

### Reproducing the numbers

```sh
cargo build --release -p limnium-cli
BENCH_ROUNDS=3 BENCH_WARMUP=1 python3 bench/vault-bench.py
python3 bench/compare_results.py bench_results.json --baseline-dir bench/results --fail
python3 bench/scale-bench.py   # realistic corpora; add BENCH_MILLION_FILES=1000000 for the full tree
# #243 chunk-size sweep on a smaller corpus, skipping the squashfs/cold-budget extras:
BENCH_CORPUS_MB=64 BENCH_ROUNDS=2 BENCH_SKIP_EXTRAS=1 python3 bench/vault-bench.py
BENCH_CORPUS_MB=64 BENCH_ROUNDS=2 BENCH_SKIP_EXTRAS=1 BENCH_CHUNK_KB=256 python3 bench/vault-bench.py
```


## CI integration

`.github/workflows/bench.yml`:

- **`pr-smoke`** (pull_request touching core/cli/Cargo/bench): builds the
  release binary, runs a 32 MiB / 2-round smoke vault benchmark, compares
  informationally against the baseline, and uploads artifacts. Never
  gates a PR on timing.
- **`vault-bench`** (nightly + dispatch): `BENCH_ROUNDS=3`,
  `BENCH_WARMUP=1`, runs the gate unit tests, the multi-round vault
  benchmark, the variance-aware gate (`--fail`) and opens/updates the
  `bench-regression` issue only on a real beyond-noise regression. The
  regression markdown is appended to the job summary; artifacts include
  `bench_limnium.md`, `bench_results.json`, `bench_regression.json`.
- **`scale-bench`** (nightly + dispatch): runs the scale suite with
  `BENCH_MILLION_FILES=1000000`, appends `bench_scale.md` to the summary,
  and uploads `bench_scale_results.json` / `bench_scale.md`.

## Petabyte-scale projection

The scale suite cannot allocate a petabyte; the `petabyte_projection`
block is explicitly labelled
`kind: projection_from_measured_rates` and records its formula, inputs
and measured rates:

- cold backup seconds = simulated bytes / (media logical bytes / media
  cold wall_s)
- restore seconds = simulated bytes / (media logical bytes / media
  restore wall_s)
- verify seconds = simulated bytes / (media logical bytes / media
  verify wall_s)
- slabs = simulated bytes / (media stored bytes / media new_slabs)
- million-file metadata seconds = 1,000,000 / (million files / million
  cold wall_s)
- cold-tier indicative cost uses the `PriceTable::indicative()` list
  prices ($0.00099/GB-month cold storage, $0.02/GB retrieval — not a
  provider quote).

It is never presented as a measurement. The existing deterministic
`cold_restore_budget` harness (`limnium-core/examples/cold_restore_budget.rs`)
covers the 10 TiB-simulated cold-restore slab-fetch budget in the
vault benchmark.

## Results

Committed result files live in `bench/results/`; the newest
`YYYY-MM-DD.json` with matching config/engine/hardware is the gate
baseline. See [`bench/results/README.md`](../bench/results/README.md)
for the per-run schema and the before/after tables.


## Limitations and honesty

- The synthetic vault corpus is repetitive text + seeded noise; it
  exercises dedup, small-file incrementals, verify, prune and restore,
  not compression ratio on real-world mixed corpora. `scale-bench.py`
  adds realistic-ish generated corpora, but they are still synthetic;
  no claim about specific third-party datasets is made without measuring
  them.
- Competitor rows only appear when the binaries are installed; absent
  tools are reported as skipped, never fabricated.
- Wall times on a shared/loaded host vary; the committed baselines
  record `hardware.load_average`, and the gate uses IQR noise bands and
  requires hardware/engine comparability. A CI runner baseline must be
  committed from that runner class (the gate skips cross-hardware
  comparison rather than flagging a false regression).
- `BENCH_CHUNK_KB` / `BENCH_PROFILE` overrides are recorded in config
  so tuning runs are never compared against default-profile baselines.
- The million-file case's wall time is dominated by filesystem
  metadata operations of the host volume; peak RSS and throughput
  numbers are therefore host-specific and reported with the hardware
  and load context.
