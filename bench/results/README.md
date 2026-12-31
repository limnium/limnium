# Committed vault benchmark results (#199)

Dated, curated end-to-end vault benchmark results for Limnium and the
incumbents it competes with (restic, borg, kopia when installed). These
files are the published baseline behind the Benchmarks page's vault
table and the nightly regression gate.

## Files

- `YYYY-MM-DD.json` — one run of `bench/vault-bench.py`, with the exact
  schema emitted by the harness (`"version": 1`,
  `"kind": "limnium-vault-bench"`):

  | field | meaning |
  |---|---|
  | `date`, `generated_utc` | UTC date and generation time |
  | `config` | corpus size (MiB), incremental rounds, prune keep-latest, mutation model, logical bytes, and the `profile_compare` block (`corpus_mb`, `incr_rounds`, `profiles`) for the #273 profile-comparison rows |
  | `hardware` | platform, machine, CPU count, memory, CPU model |
  | `tools` | tool versions for the vault benchmark and squashfs harness |
  | `rows` | one object per measured operation: `tool`, `op`, `wall_s`, `cpu_s`, `peak_rss_bytes` (per-child peak RSS where POSIX `wait4` reports it; absent in older baselines), `uploaded_bytes`, `total_bytes`, `notes`, `measured`, `skipped` (`wall_s`/`cpu_s` are medians when `config.rounds > 1`; rows also carry `rounds`, `wall_samples_s`, `wall_min_s`, `wall_max_s`). Profile-comparison rows use `tool` values `limnium[<profile>]` (e.g. `limnium[balanced]`, `limnium[archive]`), and the encryption-overhead phase uses `limnium[encrypted]`, so the regression gate — which filters `tool == "limnium"` — never mixes them into the default-profile baseline phases |
  | `config.engine_version` | limnifs engine version (also in `tools.bench.limnifs-engine`); the gate refuses to compare across engine versions |
  | `config.rounds`, `config.warmup_rounds` | timed rounds and discarded warm-up rounds (#304) |
  | `config.chunk_kb`, `config.profile` | default-profile overrides used for tuning sweeps (`BENCH_CHUNK_KB`, `BENCH_PROFILE`); part of the gate's config key |
  | `phase_samples` | per-phase wall seconds for every timed round (`backup_cold_s`, `backup_incremental_total_s`, `verify_full_s`, `prune_s`, `restore_path_s`, `restore_latest_s`) |
  | `phase_stats` | per-phase median, min, max, q1, q3, IQR, mean, trimmed mean, stdev, samples |
  | `peak_child_rss_bytes` | peak RSS observed across benchmark child processes (`getrusage` maxrss; macOS bytes, Linux KiB-normalized) |
  | `hardware.load_average` | 1/5/15-minute load average at measurement time (disclosed, not hidden) |
  | `cold_restore_budget` | deterministic 100-file / 10 TiB-simulated cold-restore budget harness row |
  | `squashfs_amp` | squashfs amplification harness rows/versions |
  | `skipped` | every tool or harness that was absent or failed (never fabricated) |

- Newest dated file = the committed baseline. The nightly `bench.yml`
  regression gate picks the newest **comparable** baseline (same config,
  engine version and hardware signature; see `bench/compare_results.py`)
  and opens/updates the `bench-regression` tracking issue when any
  Limnium phase (cold backup, incremental backup total, full verify,
  prune, single-file restore, full restore) is more than 10% slower than
  the baseline **and** the median delta exceeds the larger IQR (the
  noise band). A change over the threshold that stays inside the noise
  band is reported as `ok (noise)`. Results from a different engine
  version or hardware are reported as `not comparable` and skipped
  rather than mis-flagged; `--ignore-engine` / `--ignore-hardware` force
  a comparison for triage.
- `bench/scale-bench.py` emits a separate `kind: limnium-scale-bench`
  JSON: realistic corpora (source tree, media, archives, databases, VM
  disk), a metadata-heavy million-file tree, incremental transfer,
  restore/verify/prune timings, peak RSS, and a clearly-labelled
  `petabyte_projection` derived only from measured rates (every formula
  and input is recorded).

## Reproduce

One command after building the release binary:

```sh
cargo build --release -p limnium-cli && python3 bench/vault-bench.py
```

The harness writes `bench_limnium.md` and `bench_results.json` to
`$BENCH_OUT_DIR` (or `$RUNNER_TEMP` / the current directory). Set
`BENCH_JSON_OUT` to write the JSON somewhere explicit. Competitor rows
appear when `restic`, `borg`, or `kopia` are installed (the bench
workflow installs them; absent tools are reported as skipped, never
fabricated).

Check a fresh run against the committed baseline:

```sh
python3 bench/compare_results.py bench_results.json --baseline-dir bench/results
```

Multi-round variance run (median + IQR per phase; recommended for
gate/re-baseline work):

```sh
BENCH_ROUNDS=3 BENCH_WARMUP=1 python3 bench/vault-bench.py
```

Scale suite (realistic corpora + million-file metadata tree + peak
RSS + petabyte projection):

```sh
BENCH_MILLION_FILES=1000000 python3 bench/scale-bench.py
```

Gate unit tests (pure Python):

```sh
python3 -m unittest discover -s bench -p "test_*.py"
```

## Methodology and verdicts

- Every tool runs the same deterministic synthetic corpus and mutation
  sequence (modify 1 × 4 KiB, append 1 × 64 KiB, add 1 × 64 KiB, delete
  1 file per round; 5 rounds; prune keep-latest 3) on the same machine.
- Each operation records wall time (monotonic), CPU-s (children rusage),
  uploaded bytes (on-disk repo/vault delta) and repo/vault bytes after.
- The published verdicts use the site's `win` / `parity` / `gap`
  vocabulary: `win` = fastest (or smallest) among the measured tools;
  `parity` = within 10% of the best measured tool; `gap` = more than 10%
  behind the best measured tool. Unmeasured dimensions are not given a
  verdict.

## Current baseline

`2026-12-31-engine-0.4.13.json` is the current committed baseline for
limnifs engine **0.4.13** (#304): three timed rounds plus one warm-up
round (`BENCH_ROUNDS=3 BENCH_WARMUP=1`) on `macOS-14.1.1-arm64`
(Apple M1 Max, 10 cores, 64 GiB), with per-phase `phase_samples`,
`phase_stats` (median/min/max/IQR), `hardware.load_average`
(`[95.9, 109.48, 133.09]` at run end), and the #88 cold-restore budget
PASS row. The regression gate selects the newest **comparable**
baseline (same config, engine version and hardware signature), so this
file supersedes the older engine 0.4.11 / 0.4.9 / 0.3.68 points for
engine 0.4.13 runs while those files remain as history (see
`docs/performance.md` for the #243 triage: the 12-16 engine 0.3.68
baseline used 256 KiB chunks vs the `balanced` profile's 64 KiB chunks,
657 vs 2,746 cold drops, so the +34.7% incremental gate hit was a
stale cross-engine baseline, not a product regression).

`2026-12-31.json` is the re-baselined run with LimniFS engine **0.4.11**
(#280), recorded on `macOS-14.1.1-arm64-arm-64bit` (Apple M1 Max, 10
cores, 64 GiB) while the host was loaded (load average ~80–114); it
includes the `limnium[balanced]` / `limnium[archive]`
profile-comparison rows. Competitors (restic, borg, kopia) were not
installed locally and are recorded as skipped. The previous point,
`2026-12-30.json`, is the engine 0.4.9 re-baseline from #273 (same
host, load average ~197); `2026-12-16.json` is the curated structured
copy of the bench workflow run
[49729703466](https://github.com/limnium/limnium/actions/runs/49729703466)
artifact (`bench_limnium.md`), recorded on `macOS-26.7.3-arm64` with
LimniFS engine 0.3.68, limnium 0.1.0, restic 0.20.0, borg 1.4.5, and
kopia 0.23.1 (256 MiB corpus, 5 incremental rounds).

### Before / after (256 MiB corpus, 5 incremental rounds)

Cross-machine comparison (2026-12-16 GitHub Actions runner, engine
0.3.68, old v0.1 default writer vs 2026-12-31 loaded M1 Max, engine
0.4.11, `balanced` active-tier default); wall times are not a controlled
comparison, sizes and transfer bytes are the point:

| metric | before (0.3.68) | after (0.4.11) | change |
|---|---|---|---|
| cold image bytes (vault after first snapshot) | 134,339,600 | 134,670,870 | +0.25% |
| incremental update-transfer bytes (rounds 1-5 sum) | 3,965,944 | 2,006,402 | −49.4% |
| cold backup wall / CPU-s | 1.19 / 1.75 | 1.37 / 1.07 | wall +15% (loaded host) / CPU −39% |
| incremental backup wall / CPU-s (5 rounds) | 1.21 / 2.81 | 2.40 / 2.12 | wall +98% (loaded host) / CPU −25% |
| restore latest wall / CPU-s | 0.62 / 0.56 | 0.50 / 0.20 | −20% / −64% |

### Engine 0.4.9 → 0.4.11 (256 MiB corpus, 5 incremental rounds)

Both runs are the same harness on the same host but under different
host load (load average ~197 for `2026-12-30.json`, ~80–114 for
`2026-12-31.json`), so wall-time differences are host noise; the
deterministic sizes and transfer bytes are the comparison. The
default-profile path in both runs is the active-tier `balanced`
profile.

| metric | 0.4.9 | 0.4.11 | change |
|---|---|---|---|
| cold image bytes | 134,674,860 | 134,670,870 | −3,990 B (−0.003%) |
| incremental update-transfer bytes (rounds 1-5 sum) | 2,006,403 | 2,006,402 | −1 B |
| cold backup wall / CPU-s | 1.30 / 1.05 | 1.37 / 1.07 | +5% / +2% (loaded host) |
| incremental backup wall / CPU-s (5 rounds) | 2.77 / 2.25 | 2.40 / 2.12 | −13% / −6% (loaded host) |
| verify (full) wall / CPU-s | 0.55 / 0.26 | 0.72 / 0.30 | +30% / +15% (loaded host) |
| prune wall / CPU-s | 0.09 / 0.02 | 0.12 / 0.02 | loaded host |
| restore latest wall / CPU-s | 0.25 / 0.16 | 0.50 / 0.20 | loaded host |
| restore (path) wall / CPU-s | 0.04 / 0.01 | 0.05 / 0.01 | loaded host |

The synthetic corpus is repetitive text + seeded noise; a 0.4.11
`balanced` snapshot writes 2,746 drops in 3 slabs (the same count as
0.4.9), and with the 0.4.11 8 MiB solid-window pass most of the text
already deduplicated and half the corpus incompressible noise, the
image and transfer byte deltas are near zero here. The engine's
balanced solid-group gains (limnifs#637) are on real mixed source trees
(engine scorecard: silesia 43.96% → 29.88%, php 19.28% → 11.42%, python
35.65% → 24.74%, linux 26.53% → 13.85% at ~2× the chunk-only create
CPU), not on this harness (no fabricated numbers).

### Engine 0.4.9 → 0.4.11 on the profile-comparison corpus (`balanced`)

Release binaries measured with the deterministic 16 MiB corpus
(`limnium[balanced]` profile rows, 2 incremental rounds; the earlier
0.4.0 → 0.4.9 same-machine run gave 8,425,945 → 8,426,045 B and
0.117/0.083 → 0.282/0.066 s/CPU-s):

| metric | 0.4.9 | 0.4.11 | change |
|---|---|---|---|
| cold image bytes | 8,426,045 | 8,422,068 | −3,977 B (−0.05%) |
| incremental update-transfer bytes (2 rounds) | 586,045 | 585,049 | −996 B |
| cold backup wall / CPU-s | 0.28 / 0.07 | 0.19 / 0.09 | CPU +39% |
| restore latest wall / CPU-s | 0.05 / 0.02 | 0.05 / 0.02 | 0.00 / 0.00 |

The 0.4.11 `balanced` profile adds the 8 MiB solid-window pass at ZSTD
quality 6 (limnifs#637), which is the measured create-CPU increase on
this corpus; the image saving is muted on the synthetic corpus. The
corpus does not contain PDFs, deflate streams, JPEGs, ML checkpoints
or mixed source trees, so the 0.4.10/0.4.11 unified-omnizip codec fixes
(PPMd7, FLAC, Deflate64, Brotli, GLZA, LZ4/libdeflate), max-ratio
warm-start gating, shuffle+xz item_size 2/8, precomp-deflate predictor
coverage/PNG IDAT, progressive JPEG and balanced solid-group gains are
not exercised here (no fabricated numbers).

### Active vs archive profile (16 MiB profile-comparison corpus)

From the `limnium[balanced]` / `limnium[archive]` rows in
`2026-12-31.json` (2 incremental rounds):

| profile | cold backup wall / CPU-s | cold image bytes | incr Δ bytes | restore latest wall / CPU-s |
|---|---|---|---|---|
| `balanced` (active default) | 0.19 / 0.09 | 8,422,068 | 585,049 | 0.05 / 0.02 |
| `archive` (archive-tier default) | 0.30 / 0.65 | 8,393,335 | 1,385,129 | 0.08 / 0.04 |

`archive` (ratio-tier `max-ratio` with 4 MiB LMSK frames) creates at
~7× the CPU of `balanced` on this mixed corpus (0.65 s vs 0.09 s, down
from ~9× at 0.4.9 as `balanced` gained the solid-window pass), saves
~0.34% image size because half the corpus is incompressible noise
(stored verbatim), and its 128 KiB chunks plus coalesced incompressible
drops re-upload more on small updates (1.32 MiB vs 571 KiB across two
rounds). That is the measured trade-off behind keeping the active tier
on `balanced` and using `archive` only for archive-tier / cold
snapshots; see `docs/retention-tiers.md`.


## Public scorecard

[`bench/SCORECARD.md`](../SCORECARD.md) and
[`bench/scorecard.json`](../scorecard.json) are generated deterministically
from these committed results by `python3 bench/scorecard.py` (checked by
`bench/scorecard.py --check` in `.github/workflows/trust.yml`). The
scorecard reports dedup/compression ratio, incremental transfer, restore
latency, CPU, peak RSS, encryption overhead (`limnium[encrypted]`),
tiering profiles, competitor rows (with the source file and an explicit
different-run warning when applicable), same-run verdicts only, skipped
tools, and honest `not_measured` markers. Methodology and the quarterly
refresh checklist: [`docs/trust/benchmark-methodology.md`](../../docs/trust/benchmark-methodology.md).
