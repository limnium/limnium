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
  | `rows` | one object per measured operation: `tool`, `op`, `wall_s`, `cpu_s`, `uploaded_bytes`, `total_bytes`, `notes`, `measured`, `skipped`. Profile-comparison rows use `tool` values `limnium[<profile>]` (e.g. `limnium[balanced]`, `limnium[archive]`) so the regression gate — which filters `tool == "limnium"` — never mixes them into the default-profile phases |
  | `cold_restore_budget` | deterministic 100-file / 10 TiB-simulated cold-restore budget harness row |
  | `squashfs_amp` | squashfs amplification harness rows/versions |
  | `skipped` | every tool or harness that was absent or failed (never fabricated) |

- Newest dated file = the committed baseline. The nightly `bench.yml`
  regression gate compares each fresh run against it and opens/updates
  the `bench-regression` tracking issue when any Limnium phase (cold
  backup, incremental backup total, full verify, prune, single-file
  restore, full restore) is more than 10% slower than the baseline.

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

`2026-12-30.json` is the re-baselined run with LimniFS engine **0.4.9**
(#273), recorded on `macOS-14.1.1-arm64-arm-64bit` (Apple M1 Max,
10 cores, 64 GiB) while the host was heavily loaded (load average
~197); it includes the `limnium[balanced]` / `limnium[archive]`
profile-comparison rows. Competitors (restic, borg, kopia) were not
installed locally and are recorded as skipped. The previous point,
`2026-12-16.json`, is the curated structured copy of the bench
workflow run [49729703466](https://github.com/limnium/limnium/actions/runs/49729703466)
artifact (`bench_limnium.md`), recorded on `macOS-26.7.3-arm64` with
LimniFS engine 0.3.68, limnium 0.1.0, restic 0.20.0, borg 1.4.5, and
kopia 0.23.1 (256 MiB corpus, 5 incremental rounds).

### Before / after (256 MiB corpus, 5 incremental rounds)

Cross-machine comparison (2026-12-16 GitHub Actions runner, engine
0.3.68, old v0.1 default writer vs 2026-12-30 loaded M1 Max, engine
0.4.9, `balanced` active-tier default); wall times are not a controlled
comparison, sizes and transfer bytes are the point:

| metric | before (0.3.68) | after (0.4.9) | change |
|---|---|---|---|
| cold image bytes (vault after first snapshot) | 134,339,600 | 134,674,860 | +0.25% |
| incremental update-transfer bytes (rounds 1-5 sum) | 3,965,944 | 2,006,403 | −49.4% |
| cold backup wall / CPU-s | 1.19 / 1.75 | 1.30 / 1.05 | wall +9.6% (loaded host) / CPU −40% |
| incremental backup wall / CPU-s (5 rounds) | 1.21 / 2.81 | 2.77 / 2.25 | wall +129% (loaded host) / CPU −20% |
| restore latest wall / CPU-s | 0.62 / 0.56 | 0.25 / 0.16 | −59% / −71% |

### Same-machine engine before / after (16 MiB corpus, `balanced`)

Release binaries measured back to back on the same host with the
deterministic 16 MiB corpus (`balanced` profile, 2 incremental rounds):
engine 0.4.0 (pre-bump main binary) → 0.4.9 (`feat/engine-profiles`):

| metric | 0.4.0 | 0.4.9 | change |
|---|---|---|---|
| cold image bytes | 8,425,945 | 8,426,073 | +128 B |
| incremental update-transfer bytes (2 rounds) | 585,817 | 586,084 | +267 B |
| cold backup wall / CPU-s | 0.117 / 0.083 | 0.099 / 0.073 | −15% / −12% |
| restore latest wall / CPU-s | 0.099 / 0.020 | 0.043 / 0.017 | −57% / −15% |

The synthetic corpus is repetitive text + seeded noise; it does not
contain PDFs, deflate streams, JPEGs or ML checkpoints, so the engine
0.4.7+ `precomp-deflate`/`precomp-jpeg` v2, `ml-xform` and corpus
dictionary gains are not exercised here (no fabricated numbers). The
warm-start and transform codecs show up on real workloads, not on this
harness.

### Active vs archive profile (16 MiB profile-comparison corpus)

From the `limnium[balanced]` / `limnium[archive]` rows in
`2026-12-30.json` (2 incremental rounds):

| profile | cold backup wall / CPU-s | cold image bytes | incr Δ bytes | restore latest wall / CPU-s |
|---|---|---|---|---|
| `balanced` (active default) | 0.28 / 0.07 | 8,426,045 | 586,045 | 0.05 / 0.02 |
| `archive` (archive-tier default) | 0.34 / 0.64 | 8,393,335 | 1,385,129 | 0.06 / 0.03 |

`archive` (ratio-tier `max-ratio` with 4 MiB LMSK frames) creates at
~9× the CPU of `balanced` on this mixed corpus, saves ~0.4% image size
because half the corpus is incompressible noise (stored verbatim), and
its 128 KiB chunks plus coalesced incompressible drops re-upload more
on small updates (1.32 MiB vs 572 KiB across two rounds). That is the
measured trade-off behind keeping the active tier on `balanced` and
using `archive` only for archive-tier / cold snapshots; see
`docs/retention-tiers.md`.
