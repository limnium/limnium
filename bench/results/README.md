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
  | `config` | corpus size (MiB), incremental rounds, prune keep-latest, mutation model, logical bytes |
  | `hardware` | platform, machine, CPU count, memory, CPU model |
  | `tools` | tool versions for the vault benchmark and squashfs harness |
  | `rows` | one object per measured operation: `tool`, `op`, `wall_s`, `cpu_s`, `uploaded_bytes`, `total_bytes`, `notes`, `measured`, `skipped` |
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

`2026-12-16.json` is the curated structured copy of the bench workflow
run [49729703466](https://github.com/limnium/limnium/actions/runs/49729703466)
artifact (`bench_limnium.md`), recorded on `macOS-26.7.3-arm64` with
LimniFS engine 0.3.68, limnium 0.1.0, restic 0.20.0, borg 1.4.5, and
kopia 0.23.1 (256 MiB corpus, 5 incremental rounds).
