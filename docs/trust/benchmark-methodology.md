# Reproducible benchmark methodology and scorecard (#306)

This document describes how Limnium measures itself against open-source
incumbents, how those numbers become the public scorecard, and how the
benchmark is refreshed. The public scorecard is
[`bench/SCORECARD.md`](../../bench/SCORECARD.md), generated from committed
results in [`bench/results/`](../../bench/results/) by
[`bench/scorecard.py`](../../bench/scorecard.py).

## Principles

1. **Every number comes from a committed run.** The scorecard generator
   reads `bench/results/YYYY-MM-DD.json` only. A metric that was not
   measured is shown as `—` / `not_measured`; nothing is estimated or
   copied from marketing.
2. **Absent tools are skipped, never fabricated.** The harness records
   `skipped` entries for tools that are not installed and for failed
   phases. The scorecard lists them.
3. **Same-run comparisons for verdicts.** `win` / `parity` / `gap`
   verdicts are emitted only when the compared rows come from the same
   results file (same machine, same corpus, same mutation sequence). The
   competitor table reports rows from a different run with an explicit
   warning when the baseline did not measure competitors.
4. **Synthetic corpus is labeled synthetic.** The vault harness uses a
   deterministic mixed corpus (compressible text + seeded incompressible
   noise). Engine-level real-corpus compression results belong to the
   `limnifs/limnifs` scorecard and are not restated here.
5. **Host conditions are disclosed.** Hardware, platform, tool versions,
   engine version, and any harness notes are embedded in the results
   file and carried into the scorecard. High host load is noted (wall
   times on a loaded host are not a controlled comparison).

## What is measured

`bench/vault-bench.py` builds one deterministic corpus and runs the same
workload for Limnium and (when installed) restic, borg, and kopia:

- **Cold backup** — first snapshot of the corpus: wall time, CPU-s,
  repository/vault image bytes, uploaded bytes, peak child RSS.
- **Incremental rounds** (default 5) — per round: modify 1 × 4 KiB,
  append 1 × 64 KiB, add 1 × 64 KiB, delete the previous round's added
  file. Records wall/CPU, uploaded bytes (update transfer), image size.
- **Verify** — full verification and a ~1% sample (Limnium also records
  a frame-level LMSK v2 audit); competitors use their own check command
  (`restic check`, `borg check`, kopia). Command names are recorded in
  the row notes.
- **Prune** — keep-latest 3 (restic `forget --keep-last 3 --prune`,
  borg prune + compact when supported, kopia maintenance).
- **Restore** — full latest restore and a single-file path restore
  (Limnium).
- **Peak RSS** — per-child `ru_maxrss` from POSIX `wait4` (normalized to
  bytes; macOS reports bytes, Linux KiB). Windows falls back to no RSS
  and rows omit/zero the field. Older baselines predate the field.
- **Encryption overhead** — the `limnium[encrypted]` phase runs the same
  backup/incremental/restore workload on a vault initialized with an
  X25519 recipient (AEAD drop sealing). The scorecard compares it with
  the plain `limnium` rows from the same run.
- **Tiering / compression profiles** — `limnium[balanced]` (active-tier
  default) vs `limnium[archive]` (archive-tier default, max-ratio with
  LMSK frames) on a 16 MiB profile-comparison corpus: image size,
  incremental transfer, wall/CPU.
- **Dedup / compression ratio** — cold image bytes ÷ logical corpus
  bytes from the same run (reduction percentage).

Separate harnesses provide supporting evidence: `bench/squashfs_amp.py`
(bytes decompressed per useful byte for cold random reads vs SquashFS),
the deterministic cold-restore slab-fetch budget, and
`.github/workflows/bench.yml`'s nightly >10% regression gate against the
newest committed baseline.

## Published artifacts

| Artifact | Role |
|---|---|
| `bench/vault-bench.py` | Harness (Limnium + restic/borg/kopia, profiles, encryption, RSS) |
| `bench/results/YYYY-MM-DD.json` | Raw committed run (newest = baseline) |
| `bench/results/README.md` | Baseline history and before/after analysis |
| `bench/scorecard.py` | Deterministic scorecard generator + `--check` + `--self-test` |
| `bench/scorecard.json` | Machine-readable public scorecard |
| `bench/SCORECARD.md` | Human-readable public scorecard/methodology summary |

The website Benchmarks page is populated from `bench/scorecard.json`
(publishing to `limnium.github.io` is owner-gated). `bench/scorecard.py
--check` runs in `.github/workflows/trust.yml` and fails if the committed
scorecard is stale relative to the committed results.

## Reproduce

```sh
cargo build --release -p limnium-cli
python3 bench/vault-bench.py                      # writes bench_results.json + bench_limnium.md
python3 bench/compare_results.py bench_results.json --baseline-dir bench/results
python3 bench/scorecard.py --check
```

Competitor comparison requires `restic`, `borg`, and `kopia` on `PATH`
(the bench workflow installs them; absent tools are reported as skipped).

## Quarterly refresh checklist

- [ ] Run `cargo build --release -p limnium-cli` on a quiet machine; record host load in notes.
- [ ] Install restic, borg, and kopia so competitor rows are measured.
- [ ] Run `python3 bench/vault-bench.py` and commit the emitted JSON as `bench/results/YYYY-MM-DD.json`.
- [ ] Run `python3 bench/scorecard.py`; commit `bench/scorecard.json` and `bench/SCORECARD.md`.
- [ ] Run `python3 bench/scorecard.py --check` and `python3 bench/compare_results.py <new.json> --baseline-dir bench/results`.
- [ ] Review skipped entries and the scorecard's "Not measured / caveats" section; leave them honest.
- [ ] Update the Benchmarks page on limnium.github.io from the committed scorecard (owner-gated publish).
- [ ] Note any methodology change in this document and bump the scorecard schema if the JSON shape changes.
