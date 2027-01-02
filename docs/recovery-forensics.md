# Recovery forensics: two-Mac disk-recovery workflow

The flagship scenario ([#28](https://github.com/limnium/limnium/issues/28)):
an iCloud mishap wipes one Mac, another is recovered as a flat dump with
recovery-generated names in untrusted order, and today's iCloud copy
still exists. Limnium imports every source into one dedup domain as
tagged snapshots, analyzes duplicates and fragments, reconstructs
original paths and timelines from any path oracle (a Time Machine disk
is gold), and merges into a clean staging tree with a full decision
report. **Sources are never modified and are never deleted from the
vault by any consolidation step.**

Related forensics additions:

- `--recovered` snapshot provenance ([#335](https://github.com/limnium/limnium/issues/335)) —
  recovery names/mtimes are marked untrusted and never win timestamp
  comparisons against trusted snapshots.
- Fragment-aware similarity ([#336](https://github.com/limnium/limnium/issues/336)) —
  containment (`shared / min(drops)`) and ordered prefix/suffix/slice
  fragment relations find truncated and partial files even when Jaccard
  overlap is low.
- Embedded-date timelines ([#337](https://github.com/limnium/limnium/issues/337)) —
  bounded pure-Rust extraction of dates already inside documents and
  media, with per-stamp confidence.
- Reconstruction-aware merge ([#338](https://github.com/limnium/limnium/issues/338)) —
  recovered winners land at reconstructed paths (unmatched files under
  `_unmatched/`), collisions are disambiguated deterministically, and
  the report records every source/target pair.

## 1. Import the three sources

```sh
limnium --vault ~/lake init
limnium --vault ~/lake backup ~/macA --tag macA
limnium --vault ~/lake backup /Volumes/Recovered --tag macB-recovered --recovered
limnium --vault ~/lake backup ~/iCloud --tag icloud-now
limnium --vault ~/lake snapshots
```

A mounted Time Machine disk is the best path oracle. Import one or more
of its snapshots read-only into the same vault (deduplicated against
everything already imported):

```sh
limnium --vault ~/lake import time-machine --repo /Volumes/TimeMachine \
  --into-vault --snapshot 2026-12-29-130000.backup --tag tm-macA
limnium --vault ~/lake snapshots   # note its sequence number; pass it as --oracle
```

### Preflight before large backups

Run a read-only preflight before snapshotting a large or iCloud-backed
source:

```sh
limnium --vault ~/lake backup /Volumes/Recovered --plan --json
```

`--plan` creates no snapshot and writes nothing. It reports regular-file,
directory, symlink and empty-file counts plus logical/allocated bytes;
flags `.icloud` placeholder files, macOS `SF_DATALESS` files and dataless
directory bundles (`EDEADLK` from `read_dir`) that have no local bytes;
samples unreadable entries and special files (sockets, FIFOs, devices)
that can make a snapshot fail; flags a vault directory
inside the source tree; reports vault-volume free space; and classifies
single-snapshot worst-case memory risk (`low`, `moderate`, `high`,
`extreme`) because the current engine write path retains newly stored
compressed slabs in memory until the snapshot artifact is assembled.

The worst-case working set is estimated as `1.25 × logical bytes + 256
MiB` (incompressible output can exceed input size slightly, plus engine
buffers and metadata). The default safe budget is a quarter of physical
RAM clamped to 512 MiB–8 GiB (4 GiB when host RAM is unknown), reported as
`memory_budget_bytes` alongside `system_memory_bytes` and
`memory_budget_exceeded`. **`limnium backup` refuses a source whose
worst-case working set exceeds the budget before any engine write
starts**, so an oversized source cannot drive the machine into swap or
leave partial slabs behind. Raise the budget deliberately with
`--memory-budget SIZE` (for example `limnium backup … --memory-budget
8GB`) only when the host has enough free RAM; otherwise split the source
into smaller snapshots. `suggested_batches` uses a 4 GiB target further
clamped to the safe logical size for the active budget. The refusal
error names both the worst case and the budget.

When a single source exceeds the budget, split it into disjoint snapshots
that preserve the original paths by excluding the other top-level entries
with anchored patterns (see the exclusion rules; a leading `/` anchors at
the source root). For a source containing top-level `A`, `B`, and `C`:

```sh
limnium --vault ~/lake backup ~/Movies --tag movies-a --exclude '/B' --exclude '/C'
limnium --vault ~/lake backup ~/Movies --tag movies-b --exclude '/A' --exclude '/C'
limnium --vault ~/lake backup ~/Movies --tag movies-c --exclude '/A' --exclude '/B'
```

Each snapshot keeps the `~/Movies` root and its exact relative paths, so
restoring all of them (or merging them with `consolidate merge`) yields
the full tree without losing path context. Each excluded set is never
read, so every snapshot stays within the memory budget.

An interrupted or failed backup can leave unregistered content-addressed
slab sidecars (`slab-*.bin`, optional `.ec` parity) and atomic-write
temp files (`.*.tmp`) in the vault even though no snapshot was
committed. Sweep them explicitly (preview first, then execute):

```sh
limnium --vault ~/lake gc --orphans            # preview: counts + bytes
limnium --vault ~/lake gc --orphans --execute  # delete only unreferenced files
```

`gc --orphans` consults the vault index and tombstone manifest, and
never removes a slab or parity sidecar registered to a live slab or
kept on disk by a deferred tombstone. Run it while no backup is in
flight (multi-host vaults expect quiescent writers, like `prune`).

`limnium backup` refuses a source that contains the vault directory.

`--recovered` is stored on the catalog entry (`SnapshotEntry.recovered`),
shown in `backup --json` / `snapshots --json`, survives `limnium copy`
replication, and marks every analyzed member (`FileMember.recovered`).
Without it, a snapshot's files are treated as ordinary trusted metadata.
Sequence numbers are assigned in backup order; the examples below assume
`1 = macA`, `2 = macB-recovered`, `3 = icloud-now` — check
`limnium snapshots` and substitute your own.

## 2. Analyze (pure read)

```sh
limnium --vault ~/lake consolidate analyze --json
limnium --vault ~/lake consolidate analyze --seq 1 --seq 2 --seq 3 \
  --min-jaccard 0.25 --min-containment 0.80 --json
# Scope one top-level folder at a time for very large vaults:
limnium --vault ~/lake consolidate analyze --path Documents --json
```

`--path PREFIX` (repeatable) restricts manifest-relative paths to the
given prefix/subtree; analyze, reconstruct and merge all honor it, as do
the per-file omission accounting in merge. Reports include
`path_prefixes`, `logical_bytes_scanned`, `drops_scanned` and
`estimated_memory_bytes`. A run whose estimate exceeds the host-derived
memory budget is refused before clustering/materialization with guidance
to narrow with `--path` or raise `--memory-budget SIZE`.

- **Exact groups** collapse by manifest content identity (content-defined
  drop sequence or inline bytes). `reclaimable_exact_bytes` reports the
  storage savings of collapsing duplicates.
- **Near clusters** connect files whose drop sets share content:
  - Jaccard overlap `shared / union >= --min-jaccard` (default `0.25`), or
  - containment `shared / min(drops_a, drops_b) >= --min-containment`
    (default `0.80`), which surfaces a short fragment inside a much
    larger original even when Jaccard is below `0.25`.
- Every near cluster reports `min_jaccard`, `max_jaccard`,
  `shared_drops`, `max_containment`, `relation`
  (`prefix-fragment`, `suffix-fragment`, `slice-fragment`, or
  `variant`), and `fragment_pairs`. Relations come from shared chunk ids
  appearing in the same order and as a contiguous run in both files;
  chunk-boundary differences at fragment edges are tolerated.
- `analyze` parses manifests only and writes nothing anywhere.

## 3. Reconstruct paths and timelines

```sh
limnium --vault ~/lake consolidate reconstruct 2 \
  --oracle 1 --oracle 3 --min-jaccard 0.25 --min-containment 0.80 --json
# Multiple recovered batches against shared oracle snapshots:
limnium --vault ~/lake consolidate reconstruct 2 3 \
  --oracle 1 --path Documents --json
```

A single recovered sequence keeps the single-plan JSON shape
(`recovered_seq`, `entries`, …). Passing multiple recovered sequences
prints a batch report with `recovered_seqs`, `oracle_seqs` and one plan
per recovered sequence in ascending sequence order; oracle manifests and
drop indexes are loaded once, and each plan carries its own provenance
and `estimated_memory_bytes`. Recovered sequences cannot also be oracles.

Oracle snapshots are consulted in the order given (a Time Machine
snapshot first, then other trusted copies). Matching runs in this order:

1. **Exact content match** against any oracle → `provenance: known`,
   original oracle path restored, `jaccard: 1.0`, `containment: 1.0`.
2. **Near match** — Jaccard-qualified candidates (`jaccard >=
   --min-jaccard`) rank above containment-only candidates; within a tier
   the stronger score wins, then earlier oracle priority wins. Provenance
   is `inferred`, and the entry carries `jaccard`, `containment`,
   `relation`, `oracle_seq`/`oracle_tag`, and `oracle_size`.
3. **No match** → `provenance: untrusted`, target path
   `_unmatched/<recovered name>`.

Reconstruct is a pure read: it materializes nothing outside the vault.

### Embedded-date timelines

By default reconstruct also reads at most **2,048 candidate files per
run**, each bounded to **16 MiB**, to extract dates already embedded in
the file (no new dependencies, pure Rust):

| Format | Where the date is read from |
|---|---|
| PDF | Info `/CreationDate` and `/ModDate` literals/hex strings and XMP `xmp:CreateDate` / `xmp:ModifyDate` and related tags |
| OOXML (`.docx`, `.xlsx`, `.pptx`, macro variants) | `docProps/core.xml` inside the ZIP container |
| ODF (`.odt`, `.ods`, `.odp`) | `meta.xml` inside the ZIP container |
| JPEG / TIFF / HEIC / HEIF / AVIF | EXIF `DateTimeOriginal`, `DateTimeDigitized`, `DateTime`, with offsets |
| PNG | `eXIf`, `tIME`, `tEXt`/`iTXt` date metadata |
| WebP | EXIF / XMP chunks |
| MP4 / MOV / M4A / 3GP | ISOBMFF `mvhd` creation/modification times |

Each entry includes `timeline_stamps`, a list of provenance-labeled
candidates:

| `kind` | Meaning | `confidence` |
|---|---|---|
| `embedded-created` | creation date embedded in the file content | `known` |
| `embedded-modified` | modification date embedded in the file content | `known` |
| `oracle-mtime` | matched oracle file's filesystem mtime | `known` unless the oracle snapshot is `--recovered` |
| `recovered-mtime` | recovered file's filesystem mtime | `known` unless the snapshot is `--recovered`, then `untrusted` |
| `snapshot-import` | catalog creation time when the snapshot was taken | `known` |

`timeline_ms` (kept for compatibility) picks the first available of:
`embedded-created`, `embedded-modified`, `oracle-mtime`. Unmatched files
have an untrusted path but may still carry a **known** embedded date;
when no date evidence exists `timeline_ms` is `null` — Limnium never
invents a date. The plan reports `embedded_metadata_scanned`,
`embedded_metadata_hits`, `embedded_metadata_skipped`, and bounded
`warnings` (for example an unreadable slab during extraction); a
metadata read failure never fails reconstruction.

Pass `--no-embedded-dates` to skip content reads entirely (manifest-only
reconstruct; `timeline_ms` falls back to oracle mtimes, `null` for
unmatched files). Embedded dates are claims made by file content and
should be corroborated with snapshot history when they matter
adversarially.

## 4. Merge into a clean tree

```sh
limnium --vault ~/lake consolidate merge \
  --policy newest-wins \
  --to ~/staging \
  --reconstruct 2 --oracle 1 --oracle 3
```

- `--policy` is `newest-wins`, `largest-wins`, or `keep-all`. Exact
  duplicates always collapse to one winner; near clusters follow the
  policy. `newest-wins` and `largest-wins` always prefer a trusted
  (non-recovered) snapshot over a recovered one, and recovered mtimes
  never break a tie. `keep-all` keeps every cluster variant.
- `--reconstruct <RECOVERED_SEQ>` makes that snapshot's winners
  materialize at reconstructed target paths; unmatched files go under
  `_unmatched/`. `--oracle` may be repeated; without it every other
  merged snapshot is used as an oracle. The recovered seq must be in the
  merged selection and cannot also be an oracle.
- Omit `--reconstruct` for the legacy flat-path merge.
- Repeat `--reconstruct` for multiple recovered batches (for example
  `--reconstruct 2 --reconstruct 3 --oracle 1`). Each recovered
  sequence keeps its own provenance in the report; `reconstruction` is
  populated for a single recovered sequence and `reconstructions` lists
  every plan when multiple are given. Target collisions are resolved
  deterministically with per-sequence suffixes (`name__s<seq>.ext`,
  then `-2`, `-3`, … in planned target/sequence/path order).
- `--path PREFIX` (repeatable) scopes analysis, reconstruction,
  uncovered-file scans and tree-omission accounting to the same
  manifest-relative subtrees.
- Target collisions (for example two fragments reconstructed to the same
  oracle path under `keep-all`, even from the same snapshot) are
  deterministically disambiguated as `name__s<seq>.ext` then
  `name__s<seq>-2.ext`, `name__s<seq>-3.ext`, … — nothing is overwritten
  silently and same-sequence collisions are handled. Collision detection
  folds Unicode NFKC + lowercase so case- or normalization-variant paths
  (`Docs/Report.pdf` / `docs/report.pdf`, NFC/NFD names) cannot overwrite
  each other on default macOS APFS.
- A non-empty destination is **refused** unless `--force` is passed.
  With `--force`, only materialized target paths are overwritten;
  unrelated files in the destination are never deleted. Target paths are
  validated as relative paths and symlinked directories inside the
  destination are refused, so nothing is written outside `--to`.
- `--no-embedded-dates` skips metadata extraction while reconstructing.

Every merge writes `<dest>/.limnium-merge-report.json` and returns the
same report:

- `materialized_files` and `materialized[]` — per-file audit entries with
  `seq`, `source_path` (vault path), `target_path` (final destination
  path after disambiguation), `size`, `recovered`, and — for reconstructed
  winners — `provenance` and `relation`.
- `decisions[]` — exact/near cluster decisions with `winners`, `losers`,
  and near evidence (`relation`, `max_containment`, `max_jaccard`,
  `fragment_pairs` on the analysis cluster).
- `reconstruction` — the full reconstruct plan (entries, timelines,
  metrics, warnings) when `--reconstruct` was used.
- `metadata_fidelity` — aggregated preserve/unsupported/loss report from
  restoring every materialized file with fidelity reporting enabled;
  loss paths are rewritten to final destination-relative target paths.
- `tree_omissions` and `warnings` — merge writes regular content files
  only: zero-byte files, symlinks, empty directories and special entries
  present in the merged snapshots are counted (directories are created
  only as parents of materialized files). Use `limnium restore <seq>`
  for full-tree restores; `warnings` notes omissions when present.

Losers are never deleted: they remain restorable from the vault
(`limnium restore <seq> --path <path> --to DIR`), which is the undo.
Exact duplicates resolve automatically; near-duplicate and fragment
decisions are recorded for review ([#32](https://github.com/limnium/limnium/issues/32)).

## 5. Verify

```sh
limnium --vault ~/lake verify
limnium --vault ~/lake restore 2 --path f012345.pdf --to /tmp/check
```

`analyze` and `reconstruct` materialize nothing; each source directory
is unchanged; every snapshot still restores byte-exact. Review the
staged tree and its decision report before applying it to a live folder;
take a fresh `limnium backup` of the live folder first so the pre-apply
state is another restorable snapshot. Typical checks:

- `analyze`: every exact group contains the recovered duplicates and
  their `recovered` flags; fragment clusters show `relation` and
  `max_containment >= --min-containment`.
- `reconstruct`: every recovered file is accounted for in
  `matched_exact + matched_near + unmatched`; embedded stamps show
  `known` while recovered mtimes show `untrusted`.
- `merge`: `materialized_files == materialized.len()`; the staged tree
  contains reconstructed paths and `_unmatched/` for orphans; the report
  file parses back equal to the returned report.

## Boundaries and honesty

- Similarity is content-chunk based. A fragment that shares too few
  chunks with its original, or a file recompressed/re-encoded so no
  chunks survive, falls back to `unmatched` rather than guessing.
- Embedded-date extraction covers the formats listed above up to the
  16 MiB per-file and 2,048-file-per-run budgets. Other formats or
  oversized files are left with filesystem/catalog stamps only; skipped
  budget/read failures are counted in `embedded_metadata_skipped`.
- Date parsing is UTC-normalized when a timezone offset is present;
  timezone-less embedded timestamps are treated as UTC.
- No keys, credentials, or source paths outside the given arguments are
  read; IPC requests expose the same consolidated operations to the
  desktop client.

## Library API

`limnium-core` exports `analyze_with_options`, `reconstruct_with_options`,
and `merge_with_options` alongside the compatible `analyze`,
`reconstruct`, and `merge` entry points; types include `AnalyzeOptions`,
`ReconstructOptions`, `MergeOptions`, `ReconstructPlan`, `TimelineStamp`,
`TimelineKind`, `SimilarityRelation`, `MergeReport`, and
`MaterializedEntry`. Acceptance coverage lives in
`limnium-core/tests/consolidate_acceptance.rs`,
`limnium-core/tests/recovery_forensics.rs`, and
`limnium-cli/tests/recovery_forensics_cli.rs`.
