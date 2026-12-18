# Space explorer, reclaim simulator, and duplicate cleanup (#95, #96, #110, #111)

Foundation for the "exceed DaisyDisk" and "exceed Gemini 2" issues:
core modules [`limnium-core/src/space.rs`](../limnium-core/src/space.rs)
and [`limnium-core/src/duplicates.rs`](../limnium-core/src/duplicates.rs),
the `limnium space`, `limnium reclaim`, and `limnium duplicates` CLI
commands, and read-only daemon IPC endpoints for GUI clients.

> **Safety first.** Nothing in these commands deletes data automatically.
> `reclaim simulate` is read-only; `reclaim cleanup` / `duplicates cleanup`
> only write a plan (and optionally a vault snapshot); the only command
> that moves files is `reclaim execute`, which requires the plan's
> confirmation token and moves files to Trash (a same-volume rename),
> never deletes them. Exact duplicates are the only auto-selectable
> cleanup candidates (Trust law).

## Live-volume and snapshot space explorer

```sh
# Live directory/volume scan: deterministic tree summary, largest files,
# hardlink-aware unique bytes. Symlinks are recorded, never followed.
limnium space scan ~/Downloads --summary-depth 2 --top 20 --json

# Snapshot-aware views (manifest-only reading; zero slab reads):
limnium space history                # per-snapshot growth + per-source totals
limnium space snapshot --seq 2       # one snapshot's tree in the same report shape
limnium space diff 1 2               # what grew / disappeared, folder deltas, largest files
limnium space overview --path ~/src  # live scan + vault sizes + history + dedup/compression savings
```

`limnium space scan` fields:

- `logical_bytes`: every regular-file path counted once.
- `unique_bytes`: logical bytes attributed once per unique inode
  (hardlink duplicates are counted in `hardlink_duplicates` /
  `hardlink_saved_bytes` and contribute 0 unique bytes).
- `allocated_bytes`: filesystem blocks × 512 on Unix for unique inodes
  (0 in snapshot reports — manifests carry logical sizes only).
- `symlinks`, `symlink` nodes: symlinks are never followed; a symlink
  root is refused.
- `tree`, `top_directories`, `largest_files`: sorted deterministically
  (`logical_bytes` desc, then `path` asc); `summary_depth` controls tree
  nesting; `max_depth` and `max_entries` bound traversal and set
  `depth_limited` / `truncated`.
- `errors`: unreadable paths are reported, never fatal for the rest of
  the tree.

`limnium space history` reads the snapshot catalog (no manifests): each
row carries `delta_logical_bytes` and `delta_files` against the previous
snapshot of the same source; `sources` rolls up first/latest/growth.

`limnium space diff FROM TO` builds on `Vault::diff` (manifest-only):
`top_growth`, `top_removed`, `top_folders` (file deltas aggregated up
the folder tree), `largest_files` of the newer snapshot, and the full
`entries` diff.

## Reclaim simulator

```sh
limnium reclaim simulate \
  --keep-latest 1 \
  --source ~/Downloads \
  --candidate big-old.iso --candidate scratch.log \
  --free 50GB --hot-days 7 --warm-days 30 \
  --json
```

The simulator is always a dry run (`--dry-run` is accepted for
explicitness) and never prunes, tiers, moves, or rewrites anything. It
combines:

- **Retention** — `Vault::prune_preview` under the given GFS policy:
  kept/deleted snapshot sequences, dead drops/slabs, bytes reclaimable
  now (hot slabs) vs deferred behind cold-tier tombstones, restore
  epochs affected/remaining. An empty policy keeps everything.
- **Cleanup candidates** — each candidate is resolved against `--source`
  (if given) and must remain inside it; symlinks, directories, missing
  paths and outside-source paths are rejected; hardlinked candidates are
  counted once.
- **Tier policy** — `Vault::tier_plan_policy_at` projects hot → warm →
  cold transitions and monthly cost before/after (default: the vault's
  configured tier policy; override with `--hot-days`/`--warm-days`).
- **Costs** — current monthly cost from `Vault::costs_at` and a linear
  projected saving from reclaimed slab bytes against priced stored bytes
  (clearly labelled as an estimate).
- **Growth / disk fill** — per-source bytes/day over the last N
  snapshots (`--growth-window`, default 2); with `--free` it projects
  `days_to_full`.

## Safe cleanup workflow (vault-backed backup-before-Trash)

```sh
# 1. Build a plan for explicit candidates, optionally snapshotting the
#    source into the vault first. Nothing is touched.
limnium reclaim cleanup --source ~/Downloads \
  --candidate scratch.log --candidate old.iso \
  --backup --tag pre-cleanup --out ~/cleanup-plan.json

# 2. Review the plan JSON / printed listing and its plan_id.
#    Optional dry run validates files/fingerprints and prints moves.
limnium reclaim execute --plan ~/cleanup-plan.json --dry-run

# 3. Explicit confirmation moves the listed files to Trash (same-volume
#    rename; never delete). Missing/wrong confirmation is refused.
limnium reclaim execute --plan ~/cleanup-plan.json --confirm <plan_id>

# 4. Vault-backed undo: restore the pre-cleanup backup snapshot.
limnium reclaim undo --plan ~/cleanup-plan.json --to ~/restored

# 5. Optional second undo path: files moved to Trash are still in Trash.
```

`limnium reclaim simulate` is also available read-only over daemon IPC
(`limnium --daemon reclaim simulate …` / `Request::SpaceReclaim`);
`cleanup`, `execute`, and `undo` intentionally have no daemon endpoint.
The GUI's reclaim panel uses the same read-only simulation endpoint.

Safety properties enforced by code and tests:

- Plan files are sorted, carry a content fingerprint (BLAKE3 over the
  ordered content-defined chunk hashes), size, mtime, and a deterministic
  `plan_id` computed over source/selector/backup/files/total.
- `--backup` snapshots the source *before* the file list is produced;
  the plan records `backup_seq`/`backup_tag`. `--dry-run` skips the
  snapshot and says so in the plan notes.
- `execute` verifies the plan digest first (tampered plans are refused),
  requires `--confirm <plan_id>`, revalidates every file (regular file,
  not symlink, inside the source, unchanged size/mtime/content
  fingerprint), and only then renames files into the Trash directory.
  On a failed rename it rolls back moves already completed.
- Default Trash directory: `~/.Trash` on macOS, `$XDG_DATA_HOME/Trash/files`
  or `~/.local/share/Trash/files` on Linux; Windows requires
  `--trash-dir`. Tests use a temp `--trash-dir`.
- There is no automatic deletion path: only the explicit confirmed
  `reclaim execute` moves files, and it moves them to Trash.

## Duplicate / similarity discovery

```sh
# Live folders (exact + near + perceptual images):
limnium duplicates scan --path ~/Pictures --path ~/Downloads \
  --min-jaccard 0.25 --chunk-kb 256 --json

# Vault snapshots only, or live + snapshots together:
limnium duplicates scan --from-snapshots --seq 2 --seq 3 --json
limnium duplicates scan --path ~/Pictures --include-snapshots --json

# Filters and bounded scans:
limnium duplicates scan --path ~/Music --extension flac,mp3 \
  --min-size 1MB --max-size 2GB --max-files 10000 --only-exact --json

# Safe cleanup plan from exact-duplicate losers only:
limnium duplicates cleanup --path ~/Pictures --policy newest-wins \
  --chunk-kb 256 --out ~/dups-plan.json
# ...review, then the same confirmed reclaim execute/undo commands.
```

### Clustering and evidence

- **Exact** — full ordered sequence of content-defined chunk hashes
  (BLAKE3 per chunk; same `DropId` identity as the vault). Live files
  are hashed with a streaming FastCDC that is boundary-identical to the
  engine (`duplicates::ChunkSizes`; `--chunk-kb` sets average, with
  `min=avg/4`, `max=avg*4` exactly like `backup`). Vault snapshots use
  the recorded drop lists. Identical content gives identical sequences;
  empty files group by the empty sequence (0 reclaimable bytes).
- **Near** — Jaccard overlap of unique content-defined chunk sets
  ≥ `--min-jaccard`; inverted index + union-find with a
  `max_candidate_pairs` cap. Evidence: shared chunk count, Jaccard
  range, size range.
- **Perceptual** (pure Rust, no C dependency) — 128-bit
  `aHash + dHash` over PNG, JPEG, BMP, PNM (`P2`/`P3`/`P5`/`P6`), WebP,
  and GIF images. PNG (palette/grayscale/RGB/RGBA, 8-bit normalized)
  decodes through the pure-Rust `png` crate, JPEG (baseline/progressive)
  through `zune-jpeg`, WebP (lossy VP8, lossless VP8L, and the first
  frame of extended/animated containers) through `image-webp`, and GIF
  (first frame of static or animated GIF87a/GIF89a) through `gif`. All
  four crates are MIT/Apache-2.0(-or-Zlib), were already in `Cargo.lock`
  via the app's gpui tree, and pull no C dependencies. Formats are
  detected from magic bytes (`RIFF....WEBP`, `GIF87a`/`GIF89a`, PNG,
  JPEG, BMP, PNM); the file extension is only a fallback for missing or
  malformed magic. Animated WebP/GIF hash their first frame only.
  Pigeonhole band bucketing finds candidates within the combined Hamming
  threshold (`--perceptual-distance`, default 24/128); decode caps:
  64 MiB file, 16M pixels, plus decoder allocation limits. Disable
  with `--no-perceptual`. **Still out of scope (honest gaps):** HEIC/HEIF,
  AVIF, TIFF, audio fingerprints, and video fingerprints.
- **Members/ordering** — deterministic: members sorted by path/source/
  sequence; exact clusters by reclaimable bytes desc then path; near by
  max Jaccard desc; perceptual by max Hamming asc. Each report has a
  deterministic report ordering and deterministic cluster ids.
- **Policy suggestions** — `newest-wins`, `largest-wins`, `keep-all`, or
  `decide-later`, with `policy_reason` and `suggested_keep` derived from
  member sizes/mtimes (never an opaque model).
- **Trust law** — only `exact` clusters have
  `auto_selectable: true`. `select_exact_cleanup` (used by
  `duplicates cleanup`) never selects near/perceptual members and never
  selects snapshot members; snapshot copies are immutable history.
  `duplicates cleanup` passes itself to `plan_cleanup_with_backup_options`
  with the scan's chunk size so the pre-cleanup snapshot's drop IDs stay
  comparable with earlier snapshots.

### Cross-snapshot, cross-source, multi-host

- `--from-snapshots` analyzes snapshots across all sources in one vault
  (or `--seq` subset); tags/sources stay attached to each member and in
  evidence.
- `--include-snapshots` adds snapshot records to live roots for
  live↔vault exact/near clusters.
- `--multi-host` opens the vault in the engine's shared multi-host mode
  when reading a shared vault catalog; vault-only scans see snapshots
  committed by all hosts.
- **Chunking caveat (honest scope):** matching a live file to a vault
  drop list relies on identical content-defined chunk boundaries. Pass
  the same `--chunk-kb` used for `backup` (defaults match: 256 KiB
  average), and avoid snapshot profiles whose whole-file/segmented
  categorizers bypass the normal chunker if you expect drop-id overlap.
  Vault-only exact grouping compares the recorded ordered drop lists
  exactly; snapshots written with different chunk sizes will not be
  grouped as exact even if their plaintexts match.

## Safety boundaries and non-goals (this change)

- **No automatic deletion, ever.** `reclaim execute` is the only command
  that touches live files; it moves to a Trash directory via `rename`
  after explicit `--confirm <plan_id>` and full revalidation.
  Cross-device `--trash-dir` renames fail cleanly and roll back; specify
  a trash directory on the same volume.
- **Symlink-safe.** Scan roots, cleanup sources and candidates that are
  symlinks are refused; traversal uses `lstat` and never descends a
  symlink. Symlinks are counted (`space scan`) or skipped (`duplicates`).
- **Hardlink-aware.** `space scan` counts a hardlinked inode once for
  unique/allocated bytes; duplicate scanning skips hardlink aliases so
  they are never suggested as reclaimable duplicates.
- **Never silently delete source or snapshot data.** Cleanup plans only
  target live files; vault snapshots are immutable and are never
  candidate losers. All destructive-looking operations are explicit
  confirmed commands with a decision report; undo is restoring the
  backup snapshot.
- **Bounded work.** `--max-depth` / `--max-entries` (space scan),
  `--max-files` (duplicates), `--max-candidate-pairs` (library option)
  bound work and set `truncated` / `depth_limited`. Chunk hashing is
  streaming (bounded per-chunk memory) and progress callbacks report
  files/bytes done with cancellation.
- **No C dependencies added.** Perceptual hashing is implemented in
  pure Rust (`aHash + dHash`) with pure-Rust PNG/JPEG/BMP/PNM/WebP/GIF
  decoding.
- **GUI (limnium-app) is a read-only IPC client.** The Explorer
  **Live disk** mode (`limnium-app/src/screens.rs`, pure helpers in
  `limnium-app/src/space_ui.rs`) drives `SpaceScan` / `SpaceSnapshot` /
  `SpaceHistory` / `SpaceDiff` / `SpaceReclaim` to show the live scan
  summary (files/dirs/symlinks/hardlinks/logical/unique/allocated),
  top directories, largest files, errors/truncated flags, snapshot
  history, time-travel diff, and the read-only reclaim simulator with
  its cleanup-candidate projection. The Review screen's **Live
  duplicates & similarity scan** panel (`duplicates_ui.rs`) drives
  `DuplicatesScan` with live path picker/input, snapshot inclusion,
  min/max size, extension, Jaccard, perceptual toggle, and max-files
  filters; it renders exact/near/perceptual clusters with evidence,
  policy suggestions, per-cluster keep selection (review aid only), and
  a read-only exact-only cleanup preview under the Trust law. Neither
  panel creates/executes a cleanup plan or moves/deletes a file; safe
  cleanup stays on the confirmed CLI workflow (`reclaim cleanup` /
  `reclaim execute --confirm <plan_id>` / `reclaim undo`).
- **Not in this change (tracked as gaps for #110/#111):**
  sunburst rendering of a live-volume tree (the live view is a text
  summary/rollup list), Finder reveal/Quick Look preview, macOS
  admin/root scanning UX, Photos/Music library-specific discovery,
  HEIC/HEIF/AVIF/TIFF image decoding and audio/video fingerprints (WebP
  and GIF are supported), an OS-level move-to-Trash API wrapper (current
  execute renames into the platform Trash directory), and a recurring
  duplicates monitor/menu-bar watcher. Read-only daemon IPC endpoints are
  available for GUI clients: `space-scan`, `space-history`,
  `space-diff`, `space-snapshot`, `space-reclaim`, `duplicates-scan`.

## 100k-file benchmark

`scripts/bench-space-100k.sh` is the opt-in 100k-file performance
harness (#95, #96, #110, #111). It is not part of default CI: creating
the synthetic tree is intentionally heavy (~0.35 GB of temp disk). The
script is bash 3.2-compatible (macOS `/bin/bash` and Linux), creates a
deterministic tree **only** inside a fresh `mktemp -d` directory, and
its EXIT trap removes only that directory. The tree mixes formats:

| format | count at 100k | content |
|---|---|---|
| `text` | 80,600 | ~500 B text files (every 500th shares content in a 10-group rotation for deterministic exact clusters) |
| `binary` | 15,000 | ~4 KiB binary files |
| `large` | 4,000 | ~60 KiB files (below the 64 KiB FastCDC minimum, one unique chunk each) |
| `images` | 400 | 100 each of PNG/JPEG/WebP/GIF fixtures (`tests/fixtures/perceptual/`) |

```sh
# Build release and run space scan (per-format + whole-tree budgets):
scripts/bench-space-100k.sh

# Also run `limnium duplicates scan` (exact + near + perceptual):
scripts/bench-space-100k.sh --duplicates

# Smoke-test the harness cheaply, or use an existing debug binary:
scripts/bench-space-100k.sh --files 2000 --debug --no-build

# Options: --files N, --duplicates, --debug, --no-build, --bin PATH,
# --keep, --strict (exit 1 when over budget), --help.
```

Documented latency budgets (release build, local SSD, 100k files;
generous ceilings rather than tuned targets):

| workload / format | budget |
|---|---|
| `space scan` text (80,600 files) | 8 s |
| `space scan` binary (15,000 files) | 4 s |
| `space scan` large (4,000 files) | 4 s |
| `space scan` images (400 files) | 2 s |
| `space scan` whole tree, `--json` | 15 s |
| `space scan` whole tree, text | 15 s |
| `duplicates scan` whole tree (`--duplicates`, exact + near + perceptual) | 180 s |
| `duplicates scan` images/png (100 files, `--duplicates`) | 5 s |
| `duplicates scan` images/jpg (100 files, `--duplicates`) | 5 s |
| `duplicates scan` images/webp (100 files, `--duplicates`) | 5 s |
| `duplicates scan` images/gif (100 files, `--duplicates`) | 5 s |

Each row prints measured milliseconds, its budget, and `PASS`/`OVER`.
The script exits non-zero only when a limnium command fails (or when
`--strict` is passed and a budget is exceeded). A debug build or cold
cache can exceed these release-budget ceilings; use the release build
for acceptance runs.

## Tests

Deterministic synthetic fixtures (all unique temp dirs; each test cleans
only its own directory):

- `limnium-core/tests/space_acceptance.rs` — live scan with
  symlinks/hardlinks/empty/nested/bounds; snapshot scan; history;
  time-travel diff/top folders; reclaim simulation (retention, cleanup
  candidates, tier, cost, growth/fill with a fixed clock); cleanup plan
  safety, confirmation, tamper/changed-content rejection, backup and
  vault undo.
- `limnium-core/tests/duplicates_acceptance.rs` — exact/near/empty
  clusters, symlink/hardlink skipping, deterministic ids, policy
  suggestions, Trust-law selection, cross-snapshot and live+vault
  clusters, multi-host open, perceptual PPM/PNG/JPEG/WebP/GIF clustering
  (`tests/fixtures/perceptual/`, including animated GIF first-frame
  handling and malformed WebP/GIF per-file errors), filters, bounds,
  progress/cancellation.
- `limnium-cli/tests/space_duplicates_cli.rs` — JSON + text CLI
  end-to-end flows, including backup-before-delete, confirm/dry-run
  refusals, Trash move, vault undo, duplicates cleanup trust law and
  cross-snapshot scan; daemon IPC coverage for `space scan/history/diff/
  snapshot` and `reclaim simulate` (read-only) plus `duplicates scan`.
- `limnium-app` unit tests — `space_ui` / `duplicates_ui` form builders,
  validation, Trust-law labels, keep selection, and report JSON parsing;
  `model` request defaults and mock-client offline behaviour.

```sh
cargo test -p limnium-core -p limnium-cli --all-features
cargo clippy -p limnium-core -p limnium-cli --all-targets --all-features -- -D warnings
cargo test -p limnium-app
cargo clippy -p limnium-app --all-targets -- -D warnings
```
