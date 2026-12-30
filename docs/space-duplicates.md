# Limnium space explorer, reclaim simulator, duplicate cleanup, and platform polish (#95, #96, #110, #111, #132, #137)

Foundation for the "exceed DaisyDisk" and "exceed Gemini 2" issues:
core modules [`limnium-core/src/space.rs`](../limnium-core/src/space.rs),
[`limnium-core/src/duplicates.rs`](../limnium-core/src/duplicates.rs),
[`limnium-core/src/junk.rs`](../limnium-core/src/junk.rs), and
[`limnium-core/src/trash.rs`](../limnium-core/src/trash.rs),
the `limnium space`, `limnium reclaim`, and `limnium duplicates` CLI
commands, and daemon IPC endpoints for GUI clients (including the
confirmed safe-cleanup workflow).

> **Safety first.** Nothing in these commands deletes data automatically.
> `reclaim simulate` is read-only; `reclaim cleanup` / `duplicates cleanup`
> only write a plan (and optionally a vault snapshot); the only command
> that moves files is `reclaim execute`, which requires the plan's
> confirmation token and moves files to Trash through the platform-native
> Trash API when available (macOS `NSFileManager` shim; Linux
> freedesktop.org Trash specification; Windows Recycle Bin via
> `SHFileOperationW`) with a same-volume rename fallback, never deletes
> them. Exact duplicates are the only auto-selectable
> cleanup candidates (Trust law). The same flow is available over daemon
> IPC (`--daemon reclaim cleanup|execute|undo`, `--daemon duplicates
> cleanup`), where the daemon revalidates the plan digest, confirmation
> token, and every file before moving anything; the GUI drives that same
> flow and requires an explicit exact-plan-id confirmation.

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

# Discover well-known local Photos/Music libraries under a home directory:
limnium space libraries --json       # existing Photos Library / Pictures / Music paths
limnium space libraries --home /Volumes/Lake/Users/lake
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
- `privilege_hint`: present when `errors` include permission-denied
  paths (Unix `EACCES`/`EPERM`, Windows access denied). It is a
  deterministic message telling the user to re-run with elevated
  permissions (`sudo` on macOS/Linux, Run as Administrator on Windows);
  Limnium never escalates privileges implicitly — the opt-in privileged
  scan flow below is the only elevated path.

### Opt-in privileged scan (#160)

`limnium space scan` stays unprivileged by default. When a scan reports
permission-denied paths, an explicit elevated re-scan is available:

- **macOS app:** the Live disk panel shows **Scan as administrator…** when
  the live scan report has permission-denied errors (`report.errors` /
  `privilege_hint`) and the bundled `LimniumPrivilege.dylib` shim is
  available. Clicking it presents the standard macOS administrator
  authorization dialog (Authorization Services `kAuthorizationRightExecute`),
  then runs the bundled read-only helper
  `Contents/Helpers/limnium space scan --json-out <temp file> … -- <path>`
  with an explicit argv vector (no shell). The temp report is parsed and
  deleted; the report is marked **ELEVATED SCAN — read-only** in app state
  (`space_scan_elevated`) and UI. Cancelling the dialog, or a
  missing/unavailable shim, shows a toast and keeps the previous results.
  Credentials are never logged or persisted (a fresh AuthorizationRef per
  call, freed with `kAuthorizationFlagDestroyRights`); no scan mutates the
  vault or live files.
- **macOS/Linux CLI:** run `sudo limnium space scan <path>` (macOS packaged
  app helper: `Contents/Helpers/limnium space scan <path>`). The scan is
  still read-only; Limnium never elevates on its own.
- **Windows:** run `limnium space scan <path>` from an Administrator
  terminal (Run as administrator). There is no in-app elevation flow.

`--json-out <FILE>` writes the same JSON report to a file (atomic replace)
in addition to stdout, in both direct and `--daemon` modes; the macOS
elevated helper uses it to hand the report back. Elevated results are
clearly marked as scanned with elevated privileges; the normal unprivileged
`space scan` behavior is unchanged.

`limnium space history` reads the snapshot catalog (no manifests): each
row carries `delta_logical_bytes` and `delta_files` against the previous
snapshot of the same source; `sources` rolls up first/latest/growth.

`limnium space diff FROM TO` builds on `Vault::diff` (manifest-only):
`top_growth`, `top_removed`, `top_folders` (file deltas aggregated up
the folder tree), `largest_files` of the newer snapshot, and the full
`entries` diff.

`limnium space libraries [--home <dir>] [--json]` is a read-only probe
of well-known local media library directories under the given home
(default `$HOME` / `%USERPROFILE%`): `Pictures/Photos Library.photoslibrary`
and `Pictures` (`kind: "photos"`), `Music/Music/Media` and `Music`
(`kind: "music"`). Entries are `{kind, label, path, exists}` — only
existing directories are returned, sorted by path — wrapped in
`{home, libraries}`. It never parses SQLite, takes the home directory as
an argument (tests use synthetic homes), and is also available over
daemon IPC (`space-libraries`). Scan a discovered library with the
existing commands: `limnium space scan <path>` or
`limnium duplicates scan --path <library>`.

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

# 3. Explicit confirmation moves the listed files to Trash through the
#    platform-native Trash API when available (rename fallback; never
#    delete). Missing/wrong confirmation is refused.
limnium reclaim execute --plan ~/cleanup-plan.json --confirm <plan_id>

# 4. Vault-backed undo: restore the pre-cleanup backup snapshot.
limnium reclaim undo --plan ~/cleanup-plan.json --to ~/restored

# 5. Optional second undo path: files moved to Trash are still in Trash.
```

`limnium reclaim simulate` is available read-only over daemon IPC
(`limnium --daemon reclaim simulate …` / `Request::SpaceReclaim`), and the
full confirmed cleanup workflow is available over daemon IPC too:

- `limnium --daemon reclaim cleanup …` → `Request::SpaceCleanupPlan`
  (`candidates` with per-candidate or default `reason`, optional
  pre-cleanup `backup`/`tag`; with `backup` the daemon snapshots the
  source before fingerprinting candidates; a `dry_run` build adds the
  same note as the direct CLI and skips the snapshot).
- `limnium --daemon reclaim execute --plan … --confirm <plan_id> …` →
  `Request::SpaceCleanupExecute` (the reviewed plan JSON plus the exact
  confirmation token; `--dry-run` and `--trash-dir` are forwarded). The
  daemon re-runs the same core validation: plan integrity, exact
  confirmation, and every listed file's regular-file/size/mtime/content
  fingerprint before any rename, with rollback on a failed move.
- `limnium --daemon reclaim undo --plan … --to <dir>` →
  `Request::SpaceCleanupUndo` (restores the plan's pre-cleanup backup
  snapshot; the reply carries the restore report plus `plan_id` and
  `backup_seq`).
- `limnium --daemon duplicates cleanup …` → `Request::DuplicatesCleanupPlan`
  (live `--path` only; scans, runs `select_exact_cleanup`, and builds the
  plan with the scan's chunk size so the backup's drop ids stay comparable;
  near/perceptual clusters and snapshot copies are never selected).

Plans are stateless JSON: clients pass the reviewed plan back for
execution/undo. A tampered plan (digest mismatch), wrong/missing
confirmation token, or changed listed file is refused by the daemon
exactly as on the direct path, and none of these endpoints delete files
— Trash moves go through the native Trash API when available or a
same-volume rename fallback. The GUI's reclaim panel uses the same
read-only simulation endpoint plus the confirmed cleanup flow.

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
  fingerprint), and only then moves files to Trash. On a failed move it
  rolls back moves already completed (renaming back and removing
  freedesktop `.trashinfo` metadata). Windows Recycle Bin moves have no
  programmatic undo: a failed batch leaves earlier items in the Recycle
  Bin, and the error states how many remain there (restore them from
  Explorer or the plan's vault backup) instead of claiming a rollback.
- Trash implementation:
  - **macOS packaged app**: `packaging/macos/trash/LimniumTrash.m`
    (compiled to `Contents/Frameworks/LimniumTrash.dylib`) calls
    `NSFileManager trashItemAtURL:resultingItemURL:error:` so Finder's
    **Put Back** works; `limnium-core/src/trash.rs` loads it with
    `dlopen()` and falls back to the rename-into-`~/.Trash` path when the
    shim is absent (dev builds/tests) or unavailable.
  - **Linux/Unix (pure Rust)**: freedesktop.org Trash specification —
    `$XDG_DATA_HOME/Trash` (default `$HOME/.local/share/Trash`) when the
    file is on the same filesystem, otherwise `$topdir/.Trash/$uid` (when
    `$topdir/.Trash` is a sticky directory) or `$topdir/.Trash-$uid`.
    Writes an escaped `info/<name>.trashinfo` (`Path=` percent-encoded,
    UTC `DeletionDate=`) before renaming into `files/<name>`; collisions
    use deterministic `.1`, `.2`, … suffixes. A failed rename removes the
    partial `.trashinfo` and leaves the original in place. The native
    path is skipped when the cleanup source looks like a vault.
  - **Explicit `--trash-dir`** keeps the same-volume rename behavior
    (tests use temp trash dirs). Cross-device `--trash-dir` renames fail
    cleanly and roll back; specify a trash directory on the same volume.
  - **Windows (native Recycle Bin)**: `limnium-core/src/trash.rs` calls
    `SHFileOperationW` on a dedicated STA thread (`CoInitializeEx`) with
    `FO_DELETE` and `FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT |
    FOF_NOERRORUI` over a double-NUL-terminated UTF-16 path buffer, then
    checks the shell return code and `fAnyOperationsAborted`. The shell
    does not report the generated `$R…` name, so `CleanupMove.to` records
    the deterministic marker `$Recycle.Bin` and the original path stays in
    `CleanupMove.from`/`path`. Dry runs validate the plan/files and report
    the same marker without touching disk. A failed batch never claims to
    roll back: earlier items stay in the Recycle Bin (Explorer Restore or
    the vault backup recovers them) and the error says how many. Explicit
    `--trash-dir` still selects the same-volume rename path, and if the
    native API is unavailable the caller keeps the previous `--trash-dir`
    requirement. Windows may permanently remove items its Recycle Bin
    cannot accept (for example files larger than the per-volume allowance
    or volumes with the Recycle Bin disabled), so keep the vault backup;
    Limnium adds no delete step of its own.
- There is no automatic deletion path: only the explicit confirmed
  `reclaim execute` moves files, and it moves them to Trash. Reports and
  audit output record the actual destination path in `CleanupMove.to`.

## Smart junk scanner (#132)

`limnium space junk` is a deterministic, read-only walk over explicit
roots that finds common space hogs so they can be reviewed and safely
cleaned through the existing plan/confirm/undo flow. It never scans an
implicit home directory: at least one `--path` is required.
Permission-denied entries set a deterministic `privilege_hint` in the
report (and as a `privilege hint:` line in text output) telling the user
to re-run with `sudo`/Administrator; no privilege escalation or helper
subprocess is attempted.

```sh
# Read-only discovery across one or more explicit roots.
limnium space junk --path ~/Downloads --path ~/Library/Caches --json

# Filter categories, bound the walk, or skip dot-named entries.
limnium space junk --path ~/Downloads --category logs,installer \
  --max-entries 5000 --max-depth 4 --no-hidden

# Build a reviewable safe cleanup plan for the discovered candidate
# files (single root only), optionally snapshotting the root first.
limnium space junk --path ~/Downloads --min-age-days 30 \
  --large-bytes 100MB --plan-out ~/junk-plan.json --backup --tag pre-junk-cleanup

# Review, then the existing confirmed cleanup flow (unchanged):
limnium reclaim execute --plan ~/junk-plan.json --dry-run
limnium reclaim execute --plan ~/junk-plan.json --confirm <plan_id>
limnium reclaim undo --plan ~/junk-plan.json --to ~/restored

# Daemon IPC parity (`Request::SpaceJunk`, cmd `space-junk`):
limnium --daemon --json space junk --path ~/Downloads --min-age-days 30 --large-bytes 100MB
limnium --daemon space junk --path ~/Downloads --plan-out ~/junk-plan.json --backup
```

Options: `--path DIR` (repeatable, required), `--min-age-days N`
(default 30; `0` disables the age gate), `--large-bytes SIZE` (default
100 MiB; parsed like `--free`, e.g. `100MB`, `1GiB`), `--max-entries N`,
`--max-depth N`, `--category NAME` (repeatable/comma-separated; empty =
all categories), `--no-hidden`, `--plan-out FILE`, `--backup`, `--tag TAG`
(default `pre-cleanup`), `--now-ms MS` (override the clock for
deterministic output), plus the global `--json` / `--daemon` flags.

### Categories (deterministic wire names)

| category | matched (path-segment / extension heuristics) | age gate |
|---|---|---|
| `cache` | directories named `cache`, `caches`, `.cache`, `.caches` (case-insensitive) | none |
| `temp` | directories named `tmp`, `temp`, `.tmp`, `.temp`; files ending `.tmp` / `.temp` | none |
| `logs` | directories named `log`, `logs`, `.log`, `.logs`; files ending `.log` or `.log.<digits>` | none |
| `installer` | files ending `.dmg`, `.pkg`, `.mpkg`, `.iso`, `.msi`, `.zip`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tbz2`, `.tar.xz`, `.txz`, `.xz`, `.7z`, `.deb`, `.rpm` | mtime at least `min_age_days` old |
| `old_large` | regular files at least `large_file_bytes` large | mtime at least `min_age_days` old |
| `empty` | zero-byte regular files and directories with no entries | none |

Classification is deterministic and priority-ordered (`cache`/`temp`/
`logs` directory names, then `temp`/`logs` files, then `installer`, then
`old_large`, then `empty`). A matched cache/temp/log directory is
reported as one directory entry whose `size_bytes` aggregates the regular
files underneath (symlinks skipped and reported); its inner paths are not
emitted separately. `min_age_days` applies only to the age-gated
`installer` and `old_large` categories; when a file has no readable
mtime it never qualifies as age-gated.

Report shape (`JunkReport`):

- `roots`: canonical scan roots (sorted, unique).
- `now_ms`, `min_age_days`, `large_file_bytes`: the effective inputs.
- `entries`: sorted by category order (`cache`, `temp`, `logs`,
  `installer`, `old_large`, `empty`), then relative `path`, then `root`.
  Each entry carries `path` (relative to its root, `/`-separated),
  `root`, `category`, `size_bytes`, optional `modified_ms`, `reason`,
  and `is_dir`.
- `categories`: per-category `{category, count, bytes}` rows in the fixed
  category order (zero rows included), plus `total_entries` and
  `total_reclaimable_bytes`.
- `truncated` / `depth_limited`: set when `--max-entries` stopped the
  walk or `--max-depth` skipped a subdirectory. `max_entries` counts
  filesystem entries visited (including entries inside a measured junk
  directory); an exact budget is not reported as truncated.
- `skipped_symlinks`: count of symlinks skipped (never followed).
- `issues`: sorted `{path, kind, error}` rows; `kind` is `unreadable`
  (read_dir / lstat failure) or `symlink_skipped` (also counted in
  `skipped_symlinks`).

### Safety boundaries

- **Read-only.** Scanning never deletes, moves, or writes anything.
  `--plan-out` only builds a plan; moving files still requires
  `reclaim execute --confirm <plan_id>`, and undo restores the optional
  vault backup snapshot.
- **Explicit roots only; symlinks never followed.** Symlink roots are
  refused; symlink entries are skipped and reported (`issues` +
  `skipped_symlinks`). Unreadable entries are recorded in `issues`
  instead of aborting the rest of the tree.
- **Bounded.** `--max-entries` bounds total work across roots (stops
  early, sets `truncated`); `--max-depth` bounds descent into unmatched
  subdirectories. A matched junk directory is still measured in full
  when its own depth is allowed, subject to `--max-entries`.
- **Planning confines candidates to the root.** `--plan-out` requires
  exactly one `--path` (clear error otherwise); a multi-root report is
  refused by the planner as well. Only regular-file entries become
  candidates — directory entries (`cache`/`temp`/`logs` dirs, empty
  dirs) are reported but not plannable, because the existing cleanup
  plan API moves regular files only. Candidate paths are relative to
  the root and revalidated by `build_cleanup_plan`
  (`space::build_cleanup_plan` / `plan_cleanup_with_backup`): every file
  must resolve inside the canonical root, be a regular non-symlink file,
  and gets the plan's usual size/mtime/content-fingerprint checks.
- **Atomic plan file.** `--plan-out FILE` writes the pretty-printed
  `CleanupPlan` JSON to a sibling temp file and renames it over the
  destination, so a crash never leaves a truncated plan behind. stdout
  carries `{"report": <JunkReport>, "plan": <CleanupPlan>}` when
  `--plan-out` is used (the bare report otherwise).
- **Backup before cleanup.** `--backup` requires `--plan-out`; the
  single root is snapshotted into the vault before the file list is
  fingerprinted so `limnium reclaim undo --plan <file> --to <dir>`
  restores the pre-cleanup state.
- **Daemon IPC parity.** `Request::SpaceJunk` (`space-junk`) carries
  serde-defaulted fields for roots/options plus `plan`, `backup`, `tag`
  and `now_ms`. The daemon runs the same core scan; with `plan` it
  returns `{report, plan}` and performs the pre-plan backup when
  `backup` is set (reusing the existing vault handle); the client writes
  `--plan-out` atomically from the reply. `--backup` without
  `--plan-out` and multi-root planning are refused on both paths.

### Residual gaps

- Heuristics only: classification is path-segment/extension based (no
  content inspection, no application-specific rules, no user-defined
  patterns or ignore list); `installer`/`old_large` use mtime only.
- Whole-directory cleanup is not automated: cache/temp/log/empty
  directory entries are reported for review but the cleanup plan API
  moves regular files only.
- No scheduled/watcher junk scans yet. The GUI junk screen (#158) lives in
  Review → smart junk & old large files (scan form, category toggles,
  candidates with Quick Look/Reveal, and the confirmed plan → Trash → undo
  flow over the same `space-junk` IPC).
- Non-UTF-8 names are lossy in report path strings; hardlinked files are
  counted per path inside directory aggregates; `--max-depth` does not
  bound size measurement of an already-matched junk directory (bounded
  by `--max-entries`).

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

### AI-assisted review and organization (opt-in, advisory)

`limnium ai duplicates --path <dir> [--dry-run] [--json]
[--review-out FILE]` runs the same read-only scanner and sends a
bounded cluster digest (ids, kinds, evidence, policy suggestions and
member paths/sizes/timestamps — never file contents) to an
`OpenAI`-compatible endpoint you explicitly configure with
`limnium ai config`. The model reply is validated strictly against the
exact sent cluster/member universe; suggestions are advisory and carry
`trust: "exact"` (feed the confirmed `duplicates cleanup` flow) or
`trust: "review_required"` for near/perceptual clusters. The command
never deletes or moves files, and `--dry-run` sends nothing.
`limnium ai organize plan|apply|undo` proposes and applies validated
same-root moves with a canonical `plan_id`, a pre-organize vault backup
snapshot, a journal, and a journaled undo (see `docs/ai.md`, linked
below). Configuration, privacy scope, cost reporting and gaps live in
[`docs/ai.md`](ai.md).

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
  GIF, TIFF (including `RGBPalette`), HEIC/HEIF and AVIF still images
  and image sequences (first frame), plus the first keyframe of AV1,
  HEVC, VP9, and H.264 video tracks in ISOBMFF (MP4/MOV) and
  Matroska/WebM, and a 128-bit pitch-contour + loudness-envelope
  fingerprint over audio. PNG
  (palette/grayscale/RGB/RGBA, 8-bit normalized) decodes through the
  pure-Rust `png` crate, JPEG (baseline/progressive) through
  `zune-jpeg`, WebP (lossy VP8, lossless VP8L, and the first frame of
  extended/animated containers) through `image-webp`, GIF (first frame
  of static or animated GIF87a/GIF89a) through `gif`, and TIFF (first
  page of classic little/big-endian or BigTIFF: gray, gray+alpha, RGB,
  RGBA in chunky or planar (`PlanarConfiguration` 2) layouts;
  8/16/32-bit unsigned or 32/64-bit float; LZW, Deflate, PackBits, and
  JPEG-in-TIFF compression) through `tiff` 0.11.3 (MIT, MSRV 1.85).
  TIFF magic bytes (`II*\0`, `MM\0*`, BigTIFF `II+\0`/`MM\0+`) and the
  extension `.tif`/`.tiff` dispatch into the same grayscale-grid hasher;
  planar planes are re-ordered into chunky RGB before hashing.
  TIFF `RGBPalette` (classic or BigTIFF; 1/2/4/8-bit palette samples;
  strips or tiles — `TileWidth`/`TileLength`/`TileOffsets`/
  `TileByteCounts` with edge tiles padded to the tile grid) is decoded
  by reading the IFD through the same `tiff` decoder (which rejects
  palette images in `Decoder::colortype`) and decompressing chunks
  with `flate2`/miniz_oxide Deflate, `weezl` LZW, PackBits, uncompressed
  data, or 8-bit grayscale JPEG-in-TIFF (`Compression` 7: each strip or
  tile is a self-contained single-component JPEG stream decoded through
  `zune-jpeg` into one index per pixel; non-8-bit palette depths,
  multi-component or non-8-bit JPEGs, mismatched JPEG dimensions, and
  `Predictor` 2 with JPEG are rejected cleanly). `Predictor` 2
  (horizontal differencing) is applied at sample resolution per TIFF 6.0
  section 14 for 1/2/4/8-bit palette samples: packed rows are unpacked,
  accumulated modulo `2^bits`, and used as indices (including over
  padded tile rows); the 3 × 2^bits 16-bit `ColorMap` entries are scaled
  by taking their high byte to 8-bit RGB; packed sub-byte rows are
  MSB-first).
  HEIC/HEIF (HEVC `hvc1`) and AVIF (AV1 `av01`) still images decode
  through `heifer` 0.10.1 (MIT OR Apache-2.0, MSRV 1.85,
  `#![forbid(unsafe_code)]`, pure Rust; HEVC in `heifer-hevc-dec` 0.10.1,
  AV1 in `heifer-av1-dec` 0.10.1; no C, no dav1d), single-threaded with
  the shared pixel cap; container crop/rotation/mirror transforms are
  applied and alpha is ignored like PNG/JPEG. ISOBMFF `ftyp` still-image
  and sequence brands (`avif`, `avis`, `heic`, `heix`, `hevc`, `hevx`,
  `mif1`, `mif2`, `msf1`, also in the compatible-brand list) and the
  extensions `.heic`/`.heif`/`.avif`/`.heics`/`.avis`/`.avifs` dispatch
  to that decoder. Image sequences (`.heics`, `avis`, `msf1`, generic
  `mif1` sequence): when `read_info` reports a sequence track with no
  primary still, frame 0 is decoded through
  `heifer::decode_sequence_frame` (HEVC `hvc1`/`hev1` tracks) and hashed
  as an image; AV1 sequence tracks (`avis`) decode frame 0 through
  `heifer-av1-dec` with the container's `av1C` config OBUs. Sequence
  dimensions are checked against the shared pixel cap before decoding.
  Video in ISOBMFF (`.mp4`/`.m4v`/`.mov` extensions or a video `ftyp`
  brand such as `isom`/`mp42`) fingerprints the first sync sample
  (keyframe) of the first supported `vide` track: AV1 (`av01`),
  HEVC (`hvc1`/`hev1`), VP9 (`vp09`), or H.264 (`avc1`/`avc3`).
  AV1 decodes its first displayed picture through `heifer-av1-dec` (the
  `av1C` record supplies config OBUs; the sample supplies frame OBUs);
  HEVC decodes through `heifer-hevc-dec` (`hvcC` parameter sets plus the
  sample's length-prefixed NAL units, `decode_picture` with the shared
  pixel cap); VP9 decodes through `vp9dec` 0.2.0 (MIT, zero
  dependencies, pure Rust, bounded `DecoderLimits`, keyframe color
  bits mapped to H.273 coefficients with limited-range BT.601 default);
  H.264 decodes through `rusty_h264-decoder` 0.17.4 (BSD-2-Clause,
  MSRV 1.85, `forbid(unsafe_code)`, asm and global-alloc features off):
  the `avcC` SPS coded dimensions are checked against the pixel cap
  before decode, and the SPS VUI is parsed for `video_full_range_flag`
  and the `colour_description` primaries/transfer/matrix coefficients
  (plus chroma-location/timing fields); YUV→RGB conversion uses the
  advertised matrix (BT.601/BT.709/BT.2020) and limited/full range via
  `heifer`'s H.273 converter, falling back to limited-range BT.601 when
  the VUI or colour description is absent or matrix is unspecified. HDR
  transfers are tone-mapped before hashing: when H.264/HEVC/AV1 VUI
  colour metadata declares PQ (transfer 16) or HLG (transfer 18) — H.264
  from its parsed VUI, HEVC from the first SPS VUI, AV1 from its
  sequence `color_config` — the raster is linearized with SMPTE ST 2084
  or the BT.2100 HLG inverse OETF plus the 1 000 cd/m² reference OOTF
  (1.0 = 203 cd/m² BT.2408 reference white), BT.2020 / Display P3 D65
  linear primaries are converted to BT.709, an extended-Reinhard tone
  map (white point = the transfer peak: 10 000/203 for PQ, 1 000/203
  for HLG) maps highlights monotonically into 0..=1 without clipping,
  and the result is encoded with the sRGB transfer. SDR transfers (or
  absent/unspecified metadata) keep the direct matrix/range conversion;
  VP9 has no transfer-metadata path (its keyframe colour bits carry
  matrix/range only). All
  formats feed the same rotation-canonical raster hasher and produce
  `kind: video`. Non-supported video tracks are skipped silently (no
  hash, no per-file error); malformed containers or bitstreams are
  per-file errors. Video in Matroska/WebM (`V_AV1`, `V_MPEGH/ISO/HEVC`,
  `V_VP9`, `V_MPEG4/ISO/AVC`; `.mkv`/`.webm` or EBML magic
  `1A 45 DF A3`) is found with a minimal bounded EBML reader (max
  nesting depth 8, max 1,000,000 elements, file bounded by the 64 MiB
  decode cap): the first keyframe (`SimpleBlock` keyframe flag, or a
  `BlockGroup` `Block` without `ReferenceBlock`) is decoded with the
  matching codec decoder through the shared pixel cap —
  `CodecPrivate` supplies `av1C`/`hvcC`/`avcC` when present (AV1's
  sequence header may instead live in the keyframe OBUs). Non-supported
  Matroska/WebM video tracks are skipped silently in the scanner;
  malformed EBML/bitstreams are per-file errors. Image hashes are
  canonicalized over the four
  90-degree rotations (the minimum fingerprint wins), so rotated copies
  hash identically and small resizes remain near; a mean-luma penalty
  (twice the absolute luma delta) keeps inverted images distinct (the
  penalty also applies to video keyframes). Audio decodes through
  `symphonia` 0.6.1 (MPL-2.0, MSRV 1.85, pure Rust, SIMD features off;
  features `mp3`, `flac`, `ogg`, `vorbis`, `isomp4`, `aac`, `alac`,
  `aiff`, `caf`, `adpcm`, `mkv`, `pcm`, `wav`, `all-meta`),
  `symphonia-opus` 0.1.3 (MPL-2.0, MSRV 1.85, `#![forbid(unsafe_code)]`,
  pure Rust, zero C deps; registered at `Tier::Fallback`), and `rustfft`
  6.4.1 (MIT/Apache-2.0, pure Rust): WAV/PCM (including MS/IMA ADPCM),
  MP3, FLAC, Ogg Vorbis, Ogg Opus, Matroska/WebM audio (`.mka`/`.mkv`/
  `.webm` via the `mkv` feature, `symphonia-format-mkv` 0.6.1, MPL-2.0,
  MSRV 1.85, pure Rust; Matroska/WebM routed by track table: supported
  video (AV1/HEVC/VP9/H.264) first, then audio; video-only unsupported
  skipped), M4A/AAC and ALAC
  (`isomp4`), AIFF/AIFC (PCM; AIFF-C `ima4` QuickTime IMA ADPCM and
  `MAC3`/`MAC6` MACE 3:1/6:1 ADPCM are preprocessed in pure Rust into
  mono PCM for the shared pipeline — `ima4`: 34-byte big-endian packets
  per channel of 64 samples; MACE: 2-byte `MAC3` / 1-byte `MAC6` blocks
  per channel of 6 samples with the standard MACE codebooks, 80-bit
  extended sample rate, multi-channel interleaving; COMM
  `numSampleFrames` accepted as packet count (Apple/QuickTime) or
  decoded sample-frame count), and CAF (PCM and IMA4 ADPCM),
  sniffed from `RIFF....WAVE`, `FORM....AIFF`/`FORM....AIFC`, `caff`, `fLaC`,
  `OggS`, EBML magic `1A 45 DF A3`, `ID3`/MPEG sync, audio `ftyp` brands
  (non-audio ISOBMFF `ftyp` brands are excluded so video/image
  containers are not misrouted), and ADTS magic with extension fallback
  (`.wav`/`.wave`, `.mp3`, `.flac`, `.ogg`/`.oga`, `.opus`, `.m4a`,
  `.aac`, `.aif`/`.aiff`/`.aifc`, `.caf`, `.mka`, `.mkv`, `.webm`).
  Audio is downmixed to
  mono, linearly resampled to 8 kHz, cut into 16 segments, and analyzed
  with 1024-point Hann FFTs to derive 64 bits of transposition- and
  volume-invariant pitch contour plus 64 bits of normalized loudness and
  interval direction. Audio, image, and video fingerprints carry a media
  kind and never cluster with each other (`distance` is `u32::MAX`
  across kinds). All image/audio crates are permissive
  (MIT/Apache-2.0/BSD/MPL-2.0/Zlib), MSRV 1.85, and pull no C
  dependencies. Formats are detected from magic bytes first; the file
  extension is only a fallback for malformed payloads. Animated
  WebP/GIF and HEIC/HEIF/AVIF image sequences hash their first frame
  only. Pigeonhole band bucketing finds candidates within
  `--perceptual-distance` (default 24; 128-bit Hamming plus the
  image/video mean-luma penalty); decode caps: 64 MiB file, 16M pixels
  (checked from the container/frame header before pixel decode for
  HEIF/AVIF stills and sequences plus AV1/HEVC/VP9/H.264 video, with
  VP9 `DecoderLimits` and H.264 SPS dimensions checked before decode,
  and the keyframe sample is bounded by the file cap), Matroska/WebM
  EBML parsing bounded at nesting depth 8 and
  1,000,000 elements, audio analysis capped at 30 s / 2M decoded samples /
  384 kHz / 32 channels (shared by all audio formats), plus decoder
  allocation limits. Disable with
  `--no-perceptual`. **Still out of scope (honest gaps):** other AIFF-C
  compression types (e.g. `QDM2`/`Qclp`/`agsm`; `ima4`, `MAC3`, and
  `MAC6` are supported); VP9 has no transfer-metadata path (keyframe
  colour bits carry matrix/range only, no HDR tone map); HDR tone
  mapping uses a deterministic extended-Reinhard luma map (no BT.2390
  EETF or gamut mapping beyond BT.2020/P3→BT.709 linear conversion).
  Codec evaluation for #133: `rav1d` 1.1.0 is BSD-2-Clause
  and MSRV 1.79 but exposes only an `unsafe` C ABI (no safe Rust API,
  and its default `asm` feature needs NASM/cc); `oxideav-avif` 0.0.16
  delegates AV1 pixels to `oxideav-av1`, whose decoder pipeline is still
  an unwired scaffold; `av1oxide` 0.6.2 declares MSRV 1.100.1;
  `avif-decode` 3.0.0 declares MSRV 1.98 (and enables `rav1d` asm on
  x86) while 1.x uses C `aom-decode`; `zenavif` and `heic` are
  AGPL-3.0-only; `heic-decoder`, `zune-heic`, `avif-rust`, and
  `rust_h265` declare MSRV 1.88–1.90; `heifer` 0.10.2+ declares MSRV
  1.88. The compliant pure-Rust paths at MSRV 1.85 are `heifer` 0.10.1 +
  `heifer-av1-dec` 0.10.1 (AV1/HEVC stills and HEVC sequences, plus
  `heifer-hevc-dec` 0.10.1 for HEVC video keyframes), `vp9dec` 0.2.0
  (MIT, zero dependencies, no C/FFI), and `rusty_h264` 0.17.4
  (BSD-2-Clause, pure Rust, `forbid(unsafe_code)` shipped builds;
  `rusty_vp9` 0.4.0 is an alternative Apache-2.0 zero-dependency VP9
  decoder with MSRV 1.85). For Opus, `symphonia-opus` 0.1.3 is
  MPL-2.0, MSRV 1.85, `#![forbid(unsafe_code)]`, pure Rust with zero C
  dependencies, and registers a Symphonia 0.6 `OpusDecoder`; alternatives
  `opus-pure` 0.2.6 (MSRV 1.88) and `opus1` 0.3.0 (MSRV 1.98) exceed
  MSRV 1.85.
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
  the same `--chunk-kb` used for `backup` (a profile's own chunker
  applies when `--chunk-kb` is omitted: 64 KiB average for the
  `balanced` active-tier default, 128 KiB for the `archive`/`max-ratio`
  ratio tier, 256 KiB for `max-speed` and the live duplicates scan
  default), and avoid snapshot profiles whose whole-file/segmented
  categorizers bypass the normal chunker if you expect drop-id overlap.
  Vault-only exact grouping compares the recorded ordered drop lists
  exactly; snapshots written with different chunk sizes will not be
  grouped as exact even if their plaintexts match.

## Recurring duplicates monitor and alerts (#96, #111)

The daemon can run the same live duplicate scan on a schedule and raise
an alert when a new cluster appears. It is **opt-in and off by default**
(`daemon.json` `duplicates_monitor`; older configs load disabled), and
it **never deletes or moves files** — cleanup stays the explicit
confirmed `reclaim execute` / `duplicates cleanup` flow.

```sh
# Configure: enable at 1h, scan two folders, skip <1MB, cap files/run.
limnium schedule --duplicates-monitor 1h \
  --duplicates-path ~/Pictures --duplicates-path ~/Downloads \
  --duplicates-min-size 1MB --duplicates-max-files 20000

# Inspect / disable (the monitor config is part of `schedule --list` JSON).
limnium schedule --list --json
limnium schedule --duplicates-monitor off

# One-shot tick (direct, or --daemon for IPC parity). Respects the
# configured interval unless --force is given; --json is deterministic.
limnium duplicates monitor --json
limnium duplicates monitor --force --json
limnium --daemon duplicates monitor --force --json
```

Configuration fields (`DuplicatesMonitorConfig`, all serde-defaulted):

| field | default | rule |
|---|---|---|
| `enabled` | `false` | opt-in |
| `interval_secs` | `3600` | at least `60` |
| `paths` | `[]` | at least one path when enabled |
| `min_file_size` | `0` | files below are skipped |
| `include_perceptual` | `true` | pure-Rust perceptual image, video-keyframe, and audio hashing |
| `max_files` | `20000` | bounded scan (`null` = unbounded) |

Behaviour (deterministic; `now_ms` is injectable in core/daemon tests):

- **Due / idle.** A tick is due when `last_run_ms` is absent or
  `now_ms - last_run_ms >= interval_secs * 1000`. Idle ticks do not scan,
  do not touch state, and return `due: false, ran: false`.
- **Baseline first.** The first successful scan records every cluster
  as known and reports `first_run: true, new_clusters: 0`; no alert is
  raised. A failed initial scan (for example a not-yet-mounted path) does
  not establish the baseline, so the next successful scan is still the
  silent baseline.
- **New-cluster alerts.** Cluster keys are deterministic digests over
  the cluster kind and its sorted member identities (origin, source/root,
  path, size, content fingerprint). Only keys absent from the previous
  scan count as new. When new clusters appear the tick returns an
  `AlertEvent` with `AlertKind::DuplicatesFound` (wire name
  `duplicates_found`, title "New duplicates found") whose deterministic
  details carry counts, exact bytes reclaimable, similar potential bytes,
  and capped new cluster keys (never paths or secrets). The daemon
  records it through the existing alert center (`alerts.json`), emits
  `alert`/`duplicates-monitor` telemetry, and delivers it to webhooks
  whose event filter matches (`duplicates_found` or all-events; webhooks
  remain opt-in). Direct `limnium duplicates monitor` runs record the
  alert in `alerts.json` and deliver to configured webhooks synchronously.
- **State.** `<vault>/duplicates-monitor.json` (schema version 1)
  persists `last_run_ms`, sorted known cluster keys, and the last
  successful summary. Writes are atomic (temp + fsync + rename). A
  corrupt or missing state file degrades to defaults; the next
  successful scan re-establishes the baseline silently.
- **Bounded and skip-safe.** Configured paths that are missing,
  symlinks, or not a file/directory are reported in `errors` and
  skipped; the remaining paths are still scanned. A tick that could not
  scan at all still advances `last_run_ms` (no retry storm) and keeps
  the known-cluster baseline. `max_files` and `min_file_size` bound the
  scan; the report carries `scanned_files`, `bytes_scanned`, cluster
  counts, `new_clusters`, `new_cluster_keys`, `bytes_reclaimable`
  (exact only, Trust law), `similar_potential_bytes` (review-only), and
  sorted `errors`.
- **Daemon + IPC.** `limniumd` runs due monitor ticks from its schedule
  loop; status (`Request::Status`) includes a `duplicates_monitor` view
  (config, `last_run_ms`, known cluster count, last summary).
  `Request::ScheduleSet` carries a serde-defaulted
  `duplicates_monitor` partial update (also driven by the
  `limnium schedule --duplicates-monitor/--duplicates-path/
  --duplicates-min-size/--duplicates-max-files` flags over
  `--daemon`), and `Request::DuplicatesMonitorRun { force, now_ms }`
  backs the `--daemon duplicates monitor` one-shot parity (a disabled
  monitor is refused with an explicit error).

## Safety boundaries and non-goals (this change)

- **No automatic deletion, ever.** `reclaim execute` is the only command
  that touches live files; after explicit `--confirm <plan_id>` and full
  revalidation it moves them to the OS-native Trash when available
  (macOS `NSFileManager` shim, Linux freedesktop.org Trash with
  `.trashinfo`, Windows Recycle Bin via `SHFileOperationW`) or via a
  same-volume rename fallback. Cross-device `--trash-dir` renames fail
  cleanly and roll back; specify a trash directory on the same volume.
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
  pure Rust (`aHash + dHash`, rotation-canonical images/video keyframes;
  spectral pitch contour + loudness envelope for audio) with pure-Rust
  PNG/JPEG/BMP/PNM/WebP/GIF/TIFF/HEIC/HEIF/AVIF decoding, pure-Rust
  AV1/HEVC/VP9/H.264 video keyframe decoding (`heifer` 0.10.1,
  `heifer-av1-dec` 0.10.1, `heifer-hevc-dec` 0.10.1, `vp9dec` 0.2.0,
  `rusty_h264` 0.17.4), and pure-Rust
  WAV/PCM/MP3/FLAC/Ogg Vorbis/Ogg Opus/Matroska/WebM/M4A/
  AAC/ALAC/AIFF/AIFC/CAF/ADPCM audio decoding (`tiff`, `flate2`,
  `weezl`, `symphonia` with the `mkv`/`symphonia-format-mkv` feature,
  `symphonia-opus`, `rustfft`).
- **GUI (limnium-app) is a thin IPC client.** The Explorer
  **Live disk** mode (`limnium-app/src/screens.rs`, pure helpers in
  `limnium-app/src/space_ui.rs`) drives `SpaceScan` / `SpaceSnapshot` /
  `SpaceHistory` / `SpaceDiff` / `SpaceReclaim` to show the live scan
  summary (files/dirs/symlinks/hardlinks/logical/unique/allocated),
  top directories, largest files, errors/truncated flags, snapshot
  history, time-travel diff, and the read-only reclaim simulator with
  its cleanup-candidate projection. Live scan rows are actionable: each
  top-directory and largest-file row whose report path resolves to an
  existing path inside the scan root carries compact **Reveal** (via
  `cx.reveal_path`; "Reveal in Finder" on macOS, "Show in file manager"
  elsewhere), **Quick Look** (macOS packaged app: the audited
  `LimniumQuickLook.dylib` shim hosting `QLPreviewView` in an `NSPanel`,
  loaded with `dlopen()` by `limnium-app/src/quicklook.rs`; dev builds
  and non-macOS toast `Quick Look unavailable`), and — for largest
  files — **Open** (`cx.open_with_system`, the platform default app)
  buttons with visible text labels matching the search preview actions.
  `space_ui::resolve_live_path` resolves report-relative paths against
  the scan root (accepting `/` and `\` separators and absolute paths
  only inside the root, refusing `..`, symlinks that escape the root,
  and missing paths); the click handler re-resolves before handing the
  path to the platform and falls back to a toast when it is stale, so a
  nonexistent or escaping path is never revealed. Live duplicate member
  rows on the Review screen get the same **Quick Look** action for live
  members whose path resolves inside their scan root
  (`duplicates_ui::resolve_live_member_path`; snapshot members stay
  immutable text). Snapshot-tree rows stay
  manifest-only text. Permission-denied scan errors show the report's
  `privilege_hint` inline. The live scan and snapshot scan also
  render a **sunburst** from the report's `UsageNode` tree
  (`usage_tree_to_tree_node` → the existing partition/paint widgets:
  logical bytes, deterministic report order, text-labelled summary and
  legend as the accessible twin, graceful empty state). Safe cleanup is
  a two-step confirmed flow: **Build cleanup plan** (optional
  "Snapshot source into vault first" toggle, on by default) shows the
  plan summary (plan id, files/bytes, whether a pre-cleanup snapshot is
  attached) → an explicit **Confirm plan \<id\>** click records that exact
  plan id → only then is **Move files to Trash (confirmed)** offered →
  the execution report appears → **Undo — restore from vault** restores
  the pre-cleanup snapshot into `<home>/Limnium Restore/cleanup-<short
  plan id>` and shows the undo report. Rebuilding a plan always clears
  the confirmation; plans without a vault snapshot cannot be undone
  from the vault (the files remain in Trash). The Review screen's **Live
  duplicates & similarity scan** panel (`duplicates_ui.rs`) drives
  `DuplicatesScan` with live path picker/input, snapshot inclusion,
  min/max size, extension, Jaccard, perceptual toggle, and max-files
  filters; it renders exact/near/perceptual clusters with evidence,
  policy suggestions, per-cluster keep selection (review aid only), and
  a read-only exact-only cleanup preview under the Trust law. Its
  **Build exact-duplicate cleanup plan** button calls
  `DuplicatesCleanupPlan` (exact-only `select_exact_cleanup`, one live
  folder) and runs the same confirm → execute → undo flow. Nothing moves
  without the explicit plan-id confirmation; execution revalidates the
  plan and every file in the daemon and moves files to the OS-native
  Trash when available (renaming fallback; never a delete). Offline
  sample data says `limniumd` is needed and never fabricates a plan or
  report.
- **Now available (previously listed gaps):**
  - **Live-disk Reveal / Quick Look / Open:** Explorer Live disk
    top-directory rows reveal (`cx.reveal_path`) and open the macOS
    Quick Look panel, and largest-file rows reveal, Quick Look, or open
    (`cx.open_with_system`) existing paths resolved safely against the
    scan root; missing, escaping, and out-of-root paths are refused.
    Live duplicate member rows also get Quick Look.
  - **OS-native move-to-Trash:** macOS `NSFileManager` Trash shim
    (`LimniumTrash.dylib`, Finder Put Back), Linux freedesktop.org Trash
    (`.trashinfo` + `files/`, same-filesystem topdir fallback, deterministic
    collision suffixes), and the Windows Recycle Bin (`SHFileOperationW`
    with `FOF_ALLOWUNDO`, deterministic `$Recycle.Bin` report marker,
    honest no-rollback failure reporting) with rename fallback when the
    native API is unavailable; explicit `--trash-dir` stays a rename.
  - **Admin/root scan hints:** `space scan` and `space junk` reports
    carry a deterministic `privilege_hint` when permission-denied paths
    are encountered (re-run with `sudo`/Administrator; no escalation is
    attempted).
  - **Photos/Music library discovery:** `limnium space libraries
    [--home <dir>] [--json]` (and daemon IPC `space-libraries`) lists
    existing well-known Photos/Music library directories. Scanning a
    discovered library still uses `limnium space scan --path <library>` /
    `limnium duplicates scan --path <library>`.
  - **Recurring duplicates monitor:** opt-in daemon schedule
    (`duplicates_monitor` in `daemon.json`), `limnium schedule
    --duplicates-monitor/--duplicates-path/--duplicates-min-size/
    --duplicates-max-files`, one-shot `limnium duplicates monitor
    [--force] [--json]` with `--daemon` IPC parity
    (`ScheduleSet.duplicates_monitor`,
    `Request::DuplicatesMonitorRun`), `<vault>/duplicates-monitor.json`
    state, and `duplicates_found` alerts through the alert center and
    webhooks. Never deletes.
- **Still out of scope (honest remaining gaps for #133/#137):**
  the Windows tray needs an Explorer shell taskbar (Win32
  `Shell_NotifyIconW` + `TrackPopupMenu` in `limnium-app/src/win_tray.rs`,
  graceful no-op otherwise; native Windows notifications ship as WinRT
  toasts with notification-area balloon fallback, and Linux notifications ship
  via `org.freedesktop.Notifications` when a notification daemon is
  present), the Linux tray needs a session bus + SNI host (pure-Rust
  `StatusNotifierItem` + `DBusMenu`), signed/notarized Finder File
  Provider verification (the read-only File Provider appex, app-side
  domain registration via Settings → Finder integration, and the
  metadata-only Spotlight import extension ship; see
  design/app-ux.md §6.7), and full 100k
  release benchmark runs in CI (the
  harness exists and a full run is recorded; see below).
  Supported perceptual formats: HEIC/HEIF and AVIF still images and image
  sequences, AV1/HEVC/VP9/H.264 video keyframes in ISOBMFF and
  Matroska/WebM (with PQ/HLG HDR tone mapping for H.264/HEVC/AV1),
  Matroska/WebM audio, TIFF including planar layouts and palette images
  at 1/2/4/8 bps with strips or tiles, JPEG-in-TIFF palette compression
  and sample-level palette `Predictor` 2, WAV/MP3/FLAC/Ogg Vorbis/Ogg
  Opus/M4A/AAC/ALAC/AIFF/AIFC (incl. IMA4 ADPCM and MACE3/MACE6)/CAF/
  ADPCM audio, WebP, and GIF.
  Daemon IPC endpoints available for GUI clients: `space-scan`,
  `space-history`, `space-diff`, `space-snapshot`, `space-libraries`,
  `space-junk`, `space-reclaim`, `space-cleanup-plan`,
  `space-cleanup-execute`, `space-cleanup-undo`, `duplicates-scan`,
  `duplicates-cleanup-plan`, `duplicates-monitor-run`.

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
  clusters, multi-host open, perceptual PPM/PNG/JPEG/WebP/GIF/TIFF/
  HEIC/HEIF/AVIF (including HEIC and AVIF image sequences) and
  AV1/HEVC/VP9/H.264 video keyframe clustering in ISOBMFF and
  Matroska/WebM (`tests/fixtures/perceptual/`,
  including LZW/Deflate/PackBits/big-endian/BigTIFF fixtures,
  palette TIFFs, and VP9-in-ISOBMFF fixtures
  `gradient-64-vp9.mp4`/`gradient-32-vp9.mp4` wrapping the WebM VP9
  keyframes in minimal `vp09`/`vpcC` ISOBMFF boxes, rotated-image
  clustering, HEIC/HEIF/AVIF resize clustering, unsupported video tracks
  skipped and image/video/audio kind isolation, and malformed
  WebP/GIF/TIFF/HEIF/AVIF/MP4/Matroska per-file errors), synthetic-WAV
  audio clustering (transposed, volume-scaled, reversed melody; compressed
  fixtures under `tests/fixtures/perceptual/audio/` for MP3/FLAC/Ogg
  Vorbis/M4A/AAC, plus #133 fixtures for ALAC/M4A, Ogg Opus, WAV IMA/MS
  ADPCM, CAF IMA4 ADPCM, FLAC-in-MKA, and Vorbis-in-WebM; audio never
  clusters with images), filters, bounds, progress/cancellation.
  AIFF/AIFC PCM buffers (including `sowt`), synthetic AIFF-C `ima4`
  (mono and stereo, encoded from the sine melody in a test helper),
  planar RGB TIFFs, and palette TIFFs (1/2/4/8-bit samples, strips and
  tiled layouts, all compressions, `Predictor` 2 for every packed depth)
  are synthesized at test time (in-test writers); palette JPEG-in-TIFF
  strips and tiles are built from tiny committed grayscale JPEG index
  fixtures (`palette-indices-16x16.jpg`, `palette-indices-8x8.jpg`);
  planar TIFF hashes identically to the chunky raster, and
  VP9-in-ISOBMFF hashes identically to the WebM VP9 keyframe (a unit
  test also rebuilds the minimal `vp09`/`vpcC` container from the WebM
  keyframe and matches the committed fixtures). AIFF-C MACE3/MACE6
  fixtures (`melody-mace3.aifc`, `melody-mace6.aifc`) decode to
  reference sample values and cluster with the melody WAV; H.264 SPS
  VUI parsing, BT.709 full-range conversion math, and the PQ/HLG
  linearization, primaries conversion, extended-Reinhard tone map, and
  sRGB encode math are unit-tested with synthetic SPS NALs (the
  committed H.264 fixtures carry no VUI and retain the limited-range
  BT.601 fallback).
  The #133 fixtures were generated once and committed: HEIC and HEIC
  sequences via `heifer`'s lossless encoder (`EncodeFormat::Lossless`,
  quality 100), AVIF via `ravif` 0.13.0 (quality 90, single-threaded),
  the AV1 MP4 fixtures wrap the AVIF primary item OBUs plus a minimal
  `av01` `av1C`/sample-table `moov` in a hand-built ISOBMFF container,
  the AV1 WebM fixtures wrap the same keyframe OBUs in a minimal
  hand-built EBML container, the AV1 sequence (`avis`) fixtures retag
  the AV1 MP4 fixture with `pict` handler and `avis` brands, the HEVC
  video fixtures wrap the same lossless HEVC sequence track in
  hand-built ISOBMFF (`vide`/`hvc1`) and EBML (`V_MPEGH/ISO/HEVC`)
  containers, the VP9 fixtures encode the gradient with `rusty_vp9`
  0.4.0 (qindex 10) in a minimal EBML `V_VP9` container (plus the
  minimal `vp09`/`vpcC` ISOBMFF counterparts wrapping the same keyframe
  payloads), the H.264
  fixtures encode it with `rusty_h264` 0.17.4 (`EncoderConfig::baseline`,
  QP 10) in minimal ISOBMFF (`vide`/`avc1`) and EBML
  (`V_MPEG4/ISO/AVC`) containers, the Matroska audio fixtures
  (`melody.mka` FLAC, `melody.webm` Vorbis) remux existing audio melody
  streams, the ALAC/Opus/ADPCM/CAF fixtures were encoded from the
  synthetic sine-melody WAV with FFmpeg, and the MACE3/MACE6 AIFF-C
  fixtures were generated once from the synthetic melody with a test-side
  greedy encoder and spot-checked against the reference decoder.
- `limnium-core` unit tests — `perceptual_audio::tests` cover MACE3/MACE6
  reference sample decoding, mono/stereo interleaving, packet-count vs
  sample-frame-count COMM conventions, and truncated-payload errors;
  `duplicates::tests` cover palette TIFF JPEG strips/tiles and malformed
  rejections, packed `Predictor` 2 reconstruction, and the HDR PQ/HLG
  linearization / primaries / extended-Reinhard / sRGB math;
  `libraries::discover_media_libraries`
  synthetic-home discovery (existing only, deterministic path order,
  non-directory skipped); `junk::tests` synthetic trees covering every
  category, age thresholds via `File::set_times` with an injected clock,
  fresh large/installer exclusion, directory aggregates, category filter,
  hidden toggle, bounds/truncation, depth limiting, symlink skip/report
  and symlink-root refusal (Unix), deterministic ordering/repeat scans,
  multi-root merge, and cleanup-candidate/plan construction; `trash::tests`
  cover freedesktop `.trashinfo` escaping, UTC deletion dates, collision
  suffixes, sticky `.Trash/<uid>` vs `.Trash-<uid>` roots, move + rollback,
  a failed-move cleanup (temp HOME/XDG dirs injected via `TrashEnv`),
  Windows Recycle Bin planning/error descriptions (relative and missing
  paths refused, deterministic `$Recycle.Bin` marker); `space::tests`
  cover `privilege_hint` detection (permission vs other errors),
  vault-source detection, an injected-env freedesktop cleanup round trip
  (dry run creates nothing, execute moves + writes trashinfo), and the
  platform-independent Windows Recycle Bin flow with an injected fake
  mover (dry run validates without moving, execute reports moves, a
  mid-batch failure reports how many files remain in the Recycle Bin and
  never claims a rollback); `space_acceptance.rs` also scans each
  discovered library path.
- `limnium-core/tests/duplicates_monitor.rs` — due/idle timing
  (injected clock), silent baseline + new-cluster detection, alert
  details/determinism, sorted cluster keys, state persistence/restart,
  corrupt-state rebaseline, missing/symlink path issues, failed initial
  baseline retry, min-size/max-files bounds, config validation, no
  deletion.
- `limnium-cli/tests/duplicates_monitor_cli.rs` — `schedule
  --duplicates-monitor/--duplicates-path/--duplicates-min-size/
  --duplicates-max-files` roundtrip (direct + `--daemon`), `schedule
  --list` JSON, validation refusals, one-shot `duplicates monitor`
  JSON/text output + alerts.json + state file, daemon baseline via the
  schedule loop, `--daemon duplicates monitor --force` raising a
  `duplicates_found` alert, and IPC due/idle parity; daemon unit test
  drives ticks with an injectable clock (no sleeps).
- `limnium-cli/tests/space_duplicates_cli.rs` — JSON + text CLI
  end-to-end flows, including `space libraries` (synthetic home,
  deterministic order, empty home, `$HOME` default fallback, daemon IPC
  `space-libraries`), `space junk` (categories, category filter, hidden
  toggle, bounds, depth limit, argument validation, atomic `--plan-out`
  with/without backup, then `reclaim execute` confirm/dry-run/Trash move
  and vault undo, plus daemon IPC `space-junk` parity), backup-before-delete, confirm/dry-run
  refusals, Trash move, vault undo, duplicates cleanup trust law and
  cross-snapshot scan; daemon IPC coverage for `space scan/history/diff/
  snapshot/libraries` and `reclaim simulate` (read-only) plus
  `duplicates scan`,
  and the full daemon-IPC safe cleanup round trip: plan build
  (with/without backup), missing/wrong-confirmation refusals, tampered-
  plan refusal, changed-file revalidation refusal, confirmed Trash move,
  vault undo report, and exact-only `duplicates cleanup` (with backup,
  execute, undo).
- `limnium-app` unit tests — `space_ui` / `duplicates_ui` form builders,
  validation, Trust-law labels, keep selection, report JSON parsing,
  `resolve_live_path` (relative/backslash/absolute-inside-root,
  missing, `..`, outside-root absolute, escaping symlink, foreign drive
  prefix), `resolve_live_member_path` (live member resolves; missing,
  out-of-root, and snapshot members are refused), live `UsageNode` →
  sunburst `TreeNode` conversion / partition order /
  accessible label, cleanup plan summary, exact-plan-id confirmation
  gating, execute/undo request builders and report lines,
  `quicklook::tests` (path validation + graceful no-shim fallback);
  `tray::tests` (StatusNotifierItem status/icon/tooltip mapping, DBusMenu
  entries and ids/actions, Pause/Resume + progress visibility, layout tree
  determinism), `statusbar::tests` (cross-platform display/action logic and
  the Linux graceful no-host fallback); `model` request defaults,
  `CleanupFlow` state transitions, and mock-client offline behaviour.

```sh
cargo test -p limnium-core -p limnium-cli --all-features
cargo clippy -p limnium-core -p limnium-cli --all-targets --all-features -- -D warnings
cargo test -p limnium-app
cargo clippy -p limnium-app --all-targets -- -D warnings
```
