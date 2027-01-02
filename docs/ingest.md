# Verified camera-card and removable-media ingest

Photographers, videographers, and anyone with a camera card or external
drive repeatedly run the same risky sequence: copy files by hand, hope
nothing was missed or changed, format the card, then back it up.
`limnium ingest` makes the copy **provably identical before the media is
reused**: it writes into a dated library layout, hashes every file while
copying, re-reads the copy from disk and compares the hash, never
modifies the source, never overwrites an existing destination file, and
produces a deterministic report.

It is pure Rust and spawns **no subprocesses**: it never calls
`diskutil`, `umount`, or any eject helper, and it never mounts or
unmounts media. Safe-eject guidance is report text only.

## Quick start

```sh
# 1. Ingest the mounted card into your photo library. Files land under a
#    UTC date folder derived from each file's mtime, preserving the
#    card-relative path (DCIM/100CANON/IMG_0001.JPG).
limnium ingest --source /Volumes/CARD --to ~/Pictures/Library --json

# 2. Optional: fix every file under one date folder (for example the
#    shoot date) and run the bounded duplicates engine over the
#    destination to flag near/perceptual clusters.
limnium ingest --source /Volumes/CARD --to ~/Pictures/Library \
  --date 2027-01-02 --near-duplicates --json

# 3. Passing --vault explicitly (or --snapshot) snapshots the destination
#    library into the vault after the verified copy, so the ingested set
#    is protected before the card is reused.
limnium --vault ~/.limnium/vault ingest \
  --source /Volumes/CARD --to ~/Pictures/Library --date 2027-01-02

# 4. Review the report. When it shows zero failed entries and read-back
#    verification for every copied file, eject the card with your
#    operating system's eject control (for example the Finder eject
#    button or `diskutil eject` typed by you, never by Limnium).
```

Destination layout:

```text
<to>/<YYYY-MM-DD>/<relative source path>
```

The date is the source file's mtime in UTC (`2023-11-14` for
`2023-11-14T22:13:20Z`) unless `--date YYYY-MM-DD` overrides it for the
whole run. Directory structure under the source is preserved; empty
directories are not created in the destination.

## What it does

- **Streaming copy with two-pass verification.** Every regular source
  file is first streamed once to compute its SHA-256 (used for exact
  duplicate matching). A new destination file is then created with
  `create_new` (never overwriting an existing path) and written while
  hashing; the file is synced, then re-opened and re-read in full and
  its SHA-256 and byte count are compared with the source hash. Only a
  matching read-back is reported as `copied` with `"verified": true`.
  If the source changed between the hash pass and the copy pass, the
  copy is removed and the entry is `failed` (`source changed during
  ingest`).
- **Source never modified.** Limnium only opens source files for
  reading. Directory symlinks are skipped, not followed. Source mtimes
  are preserved on copied files (best effort; a failed `set_modified`
  adds a deterministic warning, never hides the verified copy).
- **Symlinks and special files are skipped explicitly.** Every skipped
  entry appears in `entries` with `status: "skipped"` and a deterministic
  reason: symlinks (`symbolic link not followed`), sockets/FIFOs/devices
  (`special file not read`), non-UTF-8 paths, or unreadable
  subdirectories. They are counted in `files_skipped`.
- **Exact duplicates already in the destination are recorded, not
  re-copied.** Before copying, existing regular files under `--to` are
  streamed and indexed by SHA-256. If a source file's hash matches any
  existing destination file, the entry is `status: "duplicate"` with
  `destination`/`duplicate_of` set to the lexicographically first
  matching destination-relative path, `verified: true` (content
  equality was proven by hash), and `bytes_copied: 0`. Re-running the
  same ingest is therefore an idempotent duplicate-only pass. Pass
  `--no-dedupe` to skip building the destination index (useful for very
  large libraries); then existing equal files are not detected and a
  fresh collision suffix is used instead.
- **Deterministic collision policy.** If the planned path is already
  taken by different content, the target is suffixed `-1`, `-2`, …
  before the extension (`IMG_0001-1.JPG`, `archive.tar-2.gz`); hidden
  names without an extension get `-1` appended to the stem. Existing
  files are never overwritten, renamed, or deleted. Only a file Limnium
  itself created during a failed copy/verification is removed.
- **Optional snapshot.** With `--snapshot` (or an explicit `--vault` /
  `$LIMNIUM_VAULT`), the destination library root is snapshotted into
  the vault after copying, tag `ingest` (override with `--tag`), and the
  report embeds `snapshot: {seq,tag,source,root,regular_files,logical_bytes}`.
  Pass `--no-snapshot` to suppress the snapshot even when `--vault` is
  explicit. Without a vault flag or `--snapshot`, ingest never opens any
  vault.
- **Optional near/perceptual duplicates.** With `--near-duplicates`, the
  existing duplicates engine scans the destination (bounded to 5,000
  files, deterministic) and the report summarizes near/perceptual
  clusters that contain at least one newly copied file: `{id, kind,
  members (destination-relative, sorted), reclaimable_bytes}` capped at
  50 clusters (`clusters_truncated`). Exact duplicates are already
  handled by the hash index; near clusters stay advisory (Trust law).
- **Deterministic report.** Same source bytes/metadata, destination
  state and options produce identical JSON. No wall-clock timestamps
  are recorded (source mtimes are part of the inputs). Entries are
  sorted by source-relative path; warnings are sorted and deduplicated.
  CLI `--json` prints one report object; human output prints one summary
  line, failures, warnings, snapshot, and safe-eject guidance. The
  process exits non-zero when any entry has `status: "failed"` (JSON is
  still printed; copied entries were verified).

## Report schema (version 1)

```json
{
  "version": 1,
  "source": "/Volumes/CARD",
  "destination": "/Users/me/Pictures/Library",
  "layout": "<YYYY-MM-DD>/<relative source path>",
  "date": "2027-01-02",
  "files_scanned": 3,
  "files_copied": 2,
  "files_duplicate": 1,
  "files_skipped": 1,
  "files_failed": 0,
  "bytes_scanned": 184320,
  "bytes_copied": 180224,
  "bytes_verified": 180224,
  "entries": [
    {
      "source": "DCIM/100CANON/IMG_0001.JPG",
      "destination": "2027-01-02/DCIM/100CANON/IMG_0001.JPG",
      "kind": "file",
      "status": "copied",
      "size": 90112,
      "bytes_copied": 90112,
      "sha256": "…64 lowercase hex…",
      "modified_ms": 1798862400000,
      "verified": true
    },
    {
      "source": "MISC/._IMG_0001.JPG",
      "kind": "symlink",
      "status": "skipped",
      "reason": "symbolic link not followed",
      "size": 0,
      "bytes_copied": 0,
      "verified": false
    }
  ],
  "warnings": [],
  "near_duplicates": {
    "scanned_files": 3,
    "bytes_scanned": 270336,
    "truncated": false,
    "clusters": [],
    "clusters_truncated": false
  },
  "snapshot": {
    "seq": 12,
    "tag": "ingest",
    "source": "/Users/me/Pictures/Library",
    "root": "…64 lowercase hex…",
    "regular_files": 2,
    "logical_bytes": 180224
  },
  "guidance": [
    "Limnium never unmounts, ejects, or modifies the source, and spawns no external commands.",
    "After reviewing this report (prefer zero failed entries and read-back verification for every copied file), eject the card with your operating system's eject control.",
    "Keep the card unchanged until the destination library has a second verified copy or a vault snapshot."
  ]
}
```

Optional fields (`date`, `destination`, `reason`, `sha256`,
`modified_ms`, `duplicate_of`, `warnings`, `near_duplicates`, `snapshot`)
are omitted when empty/absent. Entry `kind` is `file`, `symlink`,
`special`, or `dir`. Entry `status` is `copied`, `duplicate`, `skipped`,
or `failed`.

## CLI reference

```text
limnium ingest --source <MOUNT_OR_DIR> --to <LIBRARY_DIR>
               [--date YYYY-MM-DD] [--near-duplicates] [--no-dedupe]
               [--snapshot | --no-snapshot] [--tag TAG] [--json]
```

- `--source` — mounted card or directory; must be a directory; internal
  symlinks are never followed.
- `--to` — destination library directory (created as needed). Must not
  overlap the source in either direction (source inside destination or
  destination inside source is rejected up front).
- `--date` — strict `YYYY-MM-DD` calendar date (leap years validated);
  defaults per-file to the source mtime's UTC date.
- `--near-duplicates` — run the bounded duplicates engine over the
  destination after copying.
- `--no-dedupe` — skip the destination SHA-256 index.
- `--snapshot` / `--no-snapshot` — force or suppress the vault snapshot;
  an explicit `--vault` or `$LIMNIUM_VAULT` implies the snapshot unless
  `--no-snapshot` is given.
- `--tag` — snapshot tag (default `ingest`).
- `--json` — machine-readable report (deterministic). Without it, a
  human summary is printed; failures exit non-zero.

Core API:
[`limnium_core::ingest::ingest(source, destination, &IngestOptions)`](../limnium-core/src/ingest.rs)
plus [`render_ingest_report`](../limnium-core/src/ingest.rs); attach a
vault snapshot by filling `IngestReport::snapshot` from a
[`SnapshotEntry`](../limnium-core/src/vault.rs).

## Honest limits

- **Hashing is SHA-256** (streaming, two passes for copied files plus
  one read-back). The version-1 report does not include BLAKE3; the
  engine's chunk-level BLAKE3 identity lives in vault snapshots, not in
  this copy report.
- **Destination indexing reads every existing regular file under
  `--to`** once per run. For a multi-terabyte library pass `--no-dedupe`
  (you lose cross-library exact-duplicate detection for that run).
- **Read-back verifies logical bytes, not the physical medium.** Files
  are synced before re-reading, but a failing USB bridge or bad sector
  can still evade a single read; keep the card until a second verified
  copy or vault snapshot exists and run `limnium verify` on the vault
  when the data is in the vault.
- **mtime is UTC-derived and best effort.** Filesystems that do not
  store sub-second or arbitrary mtimes still get the verified bytes, and
  a warning is added if mtime preservation fails. Date-folder layout is
  not based on EXIF.
- **No media ejection or mounting.** Limnium never runs `diskutil`,
  `umount`, or any helper and cannot know whether the OS has flushed its
  own write cache. Use the operating system's eject control after
  reviewing the report.
- **No partial-file resume.** An interrupted copy leaves a cleaned-up
  target in most error paths; if the process is killed mid-write, a
  partial destination file may remain. It is never overwritten on a
  later run (the next run uses a collision suffix), so inspect failed
  entries and remove leftovers yourself.
- **Near-duplicate scan is bounded** to 5,000 destination files by
  default (`--near-duplicates`) and only summarizes clusters touching
  newly copied files; it is advisory, never auto-cleans, and cannot see
  duplicates inside a snapshot until one exists.
- **Snapshot covers the destination library root**, including any files
  already in `--to` (sub-file dedup makes the incremental cost small);
  it does not snapshot the source card itself.
- **No encryption keys or secrets** travel with ingest; the source card
  is read in place and its path appears in reports and warnings.
