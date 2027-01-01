# Repairing Google Takeout exports

Google Takeout is a data-export tool, not a photo library. A Takeout
archive of Google Photos repeats the same bytes in `Photos from YYYY`
folders and in every album folder, drops capture dates from file
metadata, and stores the real title, description, location and
favourited flag in sidecar JSON files next to each file
(`<file>.json`, or `<file>.supplemental-metadata.json` on newer
exports).

`limnium import takeout` repairs an extracted export into a clean
staging library that you can then back up with Limnium. It is an
offline, read-only transform of the input folder: nothing is uploaded,
nothing is deleted, and the input is never modified.

## Quick start

```sh
# 1. Extract the Takeout zip(s) into one directory, e.g. ~/takeout.

# 2. Repair into a clean staging library.
limnium import takeout \
  --source ~/takeout \
  --to ~/Pictures/GoogleTakeoutClean \
  --json

# 3. Back the clean library up into your vault.
limnium backup ~/Pictures/GoogleTakeoutClean --tag takeout
```

`--source` may be the extracted Takeout directory (containing
`Takeout/Google Photos/` or `Google Photos/`) or the `Google Photos`
folder itself. When a Takeout directory has no `Google Photos` folder
the command stops with an explicit error instead of treating unrelated
Takeout services as photos.

## What it does

- **Exact deduplication across year and album folders.** Media files
  are hashed (SHA-256); copies with identical bytes are collapsed to
  one canonical staged file. A copy in a `Photos from YYYY` folder wins
  over an album-folder copy; otherwise the choice is deterministic
  (shallowest path, then lexicographic path). Album membership from
  every copy is preserved in the report.
- **Capture timestamps.** The staged file's mtime is set from
  `photoTakenTime.timestamp` (falling back to `creationTime.timestamp`)
  when a sidecar provides one; otherwise the source mtime is kept. Pass
  `--no-recover-timestamps` to keep source mtimes for every file while
  still recording the metadata.
- **Metadata preserved in the report.** Title, description, latitude,
  longitude, altitude, favourited flag, album names, every source path
  and every sidecar path are recorded in
  `.limnium-takeout-report.json` at the root of the staging library.
  When copies of the same content carry conflicting sidecars, the
  canonical copy's sidecar wins and a warning names the conflict.
- **Safe walking.** Symlinks, special files, `__MACOSX`, `._*` and
  `.DS_Store` are skipped and reported; only regular files are copied.
  Byte counts and SHA-256 are verified again while copying.
- **Refusal to clobber.** The destination must be new, empty, a
  previous Takeout import directory (has `.limnium-takeout-report.json`),
  or explicitly allowed with `--force`. Existing unrelated files are
  never deleted, even with `--force`. A destination inside the source
  directory is refused.

## Report

The JSON report is deterministic: it contains no wall-clock fields and
the same source plus options produce the same bytes.

```json
{
  "version": 1,
  "root": "/Users/me/takeout/Takeout/Google Photos",
  "destination": "/Users/me/Pictures/GoogleTakeoutClean",
  "media_files": 5,
  "sidecar_files": 6,
  "copied_files": 3,
  "copied_bytes": 45,
  "duplicate_files": 2,
  "duplicate_bytes": 30,
  "timestamps_recovered": 1,
  "albums": [
    { "name": "Trip 2023", "files": 2, "members": ["Photos from 2023/IMG_0001.jpg", "Photos from 2024/IMG_0002.jpg"] }
  ],
  "duplicates": [
    {
      "sha256": "…",
      "bytes": 15,
      "canonical": "Photos from 2023/IMG_0001.jpg",
      "duplicates": ["Trip 2023/IMG_0001.jpg"]
    }
  ],
  "entries": [
    {
      "path": "Photos from 2023/IMG_0001.jpg",
      "sha256": "…",
      "bytes": 15,
      "captured_ms": 1700000000000,
      "title": "Beach",
      "description": "A description",
      "latitude": 22.3,
      "longitude": 114.2,
      "altitude": 10.0,
      "favorited": true,
      "albums": ["Trip 2023"],
      "sources": ["Photos from 2023/IMG_0001.jpg", "Trip 2023/IMG_0001.jpg"],
      "sidecars": ["Photos from 2023/IMG_0001.jpg.json", "Trip 2023/IMG_0001.jpg.supplemental-metadata.json"]
    }
  ],
  "skipped": [
    { "path": "Photos from 2023/metadata.json", "reason": "takeout_metadata" }
  ],
  "warnings": []
}
```

`reason` values in `skipped`: `symlink`, `special`, `takeout_ui`
(`archive_browser.html`), `takeout_metadata` (`metadata.json`),
`orphan_sidecar` (a JSON file that matches no media file).

## Honest limits

- **Exact duplicates only.** Near-duplicates (re-encoded or resized
  copies, burst shots, edited versions) are not auto-resolved; per the
  Trust law, similar files stay separate. Run `limnium duplicates scan`
  over the staged library when you want a perceptual review queue.
- **No EXIF rewriting.** The staged bytes are unchanged; recovered
  capture time is applied to the file mtime and recorded in the report,
  not written into EXIF/XMP. Viewers that read EXIF will still show
  what the original file contained.
- **Albums stay in the report.** The staged tree keeps the canonical
  copy in its original folder (preferring `Photos from YYYY`); album
  copies are intentionally omitted, and album membership is recorded
  as canonical path lists in the report. Nothing creates album folders
  or symlinks in the staging tree.
- **Sidecar matching is by exact file path.** The two Takeout naming
  conventions (`<file>.json` and `<file>.supplemental-metadata.json`)
  are recognized. Truncated sidecar names produced for very long file
  names are not reconstructed; those sides stay orphans and are
  reported.
- **Takeout's other services are out of scope.** Only the
  `Google Photos` tree is processed. For Takeout data from Drive, Keep,
  etc., use the normal filesystem backup or a provider/source
  connector. The command does not download from Google; extract the
  archive first.
- **No destructive cleanup.** The command never deletes source files
  or pre-existing destination files. After you verify the staged
  library and its vault snapshot, removing the original export is your
  decision.
