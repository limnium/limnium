# Exceeding iCloud: iPhone/iPad backup, Photos library, and continuous encrypted sync (#94)

Limnium treats iCloud as a baseline, not an out-of-scope differentiator.
You can protect the same three things an iCloud backup covers — device
backups, a Photos library, and continuously synced folders — into a
vault **you own**, with client-side encryption, version history,
verified integrity, and no mandatory cloud account.

Nothing in this feature talks to Apple services, iCloud, or the network:
all three paths are local vault operations on data you already have on
disk (a Finder/iTunes backup directory, a `.photoslibrary` package, and
your own source trees).

## Scope and privacy model

- **Local or user-owned storage only.** Snapshots land in a Limnium
  vault. Where the vault is stored — local NVMe, S3/R2/B2, Glacier
  Deep, a `limnium serve` host — is your choice (tiering, providers,
  cost projections are the existing vault features).
- **No Apple account, no vendor lock-in.** No iCloud sign-in, no
  Apple-proprietary protocol, no upload to a third party. The input is
  whatever Finder/iTunes or the Photos app already wrote locally.
- **Client-side encryption.** Encrypted vaults seal snapshot content
  with the vault master key (`limnium key`, `--identity` /
  `$LIMNIUM_IDENTITY`); device backups, Photos libraries, and
  continuous-sync snapshots all go through the same snapshot write path
  and therefore the same `vault_crypto` sealing. The daemon unlocks the
  master key once at startup from `daemon.json` `identity_key`.
- **Metadata stays in the vault.** Device plist fields (device/display
  name, product type/version/build, UDID, serial, `IsEncrypted`) and
  Photos file names are read locally for inspection and stored inside
  the snapshot itself; nothing is sent anywhere.
- **Honest boundaries.**
  - Encrypted iOS backups are imported as **opaque trees**. Limnium
    does not attempt to decrypt them and does not claim content-level
    metadata; that requires an unencrypted backup (and Apple's own
    `Manifest.db` format, which Limnium never parses).
  - Binary `bplist00` metadata is reported as
    `binary plist unsupported for display metadata`; the tree is
    still snapshotted.
  - The Photos SQLite database (`database/Photos.sqlite`) is counted
    and backed up byte-for-byte but never parsed — no SQLite, no C
    dependencies.
  - This is a **backup/export** path, not an on-device iOS app or a
    Finder mount. Restores are materialized by `limnium restore` /
    `limnium photos export`.

## iOS/iPadOS device backup import

A Finder/iTunes-style local backup directory contains `Info.plist`,
`Manifest.plist`, `Manifest.db`, and a hashed file tree (`xx/<hash>`,
where `xx` is a two-hex-character directory). Limnium detects and
inspects that layout and snapshots the whole directory as one snapshot.

```sh
# Read-only inspection (no vault needed; JSON via global --json).
limnium device inspect ~/Library/Application\ Support/MobileSync/Backup/<UDID> --json

# Snapshot the backup into the vault (default tag `ios-backup`),
# verify it restores byte-for-byte, and report counts/bytes.
limnium device import ~/Library/Application\ Support/MobileSync/Backup/<UDID> \
  --tag iphone --verify sample --sample 8 --json

# Validate a device snapshot restores cleanly (BLAKE3 content + metadata
# checks against the manifest; reused drill primitive).
limnium device verify 1 --sample 8 --json
limnium device verify 1 --full
```

- **Inspection** parses XML `Info.plist` / `Manifest.plist` with a
  small pure-Rust plist reader: device name, display name, product
  type, product version, build version, UDID/unique identifier, serial
  number, and `IsEncrypted`. Binary `bplist00` files produce a clear
  warning (`binary plist unsupported for display metadata: …`) instead
  of failing. It also reports the hashed-tree file count and bytes,
  total files/bytes, and whether `Manifest.db` is present.
- **Import** uses the ordinary `Vault::snapshot` path, so incrementality
  is the existing engine's: unchanged files are carried forward without
  being read, and new content deduplicates against the entire vault
  (including snapshots from other devices and other sources). The
  snapshot records the source path.
- **Restore validation** runs immediately after the snapshot by
  restoring a deterministic sample (default 8 files, seed 42) or every
  file (`--verify full`) into an isolated scratch directory outside the
  vault and comparing each restored file byte-for-byte with the source
  backup tree. `--verify none` skips it; the report then records
  `verification.mode = "none"` and `verified = false`. Scratch
  directories are always removed. A non-zero exit code signals a failed
  validation.
- **Encrypted backups** (`IsEncrypted = true`): the opaque backup tree
  imports and verifies normally; the report carries the warning
  `encrypted backup: content-level metadata requires an unencrypted
  backup; the opaque backup tree is still imported as-is`. No fake
  decryption is attempted.

## Photos/media library backup and export

A `.photoslibrary` package contains `originals/` (the asset files),
`resources/`, and `database/` (the Photos SQLite store).

```sh
# Read-only inspection: asset counts and bytes by extension, database
# presence, resources, totals.
limnium photos inspect ~/Pictures/Photos\ Library.photoslibrary --json

# Snapshot the whole package (default tag `photos`).
limnium photos backup ~/Pictures/Photos\ Library.photoslibrary --json

# Export the whole library, or only the originals/ subtree, with a
# verification report; --overwrite replaces existing destination files.
limnium photos export 1 --dest ~/restored-library --json
limnium photos export 1 --dest ~/restored-originals --originals-only --json
```

- **Inspection** reports `originals/` asset files and bytes by
  lowercase extension (`jpg`, `heic`, `mov`, … or `(none)`),
  `resources/` counts, `database/` file names and bytes (SQLite is
  never parsed), and totals.
- **Backup** snapshots the package directory with the snapshot engine's
  normal incremental/dedup behavior.
- **Export** restores via the existing restore engine (`restore_with`):
  every decoded drop is BLAKE3-verified. With `--originals-only` the
  `originals/` subtree's contents land directly in `--dest` (matching
  `limnium restore <seq> --path originals --to DIR`). Existing
  destination files are skipped unless `--overwrite`. The returned
  verification report checks the materialized tree against the snapshot
  manifest (file count, paths, and sizes); `verified = false` (and a
  non-zero exit) means the export does not match the snapshot.

## Continuous encrypted sync (optional, off by default)

Continuous sync turns the daemon's OS event journal into a debounced
snapshot trigger: instead of waiting only for the periodic RPO timer,
journal activity from our watched source trees triggers a snapshot
after a quiet/idle window. It is **optional and disabled by default**.

```sh
# Enable: snapshot after 30 s of journal quiet (max delay 4x, min
# interval 1x). Accepts RPO literals (`30`, `30s`, `1m`).
limnium schedule --source ~/Documents --continuous 30

# Disable.
limnium schedule --continuous off

# Inspect the live schedule.
limnium schedule --list --json
```

`daemon.json` stores the serde-defaulted `continuous` block:

```json
"continuous": {
  "enabled": true,
  "debounce_secs": 30,
  "max_delay_secs": 120,
  "min_interval_secs": 30
}
```

- **Trigger semantics** (pure helper
  `limnium_core::continuous::decide_continuous_snapshot`): a snapshot is
  due at the earliest of `last_change + debounce_secs` and
  `first_pending + max_delay_secs` (when enabled), never before
  `last_snapshot + min_interval_secs`. With no pending journal entries
  or continuous disabled, the decision is idle. The journal records a
  timestamp per change, so pending entries from a previous daemon run
  are timed from their recorded activity.
- **Watcher wiring.** On a `watch`-feature build (`limniumd` built with
  `--features watch`), enabling continuous sync starts the OS watchers
  automatically even without `--watch` — at daemon start or when enabled
  over daemon IPC (`limnium --daemon schedule --continuous …`). The
  watcher appends changed paths to the journal, the daemon's schedule
  loop evaluates the debounce helper every tick, runs the normal
  per-source snapshot path (carry-forward + dedup), drains the journal,
  and resets the RPO timer. Watchers cover the source list at the time
  they start (restart `limniumd` after adding sources). Without the
  `watch` feature the daemon logs a telemetry warning and periodic RPO
  snapshots continue. Battery/thermal holds in `power_policy` apply to
  continuous-triggered snapshots too.
- **Versioning and conflict semantics.** Every snapshot is immutable:
  a continuous snapshot never overwrites a previous one, so all
  historical versions stay restorable (`limnium versions <path>
  --history`, `limnium diff`, `limnium consolidate` for divergence).
  Restore conflict handling is the existing contract: `limnium restore`
  skips pre-existing destination files unless `--overwrite`; `limnium
  sync --from A --to B` leaves paths removed in `B` in place by default
  (reporting `removed_left`) and only deletes with `--delete`, and
  never touches untracked destination files. When two hosts write into
  one vault, use multi-host mode (`--multi-host`) plus these same
  snapshot/restore rules; no last-writer-wins deletion happens.
- **Bandwidth controls.** Continuous snapshots themselves are local;
  any cloud replication runs through the existing provider router and
  its limits (`limnium schedule --upload-bps`, `--download-bps`,
  `--burst-bytes`, `--pause-window`, and the `cloud_sync` per-run byte
  caps).
- **Client-side encryption.** Snapshots use the vault's existing crypto
  (`vault.key` envelopes, master-key sealing, optional Ed25519 manifest
  signing). `limniumd` unlocks the key from `identity_key`/
  `--identity`; without it, encrypted vaults refuse snapshot/restore.

## Exceed-iCloud checklist

| Capability | iCloud backup | Limnium |
|---|---|---|
| iPhone/iPad backup | Automatic over iCloud, Apple storage | **Import** Finder/iTunes local backup into your vault (`device inspect/import/verify`); restore validation byte-checks the snapshot |
| Photos library backup | Syncs into iCloud Photos | **Snapshot** any `.photoslibrary` package (`photos inspect/backup`); full or `originals/`-only **export** with verification |
| Continuous sync | Yes, proprietary, account-bound | **Optional debounced snapshot mode** driven by the OS event journal (`schedule --continuous`), off by default |
| Storage ownership / tiers | Apple-managed | Local NVMe → S3/R2/B2 → Glacier Deep, or any `limnium serve` host; cost projections (`vault cost`) |
| Mandatory cloud account | Yes | **No** — air-gapped by default; no network path in these features |
| Client-side encryption | iCloud data protection (vendor-held keys) | Keys held by you (`limnium key`); encrypted vaults seal all snapshots locally |
| Sub-file dedup across devices | Per-account blob dedup | Content-defined chunk dedup across snapshots, sources, and devices (identical device backups add zero drops) |
| Version history | 30-day limited (varies) | Every snapshot retained; policy/prune controls (`retention`, `prune`) |
| Integrity & repair | Opaque | BLAKE3 per drop on decode, `verify`/`scrub`/`verify --frames`, Reed-Solomon parity, WORM audit chain |
| Restore validation | None user-visible | Import validation (sample/full byte compare) + `device verify` + fire drills (`drill`) |
| Cost transparency | Opaque tiers | `limnium vault cost`, provider pricing, egress ledger |
| Cross-platform | Apple platforms | macOS, Linux, Windows CLI/daemon |

**Honest gaps.** There is no on-device iOS app or automatic device
backup agent: iOS backups are produced by Finder/iTunes (or another
tool) and ingested locally. Binary plists are not parsed for display
metadata, `Manifest.db` and the Photos SQLite database are opaque
(never parsed), and Messages/contacts export is not implemented.
Encrypted iOS backups stay encrypted (no decryption is claimed).
