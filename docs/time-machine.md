# Exceeding Time Machine (#93)

This document maps Time Machine's expected zero-config restore experience
to Limnium's implementation, and lists where Limnium matches or exceeds
it. The actionable parity checklist is at the end.

## Feature comparison

| Capability | Time Machine | Limnium |
|---|---|---|
| Incremental backups | hourly, file-level copy + hard-link farm | RPO-scheduled daemon snapshots; content-defined chunk dedup, unchanged files carried forward by reference |
| Snapshot consistency on APFS | automatic local APFS snapshot integration | opt-in macOS hook (`--apfs-snapshot` / `schedule --apfs-snapshot`) runs `tmutil localsnapshot` before a backup; Linux snapshot sessions (`--linux-snapshot` / `sources.<n>.linux.snapshot`: btrfs ioctl, ZFS/LVM helpers); Windows VSS shadow copies (`--windows-vss` / `sources.<n>.windows.vss`: `required`, `preferred`, `off`); identical vault semantics on every platform |
| Local / network target setup | Time Capsule disks, network shares, external disks | `limnium target add --path <mounted-volume>` (writability probe, `local-dir` provider endpoint, optional scheduled sync); S3/WebDAV via `limnium provider setup`; `limnium serve` endpoints via `limnium target add --serve-url` |
| Credentials | stored in the system keychain by the OS | credential *references* only (`env:VAR`, `file:PATH`, `keychain:SERVICE/ACCOUNT`, provider credential refs); secret values are never written to vault config or reports |
| Browse old versions | Finder "Enter Time Machine", Quick Look preview | GUI Timeline/Search/Explorer over `limniumd` IPC; CLI `search`, `versions --history`, `ls`, `cat`, `diff`, `sync`; read-only WebDAV bridge (`limnium serve --webdav`) for mounting snapshots as Finder volumes; native read-only FUSE mount (`limnium mount <seq\|latest> <mountpoint>`, built with `--features fuse`; Linux/macOS) |
| Restore one file or whole snapshot | Finder restore, Full Disk restore | `limnium restore <seq> --path ... --to ...`; ranged remote restore `limnium restore --from http://...`; delta sync `limnium sync --from A --to B <tree>` |
| Compare versions / preview | Time Machine per-file preview | `limnium diff`, `limnium versions --history`, `limnium space diff`, content search with `--content` |
| Backup exclusions | Options → Exclude from backup (path patterns) | global + per-source path/glob patterns and inclusive min/max file sizes (`limnium schedule --exclude*`, `limnium backup --exclude*`, daemon IPC, Settings → Exclusions); skipped files reported per snapshot |
| Verification | not user-visible; relies on filesystem checks | BLAKE3 drop/frame audits (`limnium verify`, `--frames`, scrub modes), restore fire drills (`limnium drill`, including EROFS export self-verification with `verify_erofs`), EROFS self-verification of `restore --export qcow2\|vhdx`, Reed-Solomon parity repair (`limnium parity`, `limnium repair`) |
| Bootable recovery / Migration Assistant | macOS Recovery + Migration Assistant | `limnium recovery plan`, `limnium recovery bundle --to <dir>` (self-contained kit: binaries, runbook, plan, `SHA256SUMS`, `restore.sh`, `restore.ps1`), `limnium recovery verify <kit>`, `limnium recovery media --image <installer> --device <disk\|file> [--kit-to <dir>]` (plan → exact-id confirm → write → SHA-256 read-back verify of a user-supplied OS installer image to a Unix block device or regular image file, optional kit under `<kit-to>/limnium-recovery`; CLI, daemon IPC, Settings card) |
| Default "set and forget" setup | settings toggle for disks and schedule | `limnium setup --local` preset: local vault, common sources (Documents/Desktop/Pictures when present, or `--source`), 1-hour RPO, GFS retention defaults, health notifications |
| Encryption | FileVault / encrypted backup disk | client-side vault encryption (X25519 envelopes, X25519/Ed25519 identities) with offline identity recovery; encrypted kit runbook never ships key material |
| Deduplication across machines | per-disk hard links | flat content-addressed vault with cross-host dedup (#7), consolidation (#28), and tiering to object storage |
| Migration from existing backups | Time Machine reads only its own backup disk | `limnium import restic\|borg\|time-machine --repo <path> --attach` reads existing restic, Borg 1.x, and Time Machine stores read-only (`ls`/`find`/`cat`/`restore` via `restic:`/`borg:`/`time-machine:` selectors); `--into-vault` re-snapshots content into the vault with content-addressed dedup (#205) |

## Attaching existing Time Machine backups (#205 phase 3)

Limnium can read Time Machine backup stores **read-only** and optionally
import a snapshot into the vault, without abandoning existing history:

```sh
# Attach a mounted Time Machine disk / Time Capsule volume, a *.backup
# directory, or an HFS+ *.sparsebundle / *.backupbundle image.
limnium import time-machine --repo /Volumes/TimeMachine --attach
limnium ls time-machine:2026-12-29-130000.backup
limnium cat time-machine:2026-12-29-130000.backup Users/me/Documents/notes.md
limnium find notes --snapshot time-machine:2026-12-29-130000.backup
limnium restore time-machine:2026-12-29-130000.backup --path Users/me/Documents --to ./docs

# Copy the latest complete snapshot into the vault (dedup against
# existing content); .inProgress backups are skipped unless named.
limnium import time-machine --repo /Volumes/TimeMachine --into-vault \
  [--snapshot 2026-12-29-130000.backup] [--tag time-machine]
```

- Supported layouts: `Backups.backupdb` / `Backup.backupdb` directory
  trees (`Data/` trees or classic volume directories, optional `.backup`
  and `.inProgress` snapshot suffix), host directories, single `*.backup`
  directories, and HFS+ sparsebundle/backupbundle images read band by
  band in pure Rust (`limnium-core/src/time_machine.rs`), including HFS+
  file and directory hard links.
- Metadata: `BackupHostInfo.plist` / `Info.plist` (XML or binary
  `bplist00`) exposes host name, UUID, OS version, and scalar fields;
  `Directory.xml` is flagged and parsed when it is a plist.
- **APFS sparsebundles are not parsed directly.** Limnium detects an
  APFS container (`NXSB`) and explains how to proceed: mount the image
  (Finder or `hdiutil attach -readonly`) and attach the mounted
  `Backups.backupdb`; the opt-in APFS hook below remains the macOS
  consistency aid for local snapshots.
- Full reference (selectors, metadata, format coverage, security notes,
  fixtures): [`docs/migration.md`](migration.md#phase-3-time-machine-backups)
  and [`docs/providers.md`](providers.md).

## APFS local snapshot hook (macOS, opt-in)

`limnium backup --apfs-snapshot` and the daemon schedule option
(`limnium schedule --apfs-snapshot`, persisted as `apfs_snapshot` in
`daemon.json`, default **off**) ask `/usr/bin/tmutil localsnapshot` for
a local APFS snapshot before reading the source, so the backup captures
a consistent filesystem point-in-time.

- Explicit creation/listing: `limnium recovery apfs --create` and
  `limnium recovery apfs --list` (`tmutil listlocalsnapshots /`). Nothing
  runs unless one of these or the opt-in flag is used.
- On non-macOS hosts, or when `tmutil` is missing, permission-denied,
  or fails, the hook is a **no-op with a clear warning** recorded in the
  report; a backup never fails because of it.
- The created snapshot name (`com.apple.TimeMachine.<date>.local`) is
  recorded in the backup JSON (`apfs_snapshot`), in daemon telemetry
  (`apfs-snapshot` and `snapshot` events), and on the snapshot-success
  alert detail.
- **Limits:** this is a platform consistency aid, not part of the
  Limnium vault format. Local APFS snapshots are bounded by APFS local
  snapshot retention and are not a backup—the vault and its remote
  targets remain the durable copy. `tmutil` behavior is macOS-version
  dependent; command construction and output parsing are pure and
  unit-tested without invoking `tmutil`.

## Crash-consistent capture on Linux (#195)

On Linux, a source can be read through a filesystem snapshot so open
databases and VM images are captured from a point-in-time-consistent
view. The policy is per source, set in `daemon.json` as
`sources.<n>.linux.snapshot` or for a direct backup with
`limnium backup --linux-snapshot <POLICY>`:

| Policy | Provider |
|---|---|
| `auto` | Linux default: probe the filesystem type; use btrfs or ZFS when available, otherwise fall back to live reads |
| `btrfs` | `BTRFS_IOC_SNAP_CREATE` read-only subvolume snapshot (Linux ioctl, audited `unsafe`); source must be a btrfs subvolume, requires root / `CAP_SYS_ADMIN` |
| `zfs:<cmd>` | `<cmd> list -H -p -o name,mountpoint -t filesystem`, `<cmd> snapshot <dataset>@limnium-<pid>-<ms>`, read under `<mountpoint>/.zfs/snapshot/<name>/<relative path>`, release with `<cmd> destroy <snapshot>` |
| `lvm:<cmd>` | Helper contract: `<cmd> snapshot <source> <name>` prints the mounted read-only snapshot path; `<cmd> release <path>` tears it down |
| `off` | Disabled (default outside Linux) |

- The snapshot is created before the source is scanned and destroyed
  when the session ends (including on failure via `Drop`); leftover
  `.limnium-session-*` btrfs subvolumes from a crash are visible via
  `btrfs subvolume list` and safe to delete.
- `auto` falls back to live reads when the source is not snapshottable
  (or when creation fails); an explicitly requested provider **fails the
  snapshot** with a clear error rather than silently reading torn live
  data.
- The outcome is recorded on the snapshot's catalog entry as
  `snapshot_session` (`provider` = `btrfs`/`zfs`/`lvm`/`live`/`off`,
  `status` = `created`/`disabled`/`fallback`, `detail`), emitted in
  daemon `snapshot` telemetry, and the read view rewrites the source
  path to the snapshot path for the whole capture.
- Invalid policies are rejected when the schedule is validated
  (`limnium schedule` / `policy apply` error `policy: sources[i]
  linux.snapshot: ...`).
- **Limits:** local snapshots are a consistency aid, not a backup—the
  vault remains the durable copy. `zfs`/`lvm` helpers are trusted
  executables configured by the operator; btrfs requires the source
  directory to be a subvolume. The macOS equivalent remains the APFS
  hook above.

## Crash-consistent capture on Windows: VSS shadow copies (#194)

On Windows, open or exclusively locked files (Outlook PST/OST, SQL
Server and Exchange databases, browser profiles, running VM disks) are
captured through a Volume Shadow Copy Service (VSS) shadow copy. The
policy is per source, set in `daemon.json` as
`sources.<n>.windows.vss` or for a direct backup with
`limnium backup --windows-vss <POLICY>`:

| Policy | Behaviour |
|---|---|
| `preferred` | Windows default: create a shadow copy of the source's volume, read from the shadow device object; if VSS is unavailable or fails, fall back to live reads, record the failure in `snapshot_session.detail`, and list locked files found by the bounded preflight walk in `snapshot_session.locked_files` |
| `required` | VSS must succeed: a creation failure fails the snapshot instead of silently reading torn live data |
| `off` | Disabled (default outside Windows) |

- The provider calls `vssapi.dll`'s `CreateVssBackupComponentsInternal`
  directly (no `CoCreateInstance` CLSID lookup and no C dependency); the
  `IVssBackupComponents` vtable is declared with audited `unsafe` in
  `limnium-core/src/snapshot_session.rs`. The session runs
  `InitializeForBackup`, `SetContext(VSS_CTX_BACKUP)`,
  `SetBackupState(VSS_BT_COPY)`, `GatherWriterMetadata`,
  `FreeWriterMetadata`, `StartSnapshotSet`, `AddToSnapshotSet`,
  `PrepareForBackup`, `DoSnapshotSet`, and `GetSnapshotProperties`,
  reading the source under the returned shadow device object
  (`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\...`). On finish it
  calls `BackupComplete` and releases the COM object; failure/drop paths
  call `AbortBackup` and release, which lets VSS delete the non-persistent
  shadow copy.
- Snapshot metadata records `snapshot_session.provider = "vss"`,
  `status = "created"`, `vss: true`, `shadow_copy_id` (the snapshot GUID),
  `snapshot_set_id`, and `snapshot_device`. Live fallbacks record
  `provider = "live"`, `status = "fallback"`, and any preflight-detected
  locked files.
- **Privileges:** creating shadow copies requires an elevated context —
  Administrator or a service account holding `SeBackupPrivilege` /
  `SeManageVolumePrivilege`. `limniumd` installed through `sc.exe`
  (`limniumd --service-run`) runs as LocalSystem, which holds these
  privileges; a foreground `limnium backup` needs an Administrator
  terminal. The opt-in elevated space-scan helper (`limnium space scan`
  from an Administrator terminal on Windows) is unrelated: it only
  reads directory sizes and does not grant or carry over snapshot
  privileges.
- **Limits:** VSS is a local consistency aid, not a backup — the vault
  remains the durable copy. Shadow copies require the volume to support
  VSS (NTFS/ReFS) and enough shadow storage; a VSS writer veto or timeout
  surfaces as an error (with `required`) or as a recorded fallback (with
  `preferred`). Invalid policy strings are rejected at schedule/policy
  validation time (`policy: sources[i] windows.vss: ...`).

## Pre/post-snapshot command hooks (#196)

Application-consistent backups need a quiesce point. Per-source command
hooks run a shell command before the snapshot (`pre`), after every
attempt (`post`), and only after a failure (`post_on_failure`), from
both the daemon and a direct `limnium backup` of a configured source:

```sh
limnium schedule --source ~/photos \
  --hook-pre "docker stop photos" \
  --hook-post "docker start photos"
```

`post` always runs so nothing is left quiesced; a failing `pre` hook
aborts the snapshot by default (`--on-pre-failure continue` snapshots
anyway); each hook is bounded by `--hook-timeout` seconds (default 120)
and killed when it overruns. Output is captured, redacted, and
truncated; failures raise `hook_failure` alerts and `hooks` telemetry.
Full reference (environment variables, failure policy, security model):
[`docs/command-hooks.md`](command-hooks.md).

## Backup exclusions: skip paths, globs, and sizes (#157)

Sources can skip junk before it ever enters a snapshot: caches, build
output, VM images, `node_modules`, or anything above/below a size. Rules
live in `daemon.json` (serde-defaulted) alongside the schedule:

- **Global rules** (`exclusions`) apply to every source.
- **Per-source rules** (`sources[].exclusions`) apply to that source.
- Effective rules are the union: patterns concatenate (deduplicated) and
  size bounds take the tightest range. Empty rules serialize away, so
  pre-#157 configs load unchanged.

### Pattern semantics

Patterns match the path **relative to the snapshot source root**,
`/`-separated, using the same prefix/glob syntax as retention rules:

- A pattern without glob metacharacters is a literal path prefix on
  component boundaries: `node_modules` or `node_modules/` excludes that
  directory and everything below it; `cache/data` matches that path and
  its subtree.
- A pattern with `*` (any run of characters, including `/`) or `?` (one
  character) is a glob: `*.iso` matches `.iso` files at any depth,
  `build/*.tmp` matches under any `build/` directory.
- Without a leading `/` a pattern matches at any component boundary;
  a leading `/` anchors it at the source root (`/node_modules` excludes
  only the top-level one).
- A matching directory is pruned together with its whole subtree.
- Size bounds (`min_size`, `max_size`, bytes) are inclusive: a regular
  file is kept when `min_size <= size <= max_size`; directories and
  symlinks are unaffected by size bounds.
- Invalid rules (empty pattern, root-matching `/`, `min_size > max_size`)
  are rejected before anything is written.

### CLI

```sh
# Configure the daemon schedule (global rules; persists in daemon.json):
limnium schedule --exclude '*.iso' --exclude 'node_modules/' \
  --exclude-min-size 4KB --exclude-max-size 1GB

# Read patterns from a file (one per line; blank lines and # comments
# ignored):
limnium schedule --exclude-file ~/limnium-excludes.txt

# Scope rules to one configured source instead of every source:
limnium schedule --exclude-source ~/Pictures --exclude '*.tmp'

# Clear global rules, or one source's rules:
limnium schedule --clear-exclusions
limnium schedule --exclude-source ~/Pictures --clear-exclusions

# One-shot exclusions for a manual backup (not persisted):
limnium backup ~/Projects --exclude '*.iso' --exclude-max-size 2GB
limnium --daemon backup ~/Projects --exclude '*.tmp'
```

`--clear-exclusions` is mutually exclusive with the other exclusion
flags. `--daemon` sends the same update over IPC: `ScheduleSet` carries
`exclusions: {source?, patterns, min_size?, max_size?}` (global when
`source` is omitted) and `Backup` carries an optional one-shot
`exclusions` rule set that combines with the configured rules for that
manual pass only. `limnium schedule --list` prints the full config
including both rule sets.

### GUI

Settings → **Exclusions** edits the global rules or one source's rules:
pick the scope, enter patterns (comma-separated), optional min/max sizes
(`4KB`, `1GB`, or bytes), then **Apply exclusions** or **Clear
exclusions**. Validation errors are shown inline; the card and the
Sources card show active rule counts per scope.

### Snapshots and telemetry

- Exclusions only filter **new** snapshots. Existing snapshots are never
  rewritten; retention, dedup, verification, and restore behave normally
  for them.
- The engine writer walks a real directory tree with no filter hook, so
  when exclusions are non-empty `Vault::snapshot` stages a **filtered
  mirror** of the source in the OS temp directory: included regular
  files are hard-linked (zero copy; copied with mtime/permissions
  preserved when hard links are unavailable), directories are recreated
  with source permissions and timestamps, and excluded entries are never
  linked. The staging directory is removed when the snapshot finishes
  (and on drop). With no exclusions the source is walked directly,
  exactly as before.
- Because a staged directory is a fresh inode whose birthtime cannot be
  reproduced, staged (excluded) snapshots disable the engine's
  extended-metadata capture (`capture_extended_metadata`: birthtime,
  ACLs, BSD/Linux flags, Windows attributes/ADS); permissions, mtimes
  and contents still mirror the source.
- Skipped regular files are reported as `excluded_files` and
  `excluded_bytes` on `SnapshotEntry` (omitted from JSON when zero) and
  as `excluded_files`/`excluded_bytes` in the daemon `snapshot`
  telemetry event.
- Snapshots are deterministic: the same source + rules produce the same
  manifest root, including when comparing a staged snapshot across
  fresh vaults.

## Guided target pairing

```sh
# Local disk or mounted Time Capsule / SMB share (becomes a local-dir provider):
limnium target add timecapsule --path /Volumes/TimeCapsule --schedule

# limnium serve endpoint (credential stored as a reference, never the token):
limnium target add nas --serve-url http://nas.local:7878 \
  --token-env LIMNIUM_NAS_TOKEN --schedule

limnium target list
limnium target test timecapsule
limnium target remove timecapsule
```

- `target add --path` validates writability with a tiny probe file
  (write, read-back, delete), registers a `local-dir` provider endpoint
  in `providers.json` (adding a zero-cost `cost.json` price row for a
  custom id), and can enable scheduled cloud sync
  (`daemon.json` `cloud_sync.providers`).
- `target add --serve-url` probes `GET /health` and an authenticated
  `GET /catalog`; the stored credential is always a reference
  (`env:VAR`, `file:PATH`, or `keychain:SERVICE/ACCOUNT`). `--schedule` enables daemon push after
  each snapshot (`push_vault_to_serve`, idempotent slabs + manifest CAS).
- Objects stored via `target add --path` work with existing provider
  routing, replica placement, and remote restore. Pairing writes the
  shared config files atomically and is immediately visible to a
  running `limniumd` (`--daemon provider list` / `target test`); scheduled
  serve pushes are reported as `serve-sync` telemetry.
- Providers with buckets (B2, R2, S3-compatible, WebDAV) keep using
  `limnium provider setup` for bootstrap, cost preview, initial sync,
  and scheduling.

## Finder / Quick Look time-travel browsing

The browser surface is already delivered through the CLI, daemon IPC,
and GPUI app:

- **Timeline / dated browser:** the app's Timeline, Explorer, and
  Restore screens read snapshots over `limniumd` IPC; `limnium ls <seq>`,
  `limnium find`, `limnium versions <path> --history`, and
  `limnium space diff` expose the same data from the CLI.
- **Finder integration:** `limnium serve --webdav` exposes a read-only
  `/dav/` snapshot bridge (HEAD/GET ranged reads, writes refused) that
  Finder can mount as a volume; Quick Look previews files directly from
  the mounted snapshot.
- **Restore-to with conflict handling:** `limnium restore` supports
  `--overwrite`, subtree/path selection, and `--fidelity strict`;
  `limnium sync --from A --to B --delete` applies version deltas onto an
  existing restored tree without rewriting unchanged files (untracked
  destination files are never touched). In the GUI, **Restore to original
  location** sets the restore root to the snapshot's recorded `source`
  directory (absolute, no `..`; every selected target validated inside the
  root), still going through the cost-preview/conflict confirmation sheet;
  invalid/unsafe sources fall back to the default restore root with an
  error message. GPUI 0.2.2 cannot initiate cross-app drags, so the button
  action is the shipped path; Finder drag-out comes via the File Provider
  extension (#161).

## Bootable recovery orchestration

```sh
limnium recovery plan [--json]
limnium recovery bundle --to /Volumes/RECOVERY-KIT [--bin-dir DIR] [--force] [--json]
limnium recovery verify /Volumes/RECOVERY-KIT
limnium recovery media --image os-installer.img --device /dev/rdiskN \
  [--kit-to /Volumes/RECOVERY-KIT] [--confirm <plan_id>] [--no-verify] [--bin-dir DIR] [--json]
```

- `recovery plan` derives from vault state (read-only, no vault writer
  lock): vault path, snapshot-catalog summary and latest sequence,
  public recipient key metadata (public keys/ids only, never key
  material or key paths), redacted provider/target references, and
  concrete `restore` / `verify` / `drill` commands. Encrypted vaults
  add an `--identity <identity-file>` placeholder; the identity secret
  is never included.
- `recovery bundle` writes a deterministic, self-contained kit into a
  new or empty directory: copied `limnium` and `limniumd` binaries, a
  generated `RECOVERY.md` runbook with the vault's actual paths and
  sequence, `recovery.json`, `SHA256SUMS`, executable `restore.sh`, and
  `restore.ps1`. A non-empty destination is refused unless it is a
  previous recovery kit (safe refresh) or `--force` is passed; `--force`
  never deletes unrelated files.
- `restore.sh` / `restore.ps1` verify the kit checksums before running,
  restore the latest snapshot (or `LIMNIUM_SEQ`), then verify and drill.
  For an older restored tree, `limnium sync --from <old> --to <new>`
  brings it up to latest without re-copying unchanged files.
- `recovery verify` checks required files, every `SHA256SUMS` digest,
  and `recovery.json`, exiting non-zero on tamper or missing files.
- `recovery media` writes a bootable recovery medium from a
  **user-supplied OS installer image** (Limnium does not ship an OS;
  the image must be a non-empty regular file). It is a safe
  plan → confirm → write → verify flow shared by the CLI, daemon IPC
  (`RecoveryMediaPlan` / `RecoveryMediaWrite`) and the desktop app's
  Settings → **Bootable recovery media** card:
  - **Plan** (no `--confirm`): read-only. Hashes the image (streamed
    SHA-256 + byte length), canonicalizes the target, classifies it as
    a regular `file` or a Unix `block-device`, checks capacity
    (existing file size / seek-to-end; refused when the image does not
    fit), validates the optional kit directory's writability, and
    derives a deterministic `plan_id` (SHA-256 over the canonical
    target path, canonical image path, image bytes, image SHA-256, and
    optional canonical kit directory). It prints the plan (text or
    `--json`), warnings (overwrite notice, kit destination), and the
    hint `re-run with --confirm <plan_id> to write`. Nothing is
    written.
  - **Write** (`--confirm <plan_id>`): the plan is recomputed; a
    missing or mismatched plan id is refused before the target is
    opened. Regular-file targets are created/truncated. Unix block
    devices (e.g. `/dev/rdiskN` on macOS, `/dev/sdX` on Linux) are
    opened read+write with `O_EXCL` — fails `EBUSY` with an
    unmount-first message when mounted or in use. The target's existing
    contents are overwritten. The image streams in bounded chunks,
    `sync_all` runs, and the written bytes are read back from offset 0
    and compared against the image SHA-256 (`--no-verify` skips the
    read-back with an explicit warning). Verification or optional-kit
    failures after the write report `ok: false` with a warning stating
    the image bytes were already written.
  - **Optional kit** (`--kit-to <mounted-volume-dir>`): after the image
    write, the deterministic recovery kit is written to
    `<kit-to>/limnium-recovery` (safe-refresh semantics; `--bin-dir`
    supplies `limnium`/`limniumd`) and verified with the same checks as
    `recovery verify`. Vault and kit-binary prerequisites are validated
    before the destructive image write.
  - **Platforms:** regular-file image targets work everywhere. Raw
    block-device writing is Unix-only; on Windows write an image file
    or use the OS's own imaging media. OS installer images are
    user-supplied. `limnium --daemon recovery media …` drives the same
    plan/write over daemon IPC.

## Local-only default setup

```sh
limnium setup --local [--source DIR ...] [--home DIR] [--rpo 1h] [--webhook http://...]
```

- Initializes the vault when needed, selects existing
  `Documents`/`Desktop`/`Pictures` under `--home` (or `$HOME`) — or the
  explicit `--source` directories without reading the home directory.
- Defaults: 1-hour RPO (`3600` s) and GFS retention of 24 hourly, 7
  daily, 4 weekly, 12 monthly buckets plus at least 3 latest snapshots.
- Health notifications: the daemon alert center records snapshot
  failures, at-risk RPO breaches, low space, and audit anomalies;
  `--webhook http://...` optionally adds an alert webhook for those
  events (redacted in reports; secret-bearing URLs are never echoed).
- The GPUI onboarding wizard shares the same vault/key/schedule helpers
  (`limnium-cli::setup`) for its first-run flow.

## Parity and exceed checklist

- [x] APFS local snapshot hook documented, opt-in, and unit-tested via
      pure command construction/parsing/gating (`limnium-core/src/apfs.rs`).
- [x] Guided local/mounted-volume target pairing with writability probe,
      provider registration, and optional scheduled cloud sync.
- [x] Guided `limnium serve` target pairing with credential references
      only and scheduled push after snapshots.
- [x] Finder-style time-travel browsing via app Timeline/Search/Explorer,
      CLI `find`/`versions`/`ls`/`diff`, and the read-only WebDAV bridge.
- [x] Bootable recovery plan, self-contained bundle, checksum
      verification, and cross-platform restore scripts.
- [x] Bootable recovery media writer: `limnium recovery media` (also
      over `--daemon`), daemon IPC (`RecoveryMediaPlan` /
      `RecoveryMediaWrite`), and the Settings → **Bootable recovery
      media** card plan a user-supplied OS installer image (read-only,
      deterministic plan id), require typing that exact plan id, write
      to a Unix block device (exclusive `O_EXCL` open after unmount) or
      a regular image file, read the bytes back to verify the SHA-256,
      and optionally write + verify the recovery kit under
      `<kit-to>/limnium-recovery`.
- [x] Local-only default setup preset with RPO/retention defaults and
      health notifications.
- [x] Backup exclusions (paths, globs, inclusive size bounds) applied to
      new snapshots, editable from CLI, daemon IPC, and Settings →
      Exclusions, with skipped counts reported per snapshot (#157).
- [x] Attach/import existing Time Machine backups (#205 phase 3):
      `Backups.backupdb` / `*.backup` / `.inProgress` directory layouts
      and HFS+ sparsebundle images read-only through the same selectors
      and `--into-vault` dedup path as restic/Borg, with pure-Rust
      fixtures on all platforms (APFS images are detected and documented
      as mount-first).
- [x] Comparison table and parity/exceed checklist in `docs/time-machine.md`.
- [x] Exceeds Time Machine on: cross-snapshot and cross-host content
      dedup, BLAKE3/frame integrity audits, Reed-Solomon parity repair,
      tiered object storage, client-side encryption with offline
      identity recovery, deterministic redacted recovery kits, and
      remote ranged restore.
- [x] Finder integration: the read-only Finder File Provider extension
      (#161) plus **Restore to original location** (#162), with Finder
      drag-out of restored files via the File Provider extension; the
      WebDAV bridge stays the fallback. App-side `NSFileProviderDomain`
      registration ships through Settings → Finder integration
      (`LimniumFileProviderDomain.dylib`).
- [ ] Residual: signed/notarized Finder verification remains
      owner-secret-gated (the Spotlight import extension ships
      metadata-only).
