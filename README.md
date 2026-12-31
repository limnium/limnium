# Limnium

**The place of the lake** (Greek λίμνη, lake + -ium, "place of" — as aquarium is "place of water").

Limnium is a backup and multi-tier access system: Time-Machine-class
incremental backups, content-addressed deduplication across snapshots
*and* machines, client-side encryption, Merkle-verified integrity with
parity repair, and restore that fetches only the bytes it needs — from
a local disk, a home server, S3-compatible storage, or Glacier-class
cold tiers.

See [docs/use-cases.md](docs/use-cases.md) for the use-case catalog
(U1–U10, [#29](https://github.com/limnium/limnium/issues/29)), from a
single-laptop backup to recovery forensics. Interface localization
(EN, DE, ES, FR, IT, JA, KO, PT, RU, ZH-Hans, ZH-Hant; app + CLI) and the
translation workflow are documented in
[docs/i18n.md](docs/i18n.md).

## Repository topology

| Repo | What lives there |
|---|---|
| [`limnium/limnium`](https://github.com/limnium/limnium) | **The product monorepo.** Workspace: `limnium-core` (vault logic — consolidate, serve, agent, prune, retention), `limnium-cli` (bins `limnium` + `limniumd` daemon), `limnium-app` (GPUI desktop app), `docs/` (provider guide, design notes), and the roadmap issues. |
| [`limnium/.github`](https://github.com/limnium/.github) | Organization profile. |
| [`limnifs/limnifs`](https://github.com/limnifs/limnifs) | **The engine** — the LimniFS image format and Rust library (content-addressed slabs, seekable frames, codecs, Merkle integrity). Published to crates.io; Limnium consumes it as a dependency. The engine is format-only: no cloud, no daemon, no product policy. |

## Architecture in one paragraph

`limniumd` (the resident daemon) owns schedules, OS event journals,
snapshot execution, restore orchestration, and scrub schedules. The
`limnium` CLI and the GPUI desktop app are **clients** of the daemon
over local IPC — every feature drivable from either, and the GUI is a
replaceable client by law. Limnium's vaults are flat: one content-addressed slab
namespace, snapshots as thin manifests, per-slab storage classes from
NVMe to Glacier Deep, parity across providers, and append-only serve
endpoints for remote targets.

## Status

**First usable version — local backups work end to end.** `limnium`
takes incremental, content-deduplicated snapshots into a local vault,
restores any file or subtree from any snapshot, verifies integrity,
prunes by refcount *and* by GFS retention policy (hourly/daily/weekly/
monthly/yearly buckets, legal holds, `--dry-run` previews), and runs
the two-Mac recovery workflow (`consolidate analyze` / `reconstruct` /
`merge` with a full decision report). `limniumd` schedules snapshots,
applies the configured retention policy after each one, and serves the
CLI and GUI over local IPC — the GUI's timeline, explorer, restore
browser, duplicate-review, and policy screens are live over IPC. Builds on
engine v0.4.13 (crates.io) — the 2027-roadmap 0.4 line adding HTTPS
network-first manifest reads (`http-tls`), verifiable storage (per-drop
key envelopes, erase/verify-erasure, PoR, selective disclosure, anchor
timestamp proofs, opt-in ML-DSA manifest signatures, `verify --deep
--repair`), and the web/archive/embedded/max-ratio-seekable profiles.
0.4.1–0.4.6 add vault remote locators, EC/DMS Merkle parity,
content-addressed dictionary section v2, 64 MiB solid groups,
proof-carrying range reads, the max-ratio text/XML/shuffle transforms
and extra profiles (`max-ratio-ultra`, `max-ratio-blocks`,
`balanced-solid`), `metadata-xform` and lazy-pull TOC; 0.4.7 adds the
PoR/erasure/proof/anchor JSON schemas, `deep_verify_and_repair`,
`erase_drops`, `Locator`/`MultiLocator`, hybrid X25519+ML-KEM-768 key
wrap (`key-wrap-pq`, opt-in), external-key custody, the EROFS
reader/verifier, `ml-xform` and `precomp-deflate`/`precomp-jpeg`; 0.4.8
adds precomp v2 (PCJ2/PCD2), multi-locator failover, HTTP/1.1
keep-alive + TLS session resumption + readahead prefetch and
limnifs-wasm; 0.4.9 adds the persistent bounded remote slab disk cache;
0.4.10 adds S3 SigV4 request signing behind the opt-in `s3-auth`
feature (enabled here: private buckets, STS session tokens, pure-Rust
HMAC-SHA256), flatten refusing dictionary-bearing layers by name, and
the refreshed scorecard; 0.4.11 moves every codec wrapper onto the
unified `omnizip` crate for the post-0.21.136 PPMd7 / FLAC / Deflate64
/ Brotli / GLZA / LZ4 / libdeflate fixes, gates the max-ratio
warm-start encoded pass on prefix similarity, adds shuffle+xz
item_size 2/8 per-group probing for f16/bf16 and int64 weights,
extends `precomp-deflate` predictors and PNG IDAT coverage, adds
progressive JPEG to `precomp-jpeg`, and improves balanced solid-group
compression at balanced speed (8 MiB solid windows at ZSTD quality 6);
0.4.12 scopes the writer's compressed-chunk cache to one top-level write
(so consecutive writes with different profiles in one process no longer
reuse another profile's compressed bytes), moves the unified `omnizip`
to 0.21.155 (adding the `LIMNIFS_WARM_FAST` xz warm-start env knob), and
registers the opt-in `brotli-lw` codec (0x38, in no built-in profile);
0.4.13 moves `omnizip` to 0.21.158 (brotli-lw block-switch fix)
— plus the 0.3.70–0.3.86 releases that add platform
metadata capture (macOS ACLs, Linux POSIX ACLs + capabilities + inode
flags, Windows ADS + security descriptors), the max-ratio archive create
budget (deferred solid-group compression + xz preset 1 metadata),
overlapped max-ratio metadata xz-5 compression, xz nice_match tuning, max-ratio xz lc/pb + 32 MiB solid groups, FLAC container/padding fixes, model
weight classifier tuning, lazy live-tree chunk batch iteration, a zero-copy
extract path with fast ZSTD sequence decode, the small-file create-path
diet, a work-stealing solid-group pass, in-tree fast zstd sequence/literal
decoders, a macOS bulk directory survey with a Fastest metadata tier, an
in-tree LZ4 decoder with openat/identity extract diet, the
omnizip-lzma 0.21.133 BT4-walk speedup, the fourth extract pass
(seekable extract seam, match-copy and pool tuning), the fifth
extract pass (CXF2 csv-xform payload, streaming num-xform), the
max-ratio optimal-parser knobs of omnizip-lzma 0.21.135 (0.3.82), and
the CXF2 integer column trial-compression fix (0.3.83), the sixth
extract pass — zstd seq/lit hot loop, small-file worker cap 8 (0.3.84),
and the seventh extract pass — CXF2 decode, seekable-drop streaming
(0.3.85), and the eighth extract pass — zstd scratch reuse, worker dir
stamping, hash task grouping (0.3.86); a nightly
10k-snapshot soak workflow pins the product-scale contract. The full
vault feature set is in place: tiered storage locators (#2), tombstone
prune GC (#3), sparse containers (#4), client-side encryption + key
envelopes (#5), scrub/verify (#6), multi-host dedup (#7), GFS
retention + per-path rules + tier schedules (#18), point-in-time access
+ metadata fidelity (#19/#23), snapshot-wide search + time travel
(#113), declarative policy engine + scheduled orchestration (#114),
provider cost model/routing (#20/#24),
redundancy + PoR audits (#21/#22), consolidation (#28), cross-vault
snapshot copy/replication (#245, [`docs/replication.md`](docs/replication.md)),
serve/agent (#30) and the GPUI desktop app (#26).

### Trust, transparency, and benchmarks

The security whitepaper (cryptography, format, threat model, verification/
PoR, recovery, honest limitations), the reproducible benchmark scorecard
generated from committed results, the design-partner/case-study
templates, analyst/press kit, transparency report template, and the
community/contribution program are collected in
[`docs/trust/README.md`](docs/trust/README.md). Highlights:
[`docs/trust/whitepaper.md`](docs/trust/whitepaper.md) and
[`bench/SCORECARD.md`](bench/SCORECARD.md). No independent audit has been
completed and no certifications or customers are claimed; contribution
and governance rules are in [`CONTRIBUTING.md`](CONTRIBUTING.md) and
[`GOVERNANCE.md`](GOVERNANCE.md).

## Releases and installation

Prebuilt artifacts are attached to GitHub Releases
([`limnium/limnium/releases`](https://github.com/limnium/limnium/releases);
release pipeline details: [`docs/release.md`](docs/release.md)):

| Platform | Artifact | Install |
|---|---|---|
| macOS 14+ | `Limnium-X.Y.Z.dmg` — signed + notarized `Limnium.app` (GPUI app + embedded `limnium`/`limniumd` helpers, Sparkle auto-update, native alert notifications, macOS menu-bar extra via the embedded `NSStatusItem` shim, Quick Look preview via the embedded `QLPreviewView` shim, native Finder-restorable Trash via the embedded `NSFileManager` shim, read-only Finder File Provider and metadata-only Spotlight import extensions) | Open the DMG, drag `Limnium` to `/Applications`; verify with `shasum -a 256 -c SHA256SUMS`. Homebrew cask/formula templates live in `packaging/homebrew-*`. |
| Linux (`x86_64`, `aarch64`) | `limnium-X.Y.Z-<arch>-linux.tar.gz` (CLI, `limniumd`, GPUI app when built — with the StatusNotifierItem tray and native freedesktop notifications when a desktop host is present — README, sample systemd user unit, inner `SHA256SUMS`), optional `limnium_X.Y.Z_<deb-arch>.deb`, optional `limnium-X.Y.Z-1.<arch>.rpm`, optional `limnium-X.Y.Z-<arch>.AppImage` (when `appimagetool` is available on the release runner) | `tar -xzf ...` then install `bin/limnium`, `bin/limniumd` (and `bin/limnium-app` when present) into `~/.local/bin` or `/usr/local/bin`, or `chmod +x limnium-X.Y.Z-<arch>.AppImage && ./limnium-X.Y.Z-<arch>.AppImage`; `limnium daemon install` installs the systemd **user** service (`~/.config/systemd/user/limniumd.service`). Verify with `sha256sum -c SHA256SUMS-linux` and the inner `SHA256SUMS`. |
| Windows (`x86_64`) | `limnium-X.Y.Z-x86_64-windows.zip` (`limnium.exe`, `limniumd.exe`, `limnium-app.exe`, README, inner `SHA256SUMS`), optional `limnium-X.Y.Z-x86_64.msi` (WiX, when available on the release runner) | Unpack to a directory on `PATH`; from an elevated prompt `limnium.exe daemon install` registers `limniumd` with the Windows Service Control Manager (`sc.exe`). Verify with `Get-FileHash`/`certutil` against `SHA256SUMS-windows`. |

- **Signing status**: macOS releases are ad-hoc signed until Developer
  ID / notarization secrets are configured in the repository (#198), so
  Gatekeeper needs right-click → Open on first launch; Linux and Windows
  artifacts are currently unsigned. Integrity is the per-platform SHA-256 checksums
  (`SHA256SUMS` for macOS, `SHA256SUMS-linux`, `SHA256SUMS-windows`)
  plus the GitHub Actions build provenance of the release workflow.
- **Desktop app availability**: the GPUI app ships on macOS, Linux
  (Wayland/X11 with Vulkan; runtime libraries are listed in the Linux
  archive README), and Windows (GPUI's Win32/DirectX backend, built with
  MSVC). The app is a daemon client on every platform: on Windows it
  speaks the same JSON-RPC protocol over the named pipe
  (`\\.\pipe\limnium-<vault-hash>`) as the CLI, and falls back to the
  labelled sample data only when `limniumd` is unreachable. GPUI 0.2.2
  exposes no tray/menu-bar-extra API on any platform, so each backend is
  native: macOS uses the audited `LimniumStatus.dylib` `NSStatusItem`
  shim, Linux a pure-Rust `org.kde.StatusNotifierItem` +
  `com.canonical.dbusmenu` session-D-Bus service (`zbus` on a background
  thread), and Windows a Win32 notification-area tray
  (`Shell_NotifyIconW` + hidden message window + `TrackPopupMenu`,
  `limnium-app/src/win_tray.rs`, `cfg(windows)` behind the audited
  `unsafe` boundary). All three show the same status title/tooltip, live
  `Backing up · N / M files` progress, and actions Open Limnium, Back Up
  Now, and Pause/Resume scheduled snapshots (a persisted Settings →
  Alerts toggle); they are active only when the platform host is present
  (macOS packaged shim, Linux D-Bus session bus + StatusNotifierItem
  host, Windows Explorer shell taskbar) and are graceful no-ops
  otherwise, leaving the in-app status bar and CLI
  `limnium schedule --pause` / `--resume` available. On Windows the tray
  `Open` restores and foregrounds the app window; dev builds show the
  runtime as unavailable. Pause/Resume is `limnium schedule --pause` /
  `--resume`: scheduled cycles and continuous triggers skip while
  paused, manual backups still run, and status/telemetry report
  `schedule_paused` / `paused.reason = "user"`. Native OS notifications
  for new daemon alerts ship on all three desktop platforms through the
  shared `limnium-app/src/notify.rs` flow: macOS posts through its
  embedded notification shim, Linux calls
  `org.freedesktop.Notifications.Notify` over the session D-Bus (needs
  a desktop notification daemon), and Windows posts a native toast
  through WinRT (`ToastNotificationManager`, AppUserModelID
  `com.limnium.Limnium`), falling back to a `Shell_NotifyIconW`
  `NIF_INFO` notification-area balloon when the toast path fails (needs
  the Explorer shell; the balloon fallback also needs the tray
  enabled); all share the Settings → Alerts toggle and test button, and
  degrade gracefully with the in-app alert history and opt-in webhooks
  otherwise. The macOS app also offers
  **Quick Look** preview on live-disk rows and live duplicate members
  through the embedded `LimniumQuickLook.dylib` shim (dev builds and
  non-macOS builds toast `Quick Look unavailable`; Finder time-travel
  browsing for snapshots ships as the read-only File Provider appex with
  app-side domain registration via Settings → Finder integration, and
  `.lim` snapshot manifests get metadata-only Spotlight indexing — the
  read-only WebDAV bridge remains the fallback). Safe-cleanup moves use the OS-native
  Trash when available:
  the macOS `NSFileManager` shim (`LimniumTrash.dylib`, Finder Put Back),
  the pure-Rust Linux freedesktop.org Trash implementation
  (`.trashinfo` + `files/`), or the Windows Recycle Bin via
  `SHFileOperationW` (`FOF_ALLOWUNDO`; reports the deterministic
  `$Recycle.Bin` destination marker and, on a failed batch, says how many
  files remain in the Recycle Bin rather than claiming a rollback), with
  the previous same-volume rename as the fallback; an explicit
  `--trash-dir` still selects the rename path. `space scan` / `space junk`
  report a deterministic `privilege_hint` for permission-denied paths
  (re-run with `sudo`/Administrator; no escalation is attempted).
  Native notifications need a desktop notification daemon on Linux and
  the Explorer shell on Windows (the balloon fallback additionally
  needs the tray enabled); the Windows tray needs an Explorer shell
  taskbar and the Linux tray needs a StatusNotifierItem host. Webhook
  alerting accepts both `http://` and `https://` URLs (HTTPS via the
  in-process pure-Rust TLS client with
  OS trust roots). `scripts/package-windows.ps1` builds the optional MSI
  only when WiX `candle.exe`/`light.exe` are on `PATH` (otherwise it
  warns and ships the zip); `scripts/package-linux.sh` builds the
  optional `.rpm` only when `rpmbuild` is available; and
  `scripts/package-linux-appimage.sh` builds the optional `.AppImage`
  only when `appimagetool` is available (graceful skip with guidance
  otherwise; the release workflow downloads it).
- **Services**: `limnium daemon install|status|uninstall` is the single
  service command across platforms — launchd agent on macOS, systemd
  user unit on Linux, `sc.exe` service on Windows. On Windows
  `limniumd --service-run` hosts the SCM dispatcher handshake
  (`StartServiceCtrlDispatcherW`), reports `SERVICE_RUNNING` once the
  vault is open and the named-pipe IPC endpoint is live, and maps
  `SERVICE_CONTROL_STOP` / `SHUTDOWN` to the same graceful exit as an
  IPC `Shutdown` request, so `sc query` shows RUNNING
  (`limnium-cli/src/service.rs`). The Linux sample unit is
  `packaging/linux/limniumd.service`.
- **Build from source**: the Quickstart below still works on every
  supported platform (`cargo build --release`).

## Quickstart

```sh
cargo build --release
export PATH="$PWD/target/release:$PATH"

limnium init                                   # ~/.limnium/vault (or --vault DIR)
limnium backup ~/Documents --tag first         # incremental from here on
limnium backup ~/Documents --profile max-ratio-fast   # compression ladder (#10)
limnium snapshots                              # list
limnium status                                 # "5.2 TB logical → 1.8 TB stored (2.9×)"
limnium restore 1 --to /tmp/restored            # whole snapshot, or --path sub/tree
limnium mount latest /mnt/snap                  # read-only FUSE mount (build with --features fuse)
limnium completions --shell zsh                 # bash/zsh/fish/powershell/elvish completions (#213)
limnium man --out ~/.local/share/man/man1       # roff man pages: limnium, every subcommand, limniumd (#213)
limnium verify                                 # BLAKE3-verify every drop
limnium verify --frames --sample 64            # sub-drop LMSK v2 frame audit (#58)
limnium prune --keep-latest 30                 # refcount prune, dead slabs reclaimed
limnium prune --dry-run --daily 14 --weekly 8 --monthly 24 --hold 7   # GFS preview
limnium retention --hourly 24 --daily 30 --weekly 12 --monthly 24 --yearly 7
                                               # persist: the daemon auto-prunes after
                                               # every snapshot it takes
limnium retention --path databases --keep-latest 2    # per-path rule (source path prefix/glob)
limnium tier plan                              # hot -> warm -> cold schedule + cost projection
limnium tier apply                             # record tier transitions (tiers.json)
limnium warm-back --all                        # restore previous classes + retrieval estimate
limnium export sparsebundle --out lake.sparsebundle   # sparsebundle-shaped slab bands
limnium policy show                            # resolved policy + guardrails + forecast + maintenance
limnium policy plan --years 3 --growth 100GB   # deterministic what-if projection
limnium policy apply --dry-run                 # preview mapped daemon/tier/cost/vault config changes
limnium policy apply                           # validate guardrails + persist and map policy.json
limnium policy run --dry-run --force           # preview due tier/cloud/retention/scrub/drill checks
limnium setup --local                          # set-and-forget preset: vault, sources, RPO/retention, alerts
limnium target add nas --path /Volumes/TimeCapsule --schedule   # guided local/mounted target (#93)
limnium target add serve --serve-url http://nas.local:7878 --token-env NAS_TOKEN --schedule
limnium recovery plan                          # derived runbook + commands (redacted)
limnium recovery bundle --to /Volumes/RECOVERY-KIT   # bootable recovery kit (#93)
limnium recovery verify /Volumes/RECOVERY-KIT        # checksum/tamper verification
limnium recovery media --image os-installer.img --device /Volumes/usb.img \
  --kit-to /Volumes/RECOVERY-KIT               # plan only; re-run with --confirm <plan_id> to write + verify
                                               # (Unix block devices like /dev/rdiskN or /dev/sdX also work; unmount first)
```

Time Machine parity and exceed checklist (APFS local snapshot hook,
guided network targets, Finder/Quick Look time-travel browsing, bootable
recovery kit + media writer, local-only setup): [`docs/time-machine.md`](docs/time-machine.md).

### Sparse container & sync (#4)

`limnium init` writes `vault.toml` (band target = engine slab max,
locator class, encryption profile, tier horizons). Slabs are
content-addressed (`slab-<ordinal>-<hash8>.bin`) and immutable, so the
rsync/upload story is trivial: **upload only slab files whose names the
remote lacks** — unchanged slabs cost zero bytes even when other slabs
changed (unlike sparse bundles, where touching one band re-uploads the
whole band). Prune deletes exactly the unreferenced slabs; `limnium
compact` repacks the dead drops left inside partially-live slabs, and
`limnium export sparsebundle` writes a sparsebundle-shaped
bundle (`Info.plist` + `bands/` + `bands.json` + `token`) of raw slab
bands — sparsebundle-shaped, not hdiutil-mountable. Details:
[`docs/sparse-container.md`](docs/sparse-container.md).

Unchanged files cost nothing: the second snapshot of an untouched tree
reads zero bytes of file content and writes zero slabs. A 2 KB edit to
a large file costs a few chunks, not the file.

### Point-in-time access and delta restore (#19)

```sh
limnium ls 12                                    # list a snapshot's root
limnium ls 12 --path Documents/                  # one directory level, or a file
limnium cat 12 Documents/notes.md                # raw bytes to stdout, byte-exact
limnium diff 11 12 --path Documents              # added / removed / changed + size Δ
limnium restore 11 --to /Volumes/Restore         # baseline tree (metadata included)
limnium sync --from 11 --to 12 /Volumes/Restore  # rsync-class incremental restore
```

`sync` overlays the `--from` → `--to` tree changes onto a destination that
already represents `--from`: unchanged files are never re-read or
rewritten (only missing or size-mismatched ones are materialized, so an
empty destination still converges to the full `--to` tree); added and
changed files write only their new payload bytes; metadata-only changes
reapply metadata without touching content; hardlinks are recreated at
zero payload cost. Paths present in `--from` but absent from `--to` are
**left in place** by default and reported (`removed_left`); pass
`--delete` to remove them — strictly paths tracked by `--from`, never
untracked destination files. The report includes `files_written`,
`bytes_written`, `total_bytes`, and `write_ratio`: syncing a 1%-changed
snapshot writes ≤ 1% of the snapshot's bytes (pinned by a test).

### Snapshot-wide search and time travel (#113)

```sh
limnium find thesis                              # filenames/paths across all snapshots
limnium search 'docs/*.md' --tag nightly --limit 20
limnium find report --path docs --extension md --min-size 1KB --max-size 10MB
limnium find manual --metadata                   # tag/source, kind, mode, uid/gid, mtime, size
limnium find "quarterly forecast" --content      # opt-in, bounded, local-only payload search
limnium find draft --exclude '*.tmp' --json      # deterministic JSON report
limnium versions docs/thesis.ch --history --json # content versions + added/changed info
limnium index build                              # optional persistent path/metadata index (#255)
limnium index status --json                      # fresh | stale | missing | unreadable | incompatible
limnium index clear                              # remove the index; streaming still works
```

`limnium find` (`limnium search`) matches filenames/paths
(case-insensitive substring; `*`/`?` globs) and, opt-in via
`--metadata` / `--content`, snapshot/entry metadata and file text.
Filters cover source prefix/glob, exact tag, snapshot seq range, UTC
date range (`--since`/`--until`), size range, kind, extension, path
prefix/glob, and exclusions. Results are ranked deterministically (score,
path, source, first seq) and every hit carries the version's snapshot
ids, first/last times, and `added`/`changed` change info with size delta.
Content search is opt-in and bounded (`--content-max-file-bytes`,
`--content-budget`), skips binary files, and never reads paths matching
the default secret exclusions (`.env`, keys, `.ssh`, credentials, …)
unless `--include-secrets` is passed. The optional persistent index
(`limnium index build|status|clear`) accelerates `find` and
`versions --history` when fresh, is updated incrementally on snapshot
and prune, and otherwise falls back to streaming thin manifests with a
notice; name/path/metadata search reads zero slab bytes. The hit
snapshot ids feed straight into `ls`, `cat`, `diff`, and
`restore --path` for copying a selected file or subtree from any point
in time. Details and the GUI / Finder / Spotlight integration design:
[`docs/search.md`](docs/search.md).

### Metadata fidelity (#19, #23)

Snapshots record a portable metadata superset: POSIX mode/ownership/times,
host xattrs (macOS resource forks and FinderInfo, user xattrs), and the
engine's reserved `limnifs.meta.*` fields (birthtime, BSD `st_flags`,
Windows attributes/security descriptors, ACLs, NTFS ADS, unknown future
keys — preserved opaquely). Restore materializes what the target OS
supports: mode, ownership, mtime/atime/birthtime, host xattrs, hardlink
identities, symlinks, macOS BSD flags, Linux POSIX ACLs, Linux NFSv4
ACLs, Windows ADS/attributes.

```sh
limnium restore 12 --to /tmp/restored --fidelity report
limnium restore 12 --to /tmp/restored --fidelity strict
```

`--fidelity report` returns the field-by-field preservation report
(`preserved` / `unsupported` counts, per-path losses with reasons, and
`lossless`), making the cross-OS boundary explicit: restoring a macOS
snapshot on Linux reports `birthtime`, `bsd_flags`, `com.apple.*` xattrs,
`ads:*`, Windows fields and unknown `limnifs.meta.*` keys as unsupported
while the vault keeps them intact for a lossless restore on the source
OS. `--fidelity strict` refuses a restore when any entry would be
lossy: predicted cross-OS/product-gap losses fail before materializing,
and apply-time refusals (e.g. a filesystem rejecting an ACL xattr) fail
the restore with a strict loss error too. Engine 0.3.73 captures
birthtime, macOS BSD flags, host xattrs, macOS extended ACLs
(`limnifs.meta.acl` Darwin text form), Linux POSIX access/default ACLs
+ file capabilities (`security.capability`) + inode flags
(`limnifs.meta.linux_flags`, `FS_IOC_GETFLAGS`: immutable/append/nodump/
noatime), Windows attributes, NTFS ADS, and self-relative security
descriptors. Restore materializes those fields on their native target:
macOS ACLs via the ACL API, Linux POSIX ACLs via `system.posix_acl_*`
xattrs and Linux inode flags via `FS_IOC_SETFLAGS` (a kernel permission
refusal is an explicit fidelity loss), Windows ADS via alternate-stream
writes and `SetFileSecurityW` for owner/group/DACL. NFSv4 ACL records
(`limnifs.meta.acl` kind `0x04`, RFC 7530 XDR payload) are not captured
by engine 0.3.73 on the current OSes, but a manifest carrying one
restores on Linux through the
kernel's `system.nfs4_acl` xattr (the NFSv4 client interface: an
NFSv4-mounted target accepts it, while local filesystems without NFSv4
ACL support refuse the xattr and the restore records a fidelity loss).
macOS has no native path for the RFC 7530 XDR payload (its native ACL
API accepts only Darwin `!#acl` text, which the engine captures as
`acl:Darwin`), so on macOS `acl:NfsV4` stays an explicit product gap
and `--fidelity strict` refuses it at pre-flight.

### Bare-metal restore (#19)

Booting a fresh OS from a boot medium takes the `limnium` binary, access
to the vault (local disk, `limnium serve` endpoint, or object storage),
and any vault key material:

```sh
limnium snapshots --vault /Volumes/Vault          # confirm the catalog
limnium restore <seq> --to /Volumes/Recovery --fidelity report
limnium verify --vault /Volumes/Vault             # BLAKE3-verify every drop
```

Snapshots are flat manifests over content-addressed slabs, so a restore
needs no prior state and can be resumed or brought up to date with
`sync`. Restore to a fresh APFS/ext4/NTFS volume carries the metadata
superset above; cross-OS restores surface the lossy boundary through
`--fidelity report` (or refuse with `strict`). Key material must be
recoverable independently of the wiped machine — a lost key fails the
restore loudly rather than producing a partial tree.

### Consolidation (#28) — the two-Mac recovery workflow

```sh
limnium init lake
limnium backup ~/macA --tag macA
limnium backup /recovered --tag macB-recovered
limnium consolidate analyze                    # exact-dup groups + near-dup clusters
limnium consolidate reconstruct 2 --oracle 1   # recovered files regain original paths
                                               # (known / inferred / untrusted)
limnium consolidate merge --policy largest-wins --to ~/staging
                                               # clean tree + .limnium-merge-report.json;
                                               # losers stay in the vault
```

### Space explorer, reclaim simulator, and duplicates (#95, #96, #110, #111, #132)

```sh
limnium space scan ~/Downloads                 # live tree/usage summary (symlink-safe, hardlink-aware)
limnium space history                          # per-snapshot growth + per-source totals
limnium space diff 1 2                         # time-travel: grew / disappeared / folder deltas
limnium space snapshot --seq 2                 # snapshot tree in the same report shape
limnium space overview --path ~/Downloads      # live + vault sizes + dedup/compression savings
limnium space junk --path ~/Downloads --min-age-days 30 --large-bytes 100MB
                                               # read-only smart junk: cache/temp/logs, stale installers,
                                               # old large files, empty files/dirs; --plan-out <file> builds
                                               # a safe cleanup plan (--backup snapshots the root first)
limnium reclaim simulate --keep-latest 1 --source ~/Downloads --free 50GB
                                               # read-only: retention + cleanup + tier + cost + fill forecast
limnium reclaim cleanup --source ~/Downloads --candidate scratch.log   --backup --out ~/cleanup-plan.json           # optional vault snapshot before listing files for Trash
limnium reclaim execute --plan ~/cleanup-plan.json --confirm <plan_id>
                                               # explicit confirm: moves listed files to OS-native Trash
                                               # (macOS/Linux/Windows Recycle Bin; rename fallback; never deletes)
limnium reclaim undo --plan ~/cleanup-plan.json --to ~/restored
limnium duplicates scan --path ~/Pictures --chunk-kb 256
                                               # exact + near (chunk overlap) + perceptual images, JSON/text
limnium duplicates cleanup --path ~/Pictures --policy newest-wins --out ~/dups-plan.json
                                               # exact-duplicate losers only; similar stays review-only
limnium schedule --duplicates-monitor 1h --duplicates-path ~/Pictures
                                               # opt-in recurring monitor (off by default)
limnium duplicates monitor --json              # one-shot tick; daemon runs it when enabled,
                                               # raising duplicates_found alerts for new clusters
```

Safety boundary: simulations are read-only; plans never touch files;
the only file-moving command is the explicitly confirmed `reclaim
execute` (moves files to the OS-native Trash when available — macOS
`NSFileManager` shim, Linux freedesktop.org Trash, Windows Recycle Bin —
with same-volume rename fallback, full plan/file revalidation, rollback
on failure; Windows Recycle Bin moves have no programmatic undo, so a
failed batch reports the files that remain in the Recycle Bin), and
the vault snapshot created with `--backup` is
the undo point. Symlinks are never followed; hardlinks are accounted
once; snapshots are immutable and never cleanup candidates. Full
reference, clustering/evidence details, honest limits (Quick Look is
macOS packaged-app only; native notifications need a notification daemon
on Linux and the Explorer shell + enabled tray on Windows; the
Windows tray needs an Explorer shell taskbar; the Linux tray needs a
StatusNotifierItem host) and tests:
[`docs/space-duplicates.md`](docs/space-duplicates.md).

### AI assistance — opt-in, advisory, deterministic

```sh
limnium ai config --endpoint http://127.0.0.1:11434/v1/chat/completions \
  --model llama3.1                       # any OpenAI-compatible endpoint (Ollama, LM Studio, ...)
limnium ai test --dry-run               # redacted preview only; zero network
limnium ai ask "how are my snapshots growing?" --context --json
limnium ai ask "what changed?" --context --tools --json     # bounded read-only metadata tools
limnium ai ask "and which is newest?" --stream              # streamed SSE deltas (direct or --daemon)
limnium ai chat --include-vault --json                      # multi-turn REPL (NDJSON), bounded history
limnium ai duplicates --path ~/Pictures --dry-run --json
limnium ai duplicates --path ~/Pictures --review-out ~/ai-review.json --json
limnium ai organize plan ~/Downloads --plan-out ~/organize-plan.json --json
limnium ai organize apply --plan ~/organize-plan.json --confirm <plan_id>
limnium ai organize undo --plan ~/organize-plan.json
```

Air-gapped by default: nothing is sent until you configure an endpoint
and invoke a live command; `--dry-run` prints the redacted request
preview. The API key is stored only as an `env:VAR`, `file:PATH`, or
`keychain:SERVICE/ACCOUNT` reference and resolved at call time. Prompts carry paths and metadata
(size, timestamps, evidence) — never file contents. Conversation
history is bounded (8 turns / 16 KiB; answers truncated at 4000 chars),
passable via `ai ask --history-file FILE` or the `ai chat` REPL. The
optional `--tools` loop runs four strictly-local read-only tools over
the bounded metadata context only (no file contents, no vault access,
no mutation), with strict argument validation, caps (4 per response,
8 per call), verbatim error tool messages, and a metadata-only trace;
live tools need `max_requests_per_call >= 2`. `--stream` decodes SSE
incrementally in direct mode and over daemon IPC (newline-delimited
delta frames then the final reply), combines with `--tools` (streamed
tool-call loops), and keeps usage/cost unset when the stream omits
usage. Duplicate review is
advisory under the Trust law (exact clusters get `trust: "exact"`,
similar clusters `review_required`; this command never deletes).
Organize plans are strictly validated (relative paths only, no
overwrites, no escaping the root), carry a SHA-256-prefix `plan_id`
that `apply --confirm` must match, take a pre-organize vault snapshot by
default, journal every move, and undo without clobbering user data.
Full reference, privacy model, local-model examples, cost/token honesty
and residual gaps: [`docs/ai.md`](docs/ai.md).

Every AI command also runs through the resident daemon with `--daemon`
(including `--daemon ai ask/chat --stream`), and the desktop app exposes
the same daemon IPC flows: **Settings → AI
assistant** (config, status, dry-run and live test, plus a read-only Q&A
panel with a bounded in-memory conversation transcript, Clear
conversation, an Allow read-only tools toggle with its trace, live
streaming answers in a `Streaming…` state, and honest offline/sample
states), the duplicates
panel's **Ask AI for review (advisory)** (Trust-law badges, never
mutates), and **Explorer → Live disk → AI folder organizer** (advisory
plan summary, typed exact plan-id confirmation, Apply with a
pre-organize snapshot by default, journaled Undo).

### The daemon

```sh
limnium schedule --source ~/Documents --rpo 5m  # what to protect, how often
limnium schedule --pause                        # pause scheduled cycles (manual backups still run)
limnium schedule --resume                       # resume scheduled cycles
limnium daemon install                          # launchd (macOS) / systemd (Linux) / SCM (Windows):
                                                # starts at login/boot, kept alive
limnium daemon status                           # installed? loaded?
limnium status --daemon                         # CLI as a client of the daemon
limnium daemon uninstall                        # stop and remove
limniumd --once                                 # cron/launchd mode: one pass, exit
```

`limniumd --watch` (build with `--features watch`) records the OS event
journal (FSEvents / inotify / USN) between snapshots. A lost journal
only costs speed — every snapshot stays correct through the stat
pre-filter.

`limniumd --metrics-listen 127.0.0.1:9100` (or `metrics_listen` in
`daemon.json`) serves a loopback-only Prometheus `/metrics` endpoint
(#202; off by default): RPO target and lag, last-success timestamp,
snapshot/slab/byte counts, per-class bytes, verify-coverage ratio,
maintenance cycle, pause reason, in-progress flag, and alert counts by
kind — counts and fixed-label enums only, never paths or secrets. An
optional bearer token (`--metrics-token` / `$LIMNIUM_METRICS_TOKEN`) is
checked in constant time; non-loopback addresses are refused.

Opt-in OpenTelemetry OTLP/HTTP JSON export (#202) is behind the `otel`
Cargo feature and `"otlp"` in `daemon.json` (`endpoint`, optional
`headers`, `interval_secs`, `traces`): each interval pushes the same
counts-only metrics payload to `{endpoint}/v1/metrics` and, with
`traces: true`, one `snapshot` span per completed snapshot to
`{endpoint}/v1/traces`. Endpoint and header values accept `env:NAME`
references (resolved at export time, never logged; header values with
control characters are rejected) and TLS is verified against the OS
trust store. Nothing leaves the machine unless `otlp` is configured.

Per-source pre/post-snapshot command hooks (`#196`) quiesce a database,
container, or VM around every snapshot:

```sh
limnium schedule --source ~/photos --hook-pre "docker stop photos" --hook-post "docker start photos"
limnium schedule --hook-source photos --on-pre-failure continue --hook-timeout 180
limnium schedule --hook-source photos --clear-hooks
```

`post` always runs (even after a failed or aborted snapshot), hooks have
per-command timeouts, run in a minimal environment, and their redacted
output feeds `hook_failure` alerts and `hooks` telemetry. Details:
[`docs/command-hooks.md`](docs/command-hooks.md).

The daemon runs in the OS background resource class by default (#215):
`"throttle": "background"` in `daemon.json` applies macOS
`PRIO_DARWIN_BG` + throttled disk I/O policy, Windows
`PROCESS_MODE_BACKGROUND_BEGIN`, or Linux idle I/O priority + nice 5 at
startup, and defers scheduled scrub/drill/audit maintenance while the
user is actively using the machine (snapshots keep their RPO; the
deferral is bounded to 6 cycles). `"throttle": "normal"` opts out.
`limnium status --daemon` reports the effective class and the platform
calls that applied.

### Declarative policy engine and scheduled orchestration (#114)

One versioned `<vault>/policy.json` defines sources, RPO schedule, GFS
retention/legal holds, tier horizons, provider placement/redundancy,
cloud-sync settings, bandwidth limits, scrub/audit/anomaly/drill cadences,
alerting, anomaly thresholds, WORM, and hard guardrails. `limnium policy
show|validate|explain|plan|apply|reload|run` (and their `--daemon` IPC
twins) drive it:

```sh
limnium policy show --json                     # resolved policy + guardrails + 3-year forecast
limnium policy plan --years 3 --growth 100GB --enforce   # refuse guardrail breaches
limnium policy apply --dry-run --json          # complete mapped config diff, no writes
limnium policy apply --json                    # validate guardrails + persist policy.json + map legacy configs
limnium --daemon policy apply --file policy.json
limnium --daemon policy run --dry-run --force  # preview due maintenance actions
```

Apply validates guardrails first (cost caps/restore approval, retrieval
ceiling vs tier providers, manifests hot-only, WORM/provider eligibility)
and refuses clearly without touching files on a violation. It maps the
policy onto `daemon.json`, `vault.toml`, `tier.json`, `cost.json`, and
`redundancy.json` atomically while preserving legal holds, existing
sources, and webhook config that the policy does not describe. The
daemon and `limnium backup` enforce `guardrails.min_free_space_bytes` as
a pre-snapshot volume check (a snapshot below the floor is skipped with a
`snapshot-skipped` telemetry event and a low-space alert; `limnium
backup` refuses with a policy-refused error). The what-if projection
models dedup-aware retention reclamation alongside the GFS keep-set.

When `policy.json` exists, the daemon's maintenance cycle automatically
executes due actions — tier transitions, cloud sync, retention/prune,
scrub, PoR audit, restore drills, provider health checks, and anomaly
scanning with legal-hold pinning — with cadence state in
`<vault>/maintenance.json`, idempotency, `dry_run_destructive` protection
on destructive actions, cost-cap enforcement, status/telemetry, and alert
reporting (IPC `PolicyRun`, CLI `limnium --daemon policy run`). The GPUI
app's **Policy** screen shows the resolved policy, guardrails, forecast,
maintenance results, and a **Legal holds** panel (current holds, latest
anomaly summary, pin/release with a dry-run toggle over `holds` /
`holds-set`), with reload and confirmed apply actions. Details
and policy examples (personal, 3-2-1, cold archive):
[`docs/policy.md`](docs/policy.md).

### Retention policies, per-path rules, and tier transitions (#18)

Global GFS buckets (`hourly`/`daily`/`weekly`/`monthly`/`yearly`),
`--keep-latest`, and legal `--hold` snapshots live in `daemon.json`.
`limnium retention --path PATTERN <gfs flags>` adds a per-path rule
matched against snapshot source paths (prefix on component boundaries,
or `*`/`?` glob). A snapshot's effective policy is the first matching
rule, else the global policy; a rule with no fields falls back to the
global policy; holds from any rule are unconditional. Tier transitions
move aging slabs hot → warm → cold on the `[tiers]` schedule in
`vault.toml`, with a monthly cost projection; `limnium warm-back`
reverses a transition to the pre-tiering class and prints the estimated
retrieval cost. Details:
[`docs/retention-tiers.md`](docs/retention-tiers.md).

### Cloud buckets: S3-compatible transport, onboarding, and scheduled sync (#89, #90)

`limnium provider` can back a vault with an S3-compatible bucket
(AWS S3, Backblaze B2, Cloudflare R2, MinIO, Ceph RGW, Garage) over a
pure-Rust SigV4 client — no new dependencies, no C, and no network
calls until you explicitly configure and use a provider. Credentials
live in environment variables, files, or the OS keychain
(macOS Keychain, Linux Secret Service, Windows Credential Manager);
`providers.json` stores only a reference (`env:VAR`, `file:PATH`, or
`keychain:SERVICE/ACCOUNT`). Store a keychain entry with
`printf '%s' "$SECRET" | limnium secret set keychain:SERVICE/ACCOUNT --stdin`
(read from STDIN, never echoed) and delete it with `limnium secret delete`.

```sh
# One-command setup: add endpoint, bootstrap bucket, test, initial sync,
# and optionally schedule sync after every snapshot/prune
limnium provider setup --id b2 \
  --s3-endpoint http://127.0.0.1:9000 --bucket limnium-backups \
  --prefix slabs/ --region us-east-1 \
  --access-key-env B2_ACCESS_KEY_ID --secret-key-env B2_SECRET_ACCESS_KEY \
  --create-bucket --write-probe --schedule

# Or step by step
limnium provider add --id b2 --s3-endpoint http://127.0.0.1:9000 \
  --bucket limnium-backups --prefix slabs/ \
  --access-key-env B2_ACCESS_KEY_ID --secret-key-env B2_SECRET_ACCESS_KEY
limnium provider test --id b2 --write-probe       # list bucket (+ PUT/HEAD/DELETE probe)
limnium provider bootstrap --id b2 --create-bucket # bucket + layout validation
limnium provider sync --providers b2 --dry-run    # cost preview only, no network
limnium provider sync --providers b2              # resumable slab upload + failure report
limnium schedule --cloud-sync-providers b2        # daemon syncs after snapshot/prune
```

Sync uploads slab objects only (manifests/index stay hot), prints the
projected upload cost first, resumes from remote objects after a crash,
and reports per-slab failures. Archive classes (`--s3-object-class
GLACIER|DEEP_ARCHIVE`) use journaled `RestoreObject` + `HeadObject`
polling before ranged GETs. `https://` endpoints are supported
in-process: the std HTTP/1.1 stream is wrapped in rustls 0.23 with the
pure-Rust RustCrypto provider (`rustls-rustcrypto`) and server
certificates are verified against the OS native trust store
(`rustls-native-certs`) — no C crypto dependency and no skip-verify switch;
a private/enterprise CA can be trusted per HTTP-range endpoint via the
`ca_file` config field (`--tls-ca`), with optional mTLS
`client_cert`/`client_key` (`--tls-client-cert`/`--tls-client-key`);
`http://` remains supported for local proxies/gateways. Details and
examples: [`docs/providers.md`](docs/providers.md).

### WebDAV providers and Settings provider setup (#105, #90)

Self-hosted NAS/WebDAV collections are a first-class opt-in provider
transport (pure Rust over the std HTTP/1.1 client; `http://` and
`https://` endpoints use the same in-process rustls TLS layer as S3,
no C): Basic auth from credential references (`env:VAR`, `file:PATH`, or
`keychain:SERVICE/ACCOUNT`) or an INI credentials file (only references
are stored; resolved credentials are redacted),
`PUT`/whole+ranged `GET`/`HEAD`/`DELETE`, `PROPFIND` listing with a
`HEAD` probe fallback for servers that refuse PROPFIND, idempotent
`MKCOL` collection bootstrap, bounded retries, and the same
sync/placement/routing/restore/cost-preview path as S3.

```sh
limnium provider setup --id nas \
  --webdav-url http://127.0.0.1:8080/dav --webdav-prefix limnium/slabs/ \
  --webdav-username-env WEBDAV_USERNAME --webdav-password-env WEBDAV_PASSWORD \
  --create-bucket --write-probe --schedule
# Or add step by step:
limnium provider add --id nas --webdav-url http://127.0.0.1:8080/dav \
  --webdav-prefix limnium/slabs/ --webdav-credentials-file ~/.config/limnium/webdav.credentials
limnium provider test --id nas --write-probe
limnium provider bootstrap --id nas --create-bucket
limnium provider sync --providers nas --dry-run
```

The GPUI app's **Settings → Provider setup** card adds/edits/tests/
bootstraps/syncs/schedules/removes providers entirely over daemon IPC
(`ProviderList`, `ProviderSet`, `ProviderRemove`, `ProviderTest`,
`ProviderBootstrap`, `CloudSync`, `CloudSyncSchedule`), with credential
fields restricted to credential references (`env:` / `file:` /
`keychain:`) / env var names / credentials-file paths and validation
errors as toasts. CLI parity: `limnium --daemon provider …`.

OAuth consumer storages are also providers (#105): **Dropbox**, **Google
Drive**, and **OneDrive** speak their HTTPS REST APIs over the same
pure-Rust HTTP client. `limnium provider oauth <provider>` runs a
device-code or loopback PKCE flow and writes a `0600` token file
atomically; `providers.json` stores only a `file:PATH` token reference
(plus an `env:`/`file:`/`keychain:` client-secret reference and client
id — raw tokens are rejected; token files stay `file:PATH`). Tokens
refresh on expiry/`401` with bounded retries and
redacted errors; list/put/ranged-get/metadata/delete, upload sessions/
resumable uploads, cloud sync/resume/restore, and WORM refusal all mirror
the WebDAV path. SFTP/SSH is implemented with a self-contained pure-Rust
SSH-2 + SFTP v3 client (no C/assembly, MSRV 1.85; see `docs/providers.md`
— SFTP provider). SMB2/3 is implemented with a pure-Rust client over the
`smb2` crate (named-account NTLM, signed sessions by default, optional
SMB3 encryption, no `libsmbclient`/subprocesses/OS mount; see
`docs/providers.md` — SMB provider).

### Ransomware detection, WORM/Object Lock, and holds (#115)

`limnium anomalies` scans snapshot deltas for mass modification,
deletion, rename, extension changes, entropy spikes, and rapid churn,
pins pre-incident recovery points as legal holds, and can safe-restore
and scan a clean target. `limniumd` runs the same scan automatically
after every snapshot, raises an `audit_anomaly` alert (persisted in
`alerts.json` and delivered to subscribed webhooks) before retention
prunes, and pins the pre-incident snapshot.

Object Lock is enforced on S3-compatible providers: `provider sync` and
`provider place` configure the bucket (if needed) with
`Get/PutObjectLockConfiguration`, apply `PutObjectRetention` for every
locked slab, and mirror the lock into a tamper-evident, optionally
Ed25519-signed BLAKE3 audit chain in `worm-lock.json`; prune and GC
refuse locked objects before mutation. `limnium worm sync-manifests`
explicitly uploads snapshot manifests to Object Lock-eligible S3
providers (`snapshots/<manifest>`) and locks them with the policy
window; `limnium hold sync-providers` reconciles provider-side S3
Object Lock legal holds with the snapshot legal holds (recording state
in `worm-provider-holds.json`). Both support `--dry-run` (zero network
calls) and `--json`.

```sh
limnium anomalies --json                 # scan + pin + WORM audit
limnium hold list                        # daemon.json legal holds
limnium hold add 1 2 --dry-run --json    # show what would be held
limnium hold remove 2 --json             # release a hold
limnium hold sync-providers --dry-run --json  # plan provider-side legal holds
limnium worm audit --json                # policy + locks + chain summary
limnium worm verify --require-signature --json
limnium worm sync-manifests --dry-run --json  # plan manifest upload + lock
```

Signed snapshots (`--signing-key`) also write a signed **catalog
anchor** (`catalog.anchor.json`): the BLAKE3 digest of `catalog.json`,
snapshot count, and highest sequence, Ed25519-signed over its canonical
payload and pinned in `keys/signers.json`. `limnium anchor verify`
checks the signature and reports `fresh`, `ahead`, `rollback`, or
`modified` for the live catalog; keep a copy offsite (`limnium anchor
sign --out <file>`) and verify it with `limnium anchor verify --file
<file>` to detect a rolled-back catalog and anchor together.

```sh
limnium anchor sign --signing-key signer.pem --out offsite-anchor.json --json
limnium anchor show --json               # local anchor document
limnium anchor verify --file offsite-anchor.json --json
```

Details and prerequisites: [`docs/ransomware.md`](docs/ransomware.md).

### Signed compliance report (#210)

`limnium compliance report` gathers the evidence an auditor asks for —
retention policy, legal holds, verify coverage, the WORM audit chain,
the catalog anchor, and RPO cadence — into one typed document that names
the policy it was evaluated against, evaluates it into stable
`pass` / `warn` / `fail` checks, signs it with the vault's Ed25519
identity, and renders the same numbers as JSON, Markdown, or (behind the
`pdf` feature) PDF. `limnium compliance verify` checks the signature and
recomputes the summary from the live vault, listing every value that
drifted since the report.

```sh
limnium compliance report --period 90d --sign --markdown report.md --pdf report.pdf --json
limnium compliance verify <vault>/compliance-report.json --json   # signature + drift
```

Control mapping, check semantics, and what the report does not claim:
[`docs/compliance.md`](docs/compliance.md).

### Compliance evidence packs, residency, and DSR (#295)

`limnium compliance pack --framework iso27001|soc2|nis2|dora|gdpr|eu-ai-act`
emits a signed, verifiable JSON/Markdown/PDF evidence bundle mapped to
the framework's controls, with explicit gaps and manual attestations;
`limnium compliance verify-pack` verifies it offline (digest + signature)
or against the vault (signer pinning + drift). `limnium residency`
applies and enforces a data-residency/egress policy with a hash-chained
egress ledger, and `limnium dsr search|export|delete|verify` handles
data-subject requests across snapshots with a decision report and audit
ledger (legal holds refuse by default; overrides are audited).

```sh
limnium compliance pack --framework iso27001 --period 90d --sign --markdown pack.md --json
limnium compliance verify-pack <vault>/compliance-pack-iso27001.json --json
limnium residency apply residency.json --json
limnium residency report --markdown residency.md --json
limnium dsr search 'alice' --json
limnium dsr export 'alice' --dest /tmp/dsr-out --dry-run --json
limnium dsr delete 'alice' --json                 # read-only plan
limnium dsr delete 'alice' --confirm <plan_id> --json
```

Details, honest limits (no certifications; erasure needs per-drop-key
vaults), and control mappings: [`docs/compliance.md`](docs/compliance.md).

### Air-gap export to detachable media (#209)

A marked offsite disk (`limnium-export-id`, never identified by mount
path) receives checksummed, self-describing export sets — a copy of the
vault, `SHA256SUMS`, a restore `README.md`, the recovery kit, and an
`export.json` manifest — each built in a `.partial` directory, verified
by SHA-256 plus a sampled or full restore verification of the copy, and
only then renamed into place. The daemon runs the export on schedule
when the disk is attached and reports `waiting_for_media` otherwise;
rotation keeps the newest N sets and never touches anything else.

```sh
limnium export init --to /Volumes/OFFSITE               # mark the disk once
limnium export run --to /Volumes/OFFSITE --rotate 2 --verify sample
limnium export verify --to /Volumes/OFFSITE             # checksums + restore sample
limnium export list --to /Volumes/OFFSITE
limnium schedule --export-to /Volumes/OFFSITE --export-every 1d --export-rotate 2
```

Credentials (`daemon.json`, `providers.json`, private keys) are never
copied. Details, set layout, and threat-model assumptions:
[`docs/air-gap.md`](docs/air-gap.md).

### Resilience orchestration: clean room, canaries, 3-2-1-1-0, attested drills (#297)

`limnium cleanroom run` restores a snapshot into an owner-only isolated
sandbox (or prepares a network-disabled QEMU/container launch plan),
verifies drift and ransomware artifacts, optionally runs a drill, tears
down, and reports. `limnium canary plant|scan` detects ransomware canary
violations and delta anomalies, raises `ransomware_suspected` / `anomaly`
alerts, recommends a clean recovery snapshot, and quarantines compromised
snapshots with legal-hold pinning. `limnium immutable status|preset|
verify-media|rotate-media|roundtrip|runbook|lock` orchestrates the
3-2-1-1-0 model (offline media + Object Lock + independent copy), and
`limnium drill --attest` produces signed RTO/RPO evidence with JSON
Schema, trend history, SLA alerts, and a compliance `recovery.drill`
check.

```sh
limnium cleanroom run 42 --network none --attest --signing-key signer.pem --out drill.json --markdown drill.md
limnium canary plant ~/Documents --count 4
limnium canary scan --seq 42 --quarantine
limnium immutable status
limnium immutable roundtrip --to /Volumes/OFFSITE
limnium drill 42 --attest --signing-key signer.pem --out report.json --markdown report.md
limnium drill --verify report.json --trend --schema
```

Details: [`docs/resilience.md`](docs/resilience.md).

### Identity and configuration recovery (#298)

`limnium identity add|backup|inventory|plan|restore|verify-audit` performs
read-only, redacted export of Active Directory/LDAP, Entra ID/Graph,
Okta, and Google Workspace Directory with change deltas and tombstones,
byte-identical export restore, and guarded Graph apply behind a plan
confirmation token. `limnium config add|backup|inventory|graph|plan|
restore|verify-audit` snapshots Git repositories (bare mirrors, LFS
pointers), seals SSH/GPG keys, certificates, ACME configs, and KMS
metadata, inventories certificate expiry, builds a service dependency
graph, and restores in dependency order (identity → secrets →
certificates → config → data) with partial restore and a hash-chained
audit log.

```sh
limnium identity add --id entra --kind entra --token-ref file:/secure/graph.token
limnium identity backup --id entra
limnium identity plan --id entra --to /restore/identity --out plan.json
limnium identity restore --id entra --plan plan.json --confirm <plan_id>
limnium config add --id repo --kind git --path ~/src/payments
limnium config backup
limnium config graph
limnium config plan --to /restore --out plan.json
limnium config restore --plan plan.json --confirm <plan_id>
```

Details: [`docs/identity-recovery.md`](docs/identity-recovery.md).

### Read-only WebDAV snapshot mount and transfer limits (#97)

`limnium serve --webdav` exposes every snapshot and every recorded file
version as a read-only WebDAV tree under `/dav/` — no FUSE, no C
dependencies, pure Rust. Probe/list with `PROPFIND` (Depth 0/1), read
with `GET`/`HEAD` (single byte ranges honored and decoded through the
vault), browse from Finder (*Go → Connect to Server…* →
`http://host:port/dav/`) or `curl`. All mutating methods (`PUT`,
`DELETE`, `MKCOL`, `MOVE`, …) are refused with `405`; nothing is ever
written to snapshots.

```sh
# Serve a vault read-only with bearer auth (or Basic: password = token).
limnium --vault /srv/vault serve --bind 127.0.0.1:7878 \
  --token laptop=tok-laptop --webdav

curl -u dav:tok-laptop -X PROPFIND -H 'Depth: 1' \
  http://127.0.0.1:7878/dav/snapshots/
curl -u dav:tok-laptop -r 100-199 \
  http://127.0.0.1:7878/dav/snapshots/00000001/big.bin   # 206 partial content
curl -u dav:tok-laptop \
  http://127.0.0.1:7878/dav/versions/notes.txt/00000001   # historical bytes
```

With no tokens configured, `--webdav` is allowed on a loopback bind only
(anonymous read-only); a non-loopback anonymous bind is refused. Mapping:
`/dav/snapshots/<seq>/<path>`, `/dav/latest/<path>`,
`/dav/versions/<path>/<seq>`.

### Read-only FUSE snapshot mount (`limnium mount`)

With the opt-in `fuse` Cargo feature (`cargo build -p limnium-cli --features fuse`,
pure-Rust `fuse3`, no C build dependencies), any snapshot can be mounted
directly as a read-only filesystem:

```sh
limnium --vault /srv/vault mount latest /mnt/snap
limnium --vault /srv/vault mount 12 /mnt/snap --path Documents --json
umount /mnt/snap            # Linux/macOS; or `fusermount3 -u /mnt/snap`
```

`<seq|latest>` selects the snapshot and `--path <subtree>` exposes only
one subtree as the mount root. Runtime prerequisites: Linux needs
`/dev/fuse` plus the `fuse3` package (`fusermount3`) for unprivileged
mounts (root mounts use `mount(2)` and require `--allow-root`); macOS
needs macFUSE. Windows has no FUSE build — use `serve --webdav`.
The mount is strictly read-only (every mutation returns `EROFS`), runs in
the foreground (Ctrl-C unmounts cleanly), never takes the vault lock or
writes to the vault, and requires an empty real directory outside the
vault as the mount point. Encrypted vaults unlock with `--identity`.
Details: [`docs/fuse-mount.md`](docs/fuse-mount.md).

`limnium serve` can also terminate TLS in-process: pass `--tls-cert
<chain.pem> --tls-key <key.pem>` (or set `tls_cert`/`tls_key` in
`serve.json`) and the same endpoint — catalog, locate, ranged slabs,
manifests, health, and `/dav/` — serves HTTPS with rustls 0.23 + the
pure-Rust RustCrypto provider (`rustls-rustcrypto`), `ALPN` `http/1.1`,
and startup validation of the PEM certificate chain and
`PKCS#8`/`PKCS#1`/`SEC1` private key (including key/cert match; keep the
key `0600`). Add `--tls-client-ca <client-ca.pem>` (or `tls_client_ca`
in `serve.json`) to require client certificates signed by those CAs
(mTLS); bearer tokens remain required on every protected route.
Certificate, key, and client-CA files are re-checked by size/mtime on
each accepted connection and swapped in without restart (an invalid
update logs a warning and keeps the previous configuration). `limnium
--json serve` reports `tls`, `mtls`, and a `tls_info` summary (chain
length, client CA count, protocols, cipher suites, ALPN, reload
counters). Plain HTTP remains the default. `limnium agent`, remote
restore (`--from https://…`), and target pairing verify `https://`
certificates against the OS native trust store with no skip-verify
switch; `https://` also works through a reverse proxy. `--tls-ca <pem>`
adds a private/enterprise CA trust anchor and
`--tls-client-cert`/`--tls-client-key` present an mTLS client certificate
(validated before use, paths stored in `targets.json` for paired targets
and reused by `target test` and daemon scheduled pushes; never key
contents). Library clients use `HttpClient::new_with_tls` /
`ClientTlsOptions` or `with_client_auth` + `with_ca_file`. Details and a
dev-cert recipe:
[`docs/providers.md`](docs/providers.md#serve-tls-in-process-https-30).

Bandwidth limits and UTC windows apply to `serve` (request bodies
and response bodies, including WebDAV GETs), `agent` pushes, routed
provider transfers, and the daemon config (`schedule --upload-bps …
--download-bps … --burst-bytes … --pause-window HH:MM-HH:MM`, persisted
in `daemon.json` / `serve.json` / `providers.json`'s `limits` object,
exposed over daemon IPC as `ScheduleSet.limits`):

```sh
limnium serve --webdav --token laptop=tok --download-bps 524288 \
  --upload-bps 131072 --burst-bytes 65536 --pause-window 22:00-06:00
limnium --vault http://lake:7878 agent --source ~/Documents --token tok \
  --upload-bps 262144 --burst-bytes 32768
```

The limiter is a shared token bucket: concurrent streams reserve fair
waits, burst capacity defaults to one second of the rate, and UTC
windows (wrapping past midnight) can pause transfers or, scoped to
`days` (`mon`…`sun`), override the upload/download rate while active
(`policy.json` `bandwidth.burst_bytes` and every `bandwidth.windows`
entry — day scope and per-window rate overrides included — map onto
`daemon.json` `limits`).
Details, security boundary, the macOS File Provider extension and the
NAS/SMB/WebDAV pairing evaluation: [`docs/webdav-bandwidth.md`](docs/webdav-bandwidth.md).

### Exceed iCloud: device backup, Photos, continuous sync

iPhone/iPad backups from Finder/iTunes can be inspected and imported
(`limnium device inspect|import|verify`), `.photoslibrary` packages
backed up and exported (`limnium photos inspect|backup|export`), and
the daemon can snapshot watched sources after a journal debounce window
(`limnium schedule --continuous 30`, off by default). All three keep
the data in your own encrypted vault — no cloud account required. See
[`docs/icloud.md`](docs/icloud.md) for the scope/privacy model and the
exceed-iCloud checklist.

### Enterprise administration and MSP control plane (#303)

OIDC/SAML SSO, SCIM 2.0 provisioning, fine-grained RBAC (`limnium authz
check|simulate`), TOTP MFA enforcement, dual-control approvals and
break-glass sessions, a hash-chained audit log, SIEM forwarding
(syslog/CEF/webhook/OTLP/file with retry queues), ServiceNow/Jira/
Slack/Teams/PagerDuty integrations, and a multi-tenant MSP control plane
(quotas, metering, billing reports, white-label portals, legal hold,
tenant export/delete) with an OpenAPI 3.1 REST API
(`limnium admin serve`, `docs/openapi/limnium-admin-api.json`). See
[`docs/enterprise-admin.md`](docs/enterprise-admin.md).

### Distribution, restore targets, and developer ecosystem (#305)

Signed-artifact packaging across macOS, Windows (MSI/MSIX/winget/Scoop/
Chocolatey), Linux (deb/rpm/Flatpak/AppImage), plus Docker, Helm,
Ansible, appliance-image docs, and owner-gated marketplace steps
([`docs/distribution.md`](docs/distribution.md),
[`docs/marketplace.md`](docs/marketplace.md),
[`docs/appliance.md`](docs/appliance.md)). Mobile companion PWA
(`limnium serve --companion`,
[`docs/mobile-companion.md`](docs/mobile-companion.md)). Restore/export
targets: VMDK, VHD, OCI container image, Kubernetes PVC packages, and
NBD/iSCSI client scripts
([`docs/universal-restore.md`](docs/universal-restore.md)). Developer
ecosystem: Python/JS/Rust SDKs (`sdk/`), plugin/hook SDK and conformance
vectors ([`docs/plugin-sdk.md`](docs/plugin-sdk.md)), and a deterministic
CycloneDX SBOM generator (`scripts/generate-sbom.py`).
### Database point-in-time and CDC backups (#302)

`limnium db backup|restore|pitr|list` protects PostgreSQL, MySQL/MariaDB,
SQL Server, MongoDB, and Redis directly: consistent base backups plus
incremental change-log archiving (WAL streaming, binlog dump, TDS
full/differential/log chain, oplog tail, Redis replication stream) with
point-in-time recovery to a chosen timestamp or LSN. Every wire protocol
is implemented in pure Rust (no `pg_dump`/`mysqldump`/`sqlcmd`/`redis-cli`
subprocesses, no C client libraries); credentials are references only
(`env:`, `file:`, `keychain:`); TLS uses the same pure-Rust rustls stack
with no insecure-skip-verify mode. Backups are committed as ordinary flat
vault snapshots (tag `db:<id>`), so client-side encryption, dedup,
`verify`, `prune`, and `drill` apply unchanged; checkpoints make log
streams resumable and every archived segment carries a verified SHA-256.
See [`docs/database-backup.md`](docs/database-backup.md) for the
compatibility matrix, PITR guarantees and limitations, CLI reference,
and test layout.

### Performance and benchmarks (#304)

The benchmark suite measures backup (cold + incremental mutation rounds),
restore, single-file restore, verify (full/sample/frame audit), prune,
and peak RSS on deterministic corpora, with multi-round medians and IQR
noise bands (`BENCH_ROUNDS`), a variance-aware regression gate that only
compares matching config/engine/hardware (`bench/compare_results.py`),
a PR smoke benchmark, and a scale suite (`bench/scale-bench.py`) covering
realistic source/media/archive/database/VM-disk corpora, a million-file
metadata-heavy tree, and a clearly-labelled petabyte projection derived
from measured rates. See
[`docs/performance.md`](docs/performance.md) and
[`bench/results/README.md`](bench/results/README.md) for methodology,
results, and reproduction commands.

### Guarantees

- **Crash-safe by construction.** Slabs and their WAL registration are
  durable before a snapshot's manifest commits; a crash leaves at most
  an orphaned slab (reclaimed by prune), never a torn snapshot. Pinned
  by a test that SIGKILLs the daemon mid-snapshot three times running,
  plus a direct crash-window simulation: the vault opens, the
  uncommitted snapshot is dropped (its unreferenced manifest removed),
  and prior snapshots stay restorable.
- **Single writer.** The vault takes an advisory lock; `limniumd` and
  offline CLI commands never write concurrently.
- **Verified restores.** Every drop is BLAKE3-checked on decode.

## Security

The vulnerability disclosure process, supported versions, and response
targets are in [SECURITY.md](SECURITY.md). The threat model — vault
confidentiality and integrity, key management and HPKE envelopes,
daemon IPC access control, `serve`/agent bearer tokens, provider
credentials, supply chain (SBOM, signed and reproducible releases),
backup tampering/ransomware and Object Lock, hardening defaults, and
the pre-1.0 independent review plan — is in
[docs/security/threat-model.md](docs/security/threat-model.md). The
independent audit readiness pack, supply-chain/SBOM/provenance notes,
and audit status (not yet performed) are collected in the
[trust center](docs/trust-center.md).
