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
single-laptop backup to recovery forensics.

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
browser, and duplicate-review screens are live over IPC. Builds on
engine v0.3.67 (crates.io); a nightly 10k-snapshot soak workflow pins
the product-scale contract. The sparse-container config/export (#4) and
the per-path retention + tier-schedule engine (#18) are in place. Next
in the issue tree (#1): tiered storage locators (#2), cross-cloud
(#20–#22), and PoR-lite frame audits (#22).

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
```

### Sparse container & sync (#4)

`limnium init` writes `vault.toml` (band target = engine slab max,
locator class, encryption profile, tier horizons). Slabs are
content-addressed (`slab-<ordinal>-<hash8>.bin`) and immutable, so the
rsync/upload story is trivial: **upload only slab files whose names the
remote lacks** — unchanged slabs cost zero bytes even when other slabs
changed (unlike sparse bundles, where touching one band re-uploads the
whole band). Prune deletes exactly the unreferenced slabs, never
repacks, and `limnium export sparsebundle` writes a sparsebundle-shaped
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

### Metadata fidelity (#19, #23)

Snapshots record a portable metadata superset: POSIX mode/ownership/times,
host xattrs (macOS resource forks and FinderInfo, user xattrs), and the
engine's reserved `limnifs.meta.*` fields (birthtime, BSD `st_flags`,
Windows attributes/security descriptors, ACLs, NTFS ADS, unknown future
keys — preserved opaquely). Restore materializes what the target OS
supports: mode, ownership, mtime/atime/birthtime, host xattrs, hardlink
identities, symlinks, macOS BSD flags, Linux POSIX ACLs, Windows
ADS/attributes.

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
OS. `--fidelity strict` fails before materializing when any entry would be
lossy. Engine 0.3.67 captures birthtime, macOS BSD flags, Windows
attributes, and host xattrs; macOS ACLs, Linux capabilities/POSIX ACLs
and Windows ADS/security descriptors are materialized when present in the
manifest but are not yet captured by the engine (and are reported as
lossy/product gaps).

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

### The daemon

```sh
limnium schedule --source ~/Documents --rpo 5m  # what to protect, how often
limnium daemon install                          # launchd (macOS) / systemd (Linux):
                                                # starts at login, kept alive
limnium daemon status                           # installed? loaded?
limnium status --daemon                         # CLI as a client of the daemon
limnium daemon uninstall                        # stop and remove
limniumd --once                                 # cron/launchd mode: one pass, exit
```

`limniumd --watch` (build with `--features watch`) records the OS event
journal (FSEvents / inotify / USN) between snapshots. A lost journal
only costs speed — every snapshot stays correct through the stat
pre-filter.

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
