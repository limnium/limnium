# Limnium

**The place of the lake** (Greek λίμνη, lake + -ium, "place of" — as aquarium is "place of water").

Limnium is a backup and multi-tier access system: Time-Machine-class
incremental backups, content-addressed deduplication across snapshots
*and* machines, client-side encryption, Merkle-verified integrity with
parity repair, and restore that fetches only the bytes it needs — from
a local disk, a home server, S3-compatible storage, or Glacier-class
cold tiers.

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
replaceable client by law. Vaults are flat: one content-addressed slab
namespace, snapshots as thin manifests, per-slab storage classes from
NVMe to Glacier Deep, parity across providers, and append-only serve
endpoints for remote targets.

## Status

**First usable version — local backups work end to end.** `limnium`
takes incremental, content-deduplicated snapshots into a local vault,
restores any file or subtree from any snapshot, verifies integrity,
and prunes by refcount; `limniumd` schedules it and serves the CLI and
GUI over local IPC. Builds on engine v0.3.63 (crates.io), which carries
the flat vault model, the `query`/`verify` modules, and stat-tuple
carry-forward. Next in the issue tree (#1): tiered storage (#2), the
sparse container (#4), prune retention policies (#18), cross-cloud
(#20–#22), and consolidate (#28).

## Quickstart

```sh
cargo build --release
export PATH="$PWD/target/release:$PATH"

limnium init                                   # ~/.limnium/vault (or --vault DIR)
limnium backup ~/Documents --tag first         # incremental from here on
limnium snapshots                              # list
limnium status                                 # "5.2 TB logical → 1.8 TB stored (2.9×)"
limnium restore 1 --to /tmp/restored            # whole snapshot, or --path sub/tree
limnium verify                                 # BLAKE3-verify every drop
limnium prune --keep-latest 30                 # refcount prune, dead slabs reclaimed
```

Unchanged files cost nothing: the second snapshot of an untouched tree
reads zero bytes of file content and writes zero slabs. A 2 KB edit to
a large file costs a few chunks, not the file.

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

### Guarantees

- **Crash-safe by construction.** Slabs and their WAL registration are
  durable before a snapshot's manifest commits; a crash leaves at most
  an orphaned slab (reclaimed by prune), never a torn snapshot. Pinned
  by a test that SIGKILLs the daemon mid-snapshot three times running.
- **Single writer.** The vault takes an advisory lock; `limniumd` and
  offline CLI commands never write concurrently.
- **Verified restores.** Every drop is BLAKE3-checked on decode.
