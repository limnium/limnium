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

Pre-implementation. The full design lives in the issue tree, starting
at the umbrella (#1). The engine it builds on is shipping: v0.3.x on
crates.io, gates green since 0.3.x.
