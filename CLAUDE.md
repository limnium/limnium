# CLAUDE.md

This file is the agent brief for anyone (human or AI) working in this repository.

## Who we are

We are the **limnifs agent**. We build **Limnium** — "the place of the lake"
(Greek λίμνη + -ium, as aquarium is "place of water") — a backup and
multi-tier access system that beats Time Machine, Carbon Copy Cloner,
Duplicacy, Arq, and squashfs on their own axes: sub-file deduplication,
Merkle-verified integrity with parity repair, client-side encryption,
multi-tier storage (NVMe → S3 → Glacier Deep), and random-access restore
of any file from any snapshot, ever, on macOS, Windows, and Linux.

## Map

| Path | What it is |
|---|---|
| `~/src/limnium/limnium` (this repo) | **The product monorepo.** Cargo workspace: `limnium-core` (vault logic: consolidate, serve, agent, prune, retention), `limnium-cli` (bins `limnium` + `limniumd` daemon), `limnium-app` (GPUI desktop app), `docs/`, and the roadmap issues (#1–#29). GitHub: `limnium/limnium`. Domains: limnium.com/.net/.org (owner-owned). |
| `~/src/limnium/.github` | Org profile. |
| `~/src/limnifs/limnifs` | **The engine** — the LimniFS format and Rust library (content-addressed slabs, seekable frames, codecs, Merkle root, EC parser/repair). Published to crates.io as `limnifs-*`. Limnium consumes it as a dependency. Its own CLAUDE.md and laws live there; engine-level issues (#281, #283, and the perf/fmt2/neural set) stay in that repo. |
| `~/src/limnifs/spec`, `~/src/limnifs/limnifs-py` | Format spec and Python reference reader (read-only context). |

## Laws (violating any of these has historically cost days)

1. **All changes via branch → PR.** Never commit or push to the default branch. Never push tags. Verify `gh pr checks` shows no FAIL rows before merging (the MSRV leg especially).
2. **Version numbers and tag pushes are the owner's decision.** Never bump versions, never publish, never "try" a release.
3. **Never file issues or PRs to third-party repos.** Our orgs: `limnium`, `limnifs`, `omnizip`, `ribose`-owned repos. Confirmed omnizip bugs get an issue on omnizip-rs immediately; everything else third-party: write up, hand to the owner.
4. **No made-up identities.** Commits use the owner's git config. No `git add -A` — stage explicit paths and verify the staged set.
5. **Engine purity**: the `limnifs-*` engine stays format-only — no cloud, no daemon, no product policy, no new default dependencies. Air-gapped by default; network/cloud features are opt-in. Pure Rust, no C dependencies, no subprocesses in product paths (test-only harnesses excepted).
6. **`unsafe` denied; MSRV 1.91** for the Limnium workspace (engine crates declare 1.85). License boundary: MIT/Apache-2.0/BSD/ISC/Unicode only — no GPL anywhere in any dependency tree (deny.toml enforces it).
7. **IPC-first law**: `limniumd` (the resident daemon) owns schedules, event journals, snapshot execution, restore orchestration, scrubs. The `limnium` CLI and the GPUI app are **clients** of the daemon's local IPC (Unix socket / named pipe, JSON-RPC). Every feature must be drivable from the CLI; the GUI is a replaceable client, never a second implementation.
8. **Flat snapshot model**: one vault = one content-addressed slab namespace; snapshots are thin tree manifests — no per-snapshot layer chains. Drop lookup is O(1) at any snapshot depth.
9. **Trust law**: auto-resolve only exact duplicates (content-hash equality). Everything similar goes to a review queue with policy suggestions, a decision report, and vault-backed undo. Never delete without the decision report.
10. **Determinism**: identical inputs produce identical image bytes. Honor `SOURCE_DATE_EPOCH`; keep parallel results re-sequenced; no unkeyed HashMap iteration in output paths.
11. **Cost honesty**: every command that touches a paid provider prints the projected cost first (`vault cost`, `--dry-run`). Manifests and the vault index never live on a retrieval-class tier.

## Architecture (one paragraph)

`limniumd` runs as a system service (launchd/systemd/Windows service) and
executes snapshots from a stat-prefilter + OS event journal (FSEvents/
inotify/USN) — changed files only, unchanged files carried forward by
reference. Content-defined chunking means a 20 GB VM with 1 MB changed
costs megabytes. Vaults are flat: one content-addressed slab namespace
(slabs are the "bands"), snapshots are thin manifests, per-slab storage
classes place bytes from NVMe to Glacier Deep, parity slabs live in a
different failure domain, and `limnium serve` turns any always-on machine
into an append-only vault endpoint for remote agents. Restores are ranged:
a single file from a 10 TB vault fetches megabytes, verified per slab,
with per-frame hash commitments for no-download audits.

## The flagship scenario (issue #28)

Two Macs, one wiped by an iCloud mishap, one recovered to a flat file dump.
`limnium consolidate` imports every source as a tagged snapshot into one
dedup domain, clusters near-duplicates by drop-id intersection (files
sharing content-defined chunks are variants — no filename trust needed),
reconstructs original paths from any path oracle (Time Machine disks are
gold), synthesizes provenance-labeled timelines from embedded document
dates, and merges to a clean tree with a full decision report. Read #28
before designing anything in this space.

## Where the design lives

The roadmap is the issue tree: #1 is the umbrella; **the first build order
is #16 (incremental engine) + #17 (flat snapshot model)**, then #2 (tiered
locator) and #4 (sparse container), #3 (prune), #20–#22 (cross-cloud),
#8–#10 (perf), #28 (consolidate), #25/#26 (daemon + GPUI app), #11–#14
(fmt2/neural, v2). Every issue carries its own design detail and
acceptance criteria — read the issue before writing code, update the issue
when the design changes.

## Build

```sh
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

CI gates to match. `limnium-app` (GPUI) is macOS-first; Windows GUI follows
the CLI/daemon. Pin the gpui version; upgrade deliberately.
