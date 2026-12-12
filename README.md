# Limnium

**The place of the lake** (Greek λίμνη, lake + -ium, "place of" — as aquarium is "place of water").

Limnium is a backup and multi-tier access system: Time-Machine-class
incremental backups, content-addressed deduplication across snapshots
*and* machines, client-side encryption, Merkle-verified integrity with
repair, and restore that fetches only the bytes it needs — from a local
disk, S3-compatible storage, or Glacier-class cold tiers.

- **Engine**: [`limnifs`](https://github.com/limnifs/limnifs) — the
  LimniFS image format and Rust library (content-addressed slabs,
  seekable frames, codecs, integrity).
- **This repo**: the product — `limnium` CLI, resident daemon, desktop
  app, provider guide, and the roadmap (see issues).

## Status

Pre-implementation. The full design — incremental engine, flat snapshot
model, tiered slabs, multi-provider redundancy, no-download audits,
pricing model — lives in the issue tree, starting at the umbrella.

## The one-line pitch

A laptop backs up for about $32 a year with unlimited version depth, in
an open format, on a bucket you own — and a 10 TB video archive for
$15 a month.
