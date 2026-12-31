# Format support and N-version compatibility (#217)

Long-term archival is the core promise: a vault written by an older
Limnium must still open, list, search, verify, and restore byte-for-byte
with today's binary. This document states the support window and ties it
to executable proof.

## Support window

Limnium reads **every released vault format version since `0.1.0`**. The
engine's default writer output has been byte-identical across 0.3.93 →
0.4.11 (pinned by the engine's `v1_freeze_pin` test and its frozen-v1
declaration), so `0.1.0` is the first and, so far, only captured version.

| Format version | Fixture | Captured with | Status |
|---|---|---|---|
| `0.1.0` | `limnium-cli/tests/format_compat/vaults/0.1.0/` | limnium 0.1.0 · limnifs-core 0.4.0 | current — restored in CI on every PR |

A version is removed from the table only at a major release, with a
written migration path in the release notes. Until then, every test run
of `cargo test -p limnium-cli --test format_compat` exercises each row.

## What the fixture is

`limnium-cli/tests/format_compat/vaults/<version>/` holds:

- `vault/` — a real vault captured by that release's binary: `catalog.json`,
  one snapshot manifest, one slab drop, `vault.toml`/`vault.idx`/`vault.wal`,
  and the health files the verify run wrote (lock files are never captured);
- `expected/` — the exact source tree that was snapshotted (`README.md`,
  `docs/notes.txt`, and a 128 KiB deterministic binary so slab drops, not
  only inline manifests, are covered);
- `FIXTURE.json` — the version, the tool versions that captured it, the
  SHA-256 of each expected file, and the list of vault files.

## What the test proves

`limnium-cli/tests/format_compat.rs` runs the current `limnium` binary
against a copy of every fixture:

- `snapshots --json` lists the snapshot (with its sequence number);
- `ls <seq> --json` lists the tree and contains `README.md`;
- `find notes.txt --json` locates `docs/notes.txt`;
- `verify --json` audits at least one drop and reports no failures;
- `restore <seq> --to <dir> --json` writes all three files and each one is
  **byte-identical** to `expected/`;
- every fixture version is listed in the table above (capturing a version
  without documenting it fails CI).

Because the test runs inside the ordinary `cargo test -p limnium-cli`
suite, the existing Test CI jobs enforce it on every PR — no extra
workflow is needed.

## Capturing a new version

Run once from the tagged commit whose format version should stay readable
(commit the result in the same release PR or a follow-up):

```sh
scripts/format-fixture.sh X.Y.Z                  # builds + captures
scripts/format-fixture.sh X.Y.Z --bin-dir dist   # or a prebuilt limnium
```

The script creates the deterministic source tree, runs `limnium init`,
`backup`, and `verify`, copies the vault (minus lock files) and the source
tree into `limnium-cli/tests/format_compat/vaults/X.Y.Z/`, and writes
`FIXTURE.json`. Add the new row to the table above in the same PR.

## Engine side

The container format itself is specified and conformance-tested by the
engine (`limnifs`): its 230 conformance vectors, the frozen-v1 declaration
and `docs/api-stability.md`. The public, versioned container format
specification with an independent reader is tracked in limnifs/limnifs
#571; this page covers Limnium's own catalog/anchor/health layout and the
end-to-end restore proof.
