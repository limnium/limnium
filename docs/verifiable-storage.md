# Verifiable storage and engine 0.4 surface (#201)

Limnium consumes the LimniFS 0.4 engine (`limnifs-core/-write/-format`
`0.4.x`). This page tracks what is surfaced today, what is opt-in, and
what waits on engine work.

| Capability | Limnium status | Engine door |
|---|---|---|
| Selective disclosure: `limnium prove` / `limnium prove-verify` (membership + `size<=N` / `hash-prefix=<hex>` predicates) | **surfaced** (direct CLI, JSON + text) | `limnifs_core::prove` (already serializable) |
| Storage timestamp anchors: `limnium storage-anchor` / `limnium storage-anchor-verify` (OTS-compatible pending proofs + Bitcoin block-header verification) | **surfaced** (distinct from the catalog `anchor`; JSON + `.ots`) | `limnifs_core::anchor` |
| Profiles (`--profile max-speed\|balanced\|competitive\|web\|embedded\|max-ratio-fast\|balanced-solid\|max-ratio-seekable\|archive\|max-ratio-blocks\|max-ratio\|max-ratio-ultra\|max-read\|max-write\|max-write-rw\|max-read-rw\|balanced-rw`) | pass-through on `backup`; tier defaults: `balanced` active / `archive` cold (#273) | `limnifs-write` |
| PoR challenge/respond/verify (`por challenge|respond|verify`) | pending engine serde/JSON contracts | limnifs#591 |
| `verify --deep --repair` (self-healing EC repair) | pending engine orchestrator API | limnifs#592 |
| `erase --drops <ids>` (per-drop key destruction) | pending engine `erase_drops` API | limnifs#593 |
| Network-first reads via remote locators in `sync` | pending engine locator-extension confirmation | limnifs#594 |
| Signature verification / signing-mldsa | opt-in per owner policy (never default) | `signing-mldsa` feature |

## Selective disclosure

```sh
# Membership proof for one file (bound to the snapshot manifest root)
limnium prove 1 docs/report.pdf --out report-proof.json

# Predicate proof: prove size <= 10 MiB, or a content hash prefix
limnium prove 1 docs/report.pdf --predicate 'size<=10485760' --out report-size.json
limnium prove 1 docs/report.pdf --predicate 'hash-prefix=ab12cd34' --out report-hash.json

# Verify against the expected manifest root (default: the proof's declared root)
limnium prove-verify report-proof.json --root <64-hex-or-b3-root> --json
```

A proof discloses only the path, the requested statement, and the
BLAKE3 inclusion path chunks needed to recompute the manifest Merkle
root — never the file content or other entries. For slice-backed files
the engine commits per-drop IDs rather than a whole-file digest; supply
`--content-hash <hex>` when using hash predicates on them.
A predicate that does not hold is refused at generation time (the
prover never emits a proof that would fail verification).

## Storage anchors (OpenTimestamps-compatible)

```sh
# Build a pending anchor proof for the latest (or --seq N) manifest root
limnium storage-anchor --seq 1 --calendar https://a.pool.opentimestamps.org \
  --out anchor.json --ots-out anchor.ots

# Verify: JSON or .ots; optional expected root and Bitcoin block header
limnium storage-anchor-verify anchor.json --json
limnium storage-anchor-verify anchor.ots --root <root> --header <160-hex> --json
```

Verification statuses: `pending` (calendar attestation only),
`path_verified` (ops path reaches the commitment, no block header
supplied), `verified` (ops path reaches the supplied/embedded block
header merkle root, reporting block height and block time). A digest
mismatch, conflicting headers, or a merkle-root mismatch fails
verification with a non-zero exit. The engine verifies proof structure
and header binding; it does not perform proof-of-work validation
against a chain — treat the Bitcoin header as the trust anchor you
supplied.

## Tests

- `limnium-cli/tests/engine_surface_cli.rs`: membership and predicate
  proofs for inline and slice-backed files, predicate refusal, tamper
  detection, wrong-root failure, `.ots` and JSON anchor round-trips,
  Bitcoin header verification (embedded and `--header`), header conflict
  refusal, and human output.
- Engine work tracked in limnifs/limnifs#591–#596 (serde/JSON
  contracts, deep verify/repair, `erase_drops`, locator extension,
  hardware-key custody, EROFS verifier).
