# Chain-of-custody reports

Limnium already stores snapshots as flat, Merkle-rooted manifests with
client-side encryption, legal holds, WORM/Object Lock, catalog anchors,
external transparency witnesses, OpenTimestamps-compatible storage
anchors, proof-of-retrievability and selective disclosure. `limnium
custody` packages those primitives into a case file for legal, HR,
journalism, insurance, incident-response and compliance work.

The report records what the vault can cryptographically prove. It is
not a legal admissibility guarantee; external timestamp strength depends
on the storage anchor and witness you configure.

## Quick start

```sh
# Seal a snapshot: pin a legal hold, write a pending storage anchor and
# sign the custody report binding it.
limnium custody seal 1 \
  --hold \
  --anchor-out case-2027-001.anchor.json \
  --out case-2027-001.json \
  --markdown case-2027-001.md \
  --case-id case-2027-001 \
  --note "Board minutes, snapshot 1" \
  --sign --signing-key ~/.limnium/signing.pem

# Verify the report offline against the vault (signature, digest,
# snapshot root, signer pinning).
limnium custody verify case-2027-001.json

# Emit a selective-disclosure proof for one file, bound to the case.
limnium custody proof 1 docs/minutes.md \
  --case-report case-2027-001.json \
  --out minutes.proof.json
limnium prove-verify minutes.proof.json
```

`custody report <snapshot>` builds the same report without pinning a
hold or generating an anchor (`--storage-anchor FILE` binds an existing
proof instead); `--sign` signs with the vault signing identity (default:
the vault's configured signing key, or `--signing-key`). Live OpenTimestamps
calendar submission remains the separate `limnium storage-anchor`
command; `seal --anchor-out` writes a pending proof.

## Report contents

- **Snapshot identity:** seq, manifest root (the Merkle root the vault
  verifies), created time (ms and UTC), tag, source, logical bytes,
  regular-file count, and whether the manifest carries a signature.
- **Listing digest:** entry counts (files/directories), listed bytes and
  a BLAKE3 digest over the canonical listing lines
  `kind<TAB>size<TAB>json_path\n`, sorted by path. The digest binds the
  complete file list without embedding every path in the report.
- **Legal holds:** the vault's `retention.hold` list and whether this
  snapshot is held.
- **WORM state:** policy mode, retention days, local append-only guard,
  eligible provider count, active locks, audit-chain entry count and
  chain validity at report time.
- **Catalog anchor and witness context:** whether a signed catalog
  anchor is present, its verification status (`fresh`, `ahead`,
  `rollback`, `modified`, `absent`), signature validity, signer,
  catalog/anchor digests, catalog snapshot count and highest seq, plus
  the count of stored witness receipts.
- **Storage anchor binding (optional):** when a storage-anchor proof is
  supplied, it must verify against the snapshot manifest root; the
  report records the proof digest, root/digest, status
  (`pending`/`path_verified`/`verified`), block height/time and merkle
  root when available. A proof for another snapshot root is refused.
- **Digest and signature:** `report_blake3` is BLAKE3 over the compact
  unsigned payload; `signature` is the `.limsig` bundle over that same
  payload (Ed25519 or the configured signing scheme) and the signer
  public key is pinned in `keys/signers.json`.

## Verification

`limnium custody verify FILE` checks:

1. kind `limnium.custody.report` and schema version 1;
2. the report digest over the unsigned payload;
3. the `.limsig` signature against the vault's pinned trusted signers
   and that the stored signer field matches the signing key;
4. that the snapshot seq is still present in the live vault catalog and
   its manifest root still matches the report.

Non-fatal warnings report current-state drift (for example the snapshot
is no longer under a legal hold). The command exits non-zero on any
failure (`ok: false` in JSON).

## Selective-disclosure proofs

`limnium custody proof <snapshot> <path>` calls the existing `prove`
machinery and writes a standard proof document. Optional case fields
(`kind: limnium.custody.proof`, `case_id`, `case_report_blake3`) are
extra top-level keys that `limnium prove-verify` ignores, so the same
file verifies with either tool. When `--case-report` is supplied, the
report's snapshot seq and manifest root must equal the proof's; a
mismatch is refused. The proof discloses only the path, the requested
statement (membership, `size<=N`, `hash-prefix=<hex>`), and the needed
Merkle path — never other entries or content.

## Honest limits

- **Not legal advice or certification.** A report is a signed statement
  of vault state and cryptographic roots. Admissibility, chain-of-custody
  procedure, and qualified timestamps depend on your jurisdiction and
  on independent anchors/witnesses you operate or retain.
- **Pending anchors are not externally timestamped.** A freshly written
  OpenTimestamps proof is `pending` until a calendar attestation and a
  Bitcoin block header are obtained and verified with
  `limnium storage-anchor-verify`. The report surfaces the status it
  actually observes.
- **State changes after generation are expected.** Verification checks
  the signature, digest and snapshot root; holds, WORM locks and catalog
  anchors may legitimately advance afterwards. Warnings surface
  meaningful drift, and the report records only the state at
  `generated_ms`.
- **Root binding depends on the vault's keys.** Possession of the vault
  signing key is required to produce a valid `.limsigs`; pin the signer
  in `keys/signers.json` and protect the identity file.
- **Listing digest is not a full archive.** The report binds the
  snapshot root and listing; retrieving bytes for an external party
  requires a restore/export (for example `limnium export bagit`).
