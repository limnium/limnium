# Preserving snapshots as BagIt / RO-Crate packages

Archives, libraries, research data repositories, courts, and compliance
teams exchange preservation packages in standard formats rather than
proprietary backup folders. Limnium can export any snapshot as a
deterministic **BagIt 1.0** bag (RFC 8493), optionally with
**RO-Crate 1.1** JSON-LD metadata, and verify the result.

## Quick start

```sh
# Export snapshot 1 as a deterministic BagIt bag with RO-Crate metadata.
limnium export bagit --snapshot 1 --to ./case-2027-bag \
  --rocrate \
  --source-org "Example Archive" \
  --contact "Ada Lovelace <ada@example.org>" \
  --description "Board minutes, snapshot 1" \
  --json

# Verify structure, hashes, Payload-Oxum, symlinks and RO-Crate metadata.
limnium export bagit-verify --dir ./case-2027-bag --json
```

Both commands are local and offline. The destination must be new or an
empty directory; the vault is only read. Add `--identity <FILE>` when
the vault is encrypted. The verifier exits non-zero when any check
fails (`ok: false` in JSON).

## What is written

```text
case-2027-bag/
  bagit.txt                 BagIt-Version: 1.0, UTF-8
  bag-info.txt              Source-Organization, Contact-Name/Email,
                            External-Description, Bagging-Date,
                            External-Identifier, Payload-Oxum,
                            Limnium-Snapshot-Seq, Limnium-Manifest-Root
  manifest-sha256.txt       SHA-256 of every regular payload file
  tagmanifest-sha256.txt    SHA-256 of every other tag file
  limnium-snapshot.json     snapshot seq/root/source/times/signature flag,
                            symlink targets, paths skipped by restore
  ro-crate-metadata.json    (with --rocrate) RO-Crate 1.1 Dataset graph
  data/                     the restored snapshot tree
```

- **Payload manifest:** sorted, `sha256  data/<path>` lines; `%`, CR and
  LF in paths are percent-encoded (`%25`, `%0D`, `%0A`) per RFC 8493.
  Empty directories are materialized under `data/` but are not listed
  in the manifest (BagIt manifests files, not directories).
- **Symlinks:** materialized as symlinks under `data/` and recorded with
  their targets in `limnium-snapshot.json`; they are not hashed as
  regular files and are not RO-Crate `File` entities.
- **`Payload-Oxum`:** `<payload bytes>.<regular file count>` over the
  manifest entries.
- **`Bagging-Date`:** the snapshot creation date (UTC), not the wall
  clock. The same snapshot and options therefore produce a
  byte-identical bag; `External-Identifier` is
  `urn:limnium:snapshot:<seq>:<manifest-root>`.
- **RO-Crate (`--rocrate`):** `ro-crate-metadata.json` follows the
  RO-Crate 1.1 context with a root `Dataset` (name, description,
  `datePublished` from the snapshot, identifier, publisher, `hasPart`)
  and one `File` entity per regular payload file with `name`,
  `contentSize` and `sha256`.
- **`limnium-snapshot.json`** also records paths a userspace restore
  skipped (for example special files); restore reports them
  separately.

## Verification

`limnium export bagit-verify --dir DIR` validates:

1. `bagit.txt` version `1.0` and UTF-8 tag encoding.
2. Every `manifest-sha256.txt` line: valid checksum and path, no
   duplicates, payload file present, SHA-256 matches.
3. No extra regular payload file or symlink is present under `data/`
   that the manifest/metadata does not account for.
4. `Payload-Oxum` in `bag-info.txt` matches the actual payload bytes
   and regular file count.
5. `tagmanifest-sha256.txt` covers every root tag file and only root tag
   files; every tag file hash matches, and no listed tag is missing.
6. `limnium-snapshot.json`, when present, parses and its symlink list
   matches the payload symlinks and targets exactly.
7. `ro-crate-metadata.json`, when present, is valid JSON with the
   RO-Crate context and a root `Dataset`; `File` entities with a
   `sha256` or `contentSize` must match the actual payload.

## Honest limits

- **SHA-256 only.** The exporter writes `manifest-sha256.txt`; the
  verifier reads that manifest. Bags that use MD5/SHA-1 manifests or
  nested tag directories are not supported by this verifier.
- **Tag files at the bag root only.** Extra directories at the bag root
  other than `data/` are reported as errors.
- **Symlinks are not portable BagIt files.** They are preserved inside
  the bag and covered by `limnium-snapshot.json`, but generic BagIt
  tools may ignore or reject symlinks; copy `data/` through a tool that
  preserves links for full fidelity.
- **RO-Crate is a Dataset descriptor, not a full workflow crate.** It
  describes the snapshot and its files deterministically; it does not
  claim an external profile (Workflow Run Crate, Provenance Run Crate,
  etc.) or a license. Add your own license/profile metadata if your
  repository requires it.
- **No legal certification.** A BagIt bag proves file hashes and
  structure at export time; pair it with `limnium custody` reports,
  WORM locks, and storage anchors when you need chain-of-custody
  evidence.
- **Metadata fidelity is userspace.** Restore applies the snapshot's
  mode/mtime and extended metadata that the host filesystem supports;
  the bag does not carry a separate tar/ACL sidecar. The snapshot root
  in `limnium-snapshot.json` binds the bag back to the vault manifest.
