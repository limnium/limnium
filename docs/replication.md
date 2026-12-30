# Cross-vault snapshot copy / replication (`limnium copy`, #245)

`limnium copy` moves selected snapshots from one Limnium vault into
another without a restore + backup round trip. It is the Limnium
equivalent of `restic copy` / `borg transfer`: snapshots keep their
manifest bytes and metadata, slabs are deduplicated against the target
vault's index, and copying the same snapshot twice is a no-op.

```sh
# Copy every source snapshot (in source sequence order) into the target.
limnium copy --from-vault /Volumes/old/vault --to ~/.limnium/vault

# Copy selected snapshots: sequence number, `latest`, root hex (or
# unique prefix), manifest file name, or a unique tag; repeatable.
limnium copy --from-vault /srv/vault-a --to /srv/vault-b \
  --snapshot 3 --snapshot latest --snapshot day1

# Project bytes transferred and target cost without writing anything.
limnium copy --from-vault /srv/vault-a --to /srv/vault-b \
  --snapshot latest --dry-run --json

# Drive it through limniumd (scheduled replication / IPC clients).
limnium --daemon copy --from-vault /srv/vault-a --to /srv/vault-b --json
```

The target vault must already exist (`limnium init --vault <dir>`).
`--signing-key` optionally overrides the target vault's configured
signer; otherwise the target's `daemon.json` `signing_key` (or
`policy.json` `encryption.signing_key`) is used, and with neither the
copied manifests stay unsigned.

## What is copied

1. **Snapshot selection.** The source catalog is read only. Selectors
   are matched against sequence number, `latest`, manifest root hex
   (unique prefix allowed), manifest file name (with or without
   `.lim`), or a unique tag. Selected snapshots are processed in
   source sequence order.
2. **Drop → slab resolution.** Each source manifest is verified
   (signature sidecar against the source's pinned signers, and its
   root against the catalog row), parsed, and its referenced drops are
   mapped through the source `vault.idx` (`VaultIndex`) to source
   slabs.
3. **Slab transfer.** A slab is copied only when at least one of its
   drops is missing from the target `VaultIndex`. If every drop already
   resolves in the target (possibly through an overlapping slab from
   another snapshot), no slab bytes are transferred. Copied slabs are
   read from the source vault's local `file:` sidecar, validated
   (slab parse + every expected drop present), registered in the target
   index with their full drop set, and written content-addressed into
   the target vault root.
4. **Manifests and sequence numbers.** Copied snapshots keep the
   source manifest bytes verbatim, so the snapshot root is identical
   across vaults and restores are byte-identical. Each new target row
   gets the next target sequence number and file name
   `NNNNNNNN-<root>.lim`; source metadata (`created_ms`, `tag`,
   `source`, logical/file counts, exclusions, capture session) is
   preserved. When the target vault has a signing identity, the manifest
   is signed with that target signer (`.limsig` sidecar) and the signer
   is pinned in the target's `keys/signers.json`; source signatures are
   never copied into the target.
5. **Idempotent re-run.** A target catalog row with the same manifest
   root is `already-present`: no duplicate row, manifest, or catalog
   rewrite happens. Copying the same snapshot twice therefore leaves
   the target byte-identical.

## Target guards

Before any target mutation the plan checks the target's protections and
reports them in `--dry-run --json`; apply refuses with
`PolicyRefused` when any conflict is present:

* **Tombstones** — if any referenced source slab id is in the target's
  `tombstones.json`, the copy is blocked (a pending deferred deletion
  must not race the copied snapshot). Run `limnium gc --execute` once
  due, or choose another target.
* **Legal holds** — target holds are reported (`target_holds` and
  per-snapshot `held`). Existing held target snapshots are never
  modified; a hold that covers a sequence number a new copied snapshot
  would occupy is a conflict.
* **WORM / Object Lock** — the target's WORM mode is reported
  (`target_worm`). Copy is append-only; if a write would replace an
  existing object, the target WORM ledger's delete/overwrite refusal
  path applies.

## Dry-run and cost

`--dry-run` never opens the target for writing (no lock, staging, slab
or manifest writes). The JSON report includes:

* `slabs_transferred`, `bytes_transferred` — projected slab count and
  source slab bytes for this copy (0 for already-present snapshots);
* `target_monthly_usd` — projected monthly storage cost increase on the
  target, priced with the target's `cost.json` (`tier_providers`), or
  the indicative tier price table (`$0.023/GB-month` hot by default)
  when the target has no configured providers;
* per-snapshot `source_seq`, `target_seq`, `action` (`would-copy`,
  `copied`, `already-present`), `slabs_referenced`,
  `slabs_transferred`, `bytes_transferred`, `manifest`, `signature`,
  `held`;
* `conflicts` (tombstone / hold) in deterministic order.

The report and its JSON serialization are deterministic: snapshots are
ordered by source sequence, conflicts and holds are sorted, and slab
work is keyed by slab id.

## Resume after interruption

Slab bytes are written to `<target>/.limnium-copy-staging/` and
atomically renamed into place; the staging directory is removed on
success or error and cleared at the start of the next run. Index
registration is idempotent per slab/drop (the engine WAL frame is only
appended when something is missing), and the target catalog commit
deduplicates by manifest root. An interrupted copy therefore resumes
from whatever slabs, index entries, manifests, or catalog rows already
landed and completes with the same catalog, index bytes, manifests, and
slab files as an uninterrupted copy. Parallel slab copies run in
independent workers and their results are re-sequenced by slab id
before registration, so target bytes never depend on worker scheduling.

## Daemon IPC

`Request::Copy { from_vault, to, snapshots, dry_run, signing_key }`
(`{"cmd":"copy", ...}`) is handled by `limniumd`. If the target is the
daemon's own vault, the resident open vault handle is used (the daemon
owns the exclusive lock) through `copy_snapshots_into_vault`; otherwise
the target vault is opened exclusively for the duration of the copy.

## Limits

* **Local, unencrypted vaults only.** If either vault carries vault
  encryption keys (`vault.key` / legacy `keys/state.json`), copy fails
  with an explicit error — no undecryptable bytes are ever copied, and
  decryption/re-sealing is not implemented yet.
* Source slabs must have a local `file:` locator; remote-only locators
  are not fetched.
* Vault manifests must carry inline metadata (the normal Limnium vault
  snapshot shape); external metadata sidecars are not copied.
* Reed-Solomon `.ec` parity sidecars are not copied; regenerate them on
  the target with `limnium parity create` if needed.
* The source vault is read without taking its writer lock; run copy
  against a quiescent/checkpointed source vault (the snapshot write
  path checkpoints after every snapshot).
