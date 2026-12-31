# Multi-host dedup registry + concurrent snapshots (#7)

One vault can be shared by several hosts that snapshot concurrently.
The engine (`limnifs-*` 0.4.11) supplies the shared content-addressed
slab namespace, the flat drop registry, and the CAS-protected index
oplog; Limnium supplies the writer-lock mode and the snapshot catalog.

## Writer-lock modes

| Mode | Entry point | `limnium.lock` | Use |
|---|---|---|---|
| Single-writer (default) | `Vault::open`, `limnium …`, `limniumd` | exclusive advisory lock for the process lifetime | daemon / offline CLI: preserves the IPC-first ownership model and returns `VaultError::Locked` when another owner is active |
| Multi-host (shared) | `Vault::open_multi_host` (alias `open_shared`), `limnium backup --multi-host`, `limniumd --multi-host` | **shared** advisory lock for the process lifetime | several hosts snapshotting into the same shared vault |

The locks are mutually exclusive across modes: a shared multi-host
writer cannot open while an exclusive daemon/CLI owns the vault, and
an exclusive open fails while any multi-host writer is live. Within
multi-host mode the lifetime lock is shared, so it never blocks another
host during compression or slab writes.

A daemon started with `--multi-host` still owns its host's schedule,
event journal, and local IPC; only its vault lock is shared so remote
hosts can snapshot into the same vault. Destructive maintenance
(`prune`, retention pruning, `gc`, placement rewrites) is not
coordinated across hosts: run it with other writers quiesced (or on an
exclusive single-writer vault).

## Snapshot critical section

1. `snapshot` refreshes the engine index (`VaultStore::refresh`) and
   the catalog from disk before choosing the carry-forward base and
   immediately before the dedup consult. This merges any slabs/drops
   another host committed since our last view.
2. The engine writer (`write_against_registry`) consults the refreshed
   `VaultIndex` through the `DropRegistry` trait (cuckoo filter fast
   path + exact drop map). Drops already stored by **any** prior
   snapshot — regardless of host — are emitted as references and never
   recompressed.
3. Fresh slab bytes are written outside any vault-wide lock. Slab
   names are content-addressed and immutable; each write is a unique
   temp file + atomic rename, so racing hosts producing identical
   slabs cannot observe a torn file.
4. A short `catalog.lock` critical section (advisory OS lock, released
   automatically on process exit/SIGKILL) orders:
   * the engine CAS commit (`commit_snapshot_with_retry`, generation
     token `VaultIndex::generation`, WAL snapshot-entry frame `0x03`),
     which refreshes under the engine's short `vault.lock` and retries
     on a stale generation;
   * the thin manifest (and signature sidecar) write;
   * sequence allocation (`max + 1`) and the merged catalog write.
5. The engine WAL is checkpointed under the engine's short
   `vault.lock` (`VaultStore::checkpoint` refreshes first so a
   concurrent host's entries are never truncated away).

## Catalog reconciliation

`catalog.json` is merged under `catalog.lock`:

* rows are keyed by manifest file name; the on-disk catalog is
  authoritative when both writers know a row;
* an in-memory row whose manifest file no longer exists on disk
  (renamed by collision reconciliation or removed by prune) is stale
  and dropped on refresh;
* new snapshots receive `max(seq) + 1`, skipping any number already
  claimed by a manifest filename on disk;
* if a raced/legacy catalog already carries duplicate sequence
  numbers, the earliest entry by `(created_ms, manifest)` keeps its
  number and later colliding entries are renumbered above the current
  maximum, with their manifest and `.lim.sig` sidecar renamed to the
  new `NNNNNNNN-<root>.lim` name.

`Vault::refresh()` lets a multi-host reader pull in snapshots that
other hosts committed after it opened; a fresh `Vault::open_multi_host`
or `Vault::open` naturally loads the merged catalog.

## Dedup and accounting semantics

* The registry stores each drop once: `VaultIndex::drop_count()` is the
  size of the union of all snapshots' drops, never the sum
  (`duplicate_drops` counts overlap at commit time and the first
  registration keeps the drop-to-slab mapping).
* Two hosts that start simultaneously before either commits may both
  compress the shared content into their own content-addressed slabs
  (the engine keeps both slab records but maps each shared drop to one
  slab only). Once either snapshot is visible, the next snapshot —
  local or remote — dedups against it: shared content produces
  `new_drops == 0` and `new_slabs == 0`.
* `is_vault_metadata` (slab-bytes accounting) and `limnium serve`'s
  reserved names exclude `vault.lock` (engine CAS lock), `limnium.lock`
  (writer lock), and `catalog.lock` (catalog critical section).

## Cross-host dedup on `limnium serve` (#246)

Independent staging vaults that push to one `limnium serve` endpoint
share the server's content-addressed drop namespace, not a local
registry. Before uploading a slab, the agent batch-queries the
server's drop index with `POST /locate` for every drop carried by the
candidate slabs it is about to send (one request per manifest push).
When **every** drop of a slab is already indexed server-side, the slab
upload is skipped: `/locate` continues to resolve those drops through
the existing server slab(s), so the pushed manifest stays restorable
and no duplicate bytes are stored.

* Dedup is conservative: a slab with any drop the server does not
  index yet is uploaded whole, and the server merges the new drops
  with the existing drop→slab mappings (`or_insert` keeps first).
* Partial cross-vault overlap therefore stores only the slabs needed
  to cover drops the server lacks; a second host whose content chunks
  identically into its own slab (different vault-local slab name)
  reuses the first host's slab.
* Upload order is unchanged: slabs for a manifest first, the manifest
  last; a failed `/locate`, slab upload, or manifest PUT still leaves
  the snapshot queued in the staging vault.
* Push statistics report `deduped_slabs` and `deduped_bytes` alongside
  `uploaded_slabs` / `uploaded_bytes` (also in `limnium agent --json`
  and serve-sync telemetry).
* Quota accounting counts only stored bytes: a skipped slab is never
  charged to the pushing host, and a host's quota only needs to cover
  the objects that are actually stored for it.
* Restores of either host's snapshot fetch the existing server slab
  through `/locate`; ranged reads and TLS/mTLS paths are unchanged.

## Crash safety

* Crash after the CAS commit, before the manifest/catalog: the index
  has registrations with no snapshot; the drops/slabs are orphaned and
  reclaimable by prune (same as single-host).
* Crash after the manifest write, before the catalog write: an
  unreferenced manifest. Single-writer `Vault::open` removes it crash
  recovery; multi-host `open_multi_host` leaves it alone because
  another host may be between its own manifest and catalog writes —
  `next_seq` skips filenames already claiming a sequence number.
* Advisory locks (`limnium.lock`, `catalog.lock`) are released by the
  OS on process death; the engine's short `vault.lock` is held only for
  the CAS section.

## Overhead

Registry consult overhead is the refresh fast path plus the O(1)
membership probe per chunk: `VaultStore::refresh` is two size stats
when the checkpoint/WAL fingerprint is unchanged (no read/replay, no
slab opens), and the writer's `DropRegistry` lookup is a cuckoo
fingerprint check plus an exact hash-map lookup. The product catalog
is read only at snapshot start and inside the commit critical section.
`limnium-core/tests/multi_host_acceptance.rs` asserts the measured
per-refresh cost stays below 5% of snapshot time.

## External transparency witness (#216)

A signed catalog anchor detects rollback of `catalog.json`, but the
anchor lives with the vault (or an offsite copy the attacker may also
control). A **witness** on a host the attacker does not control makes
rollback detection credible: it is an append-only RFC 6962 Merkle log
that commits each anchor digest as a leaf and returns a signed receipt.

### Commands

```sh
# Deploy the witness on a second host (or behind a TLS reverse proxy):
limnium-witness --data /var/lib/limnium-witness --bind 127.0.0.1:7879

# Record the current anchor digest and store the signed receipt:
limnium anchor witness --url https://witness.example
limnium anchor witness --dir /mnt/second-host/limnium-witness   # synced dir

# Verify local anchor + receipts against the witness's current head:
limnium anchor verify --witness https://witness.example
limnium anchor verify --witness /mnt/second-host/limnium-witness
limnium anchor verify --witness https://witness.example --witness-key <hex>
```

`limnium-witness` keeps `witness.key` (Ed25519 PKCS#8 PEM),
`leaves.json` (append-only anchor digests), and `witness.json` (public
key) in `--data`. It serves `POST /submit {"anchor_digest": "<hex>"}` →
receipt (leaf index, signed tree head, inclusion proof), `GET /sth` →
signed tree head, `GET /consistency?first=N&second=M` → RFC 6962
consistency proof, and `GET /info`. Bind to loopback and terminate TLS
in front (or restrict the listener to a private network) when the
witness is remote; the witness exposes no delete/modify endpoint.

Receipts are stored per vault in `catalog.anchor.receipts.json` with
the witnessed anchor's `snapshots` / `max_seq` and the witness public
key. `anchor verify --witness` checks every receipt signed by the
witness key (receipts from other witnesses are skipped, so multiple
witnesses can coexist):

| Condition | Witness status |
|---|---|
| receipts verify, vault anchor matches the latest witnessed anchor | `ok` |
| receipts verify, vault anchor advanced past the last witnessed anchor | `ahead` (ok — witness the new anchor) |
| vault anchor is behind the latest witnessed anchor (catalog *and* anchor rolled back together) | `rollback` |
| witness tree shrank, signed two roots for one size, failed a consistency proof, or the anchor differs at the same sequence | `split_view` |
| receipt signature/inclusion failed, key pin mismatch, or witness unreachable | `invalid` |
| no receipts from this witness | `no_receipts` |

`anchor verify --witness` exits non-zero when `ok` is false; the top-level
`local_ok` keeps the local anchor result. `--witness-key <hex>` pins the
witness Ed25519 key (otherwise it is pinned by the receipts and the
witness's presented key).

### Second-host mode and trust assumptions

The witness is a separate trust domain: it can withhold service, but it
cannot forge receipts and cannot rewrite its tree without failing
consistency verification. Run `limnium-witness` on the second host and
point `--url` at it (private network / VPN), or run `anchor witness
--dir` against a witness directory synchronized through the existing
SFTP/SMB providers and verify from the other side with `anchor verify
--witness <dir>`. Keep offsite anchor copies (`anchor sign --out`)
alongside witness receipts; `--witness-key` pins the witness identity.
If the witness key is compromised, start a new witness (new key, fresh
receipts) and keep verifying old receipts with their original pinned
key; the witness key only signs tree heads and never anchors or vault
data.
