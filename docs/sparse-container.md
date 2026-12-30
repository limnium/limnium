# Sparse container & sync (#4)

Limnium's vault is the sparse-bundle analog done right: a directory of
content-addressed, immutable slabs instead of fixed-size bands.

## Layout

```text
<vault>/
  vault.toml            config: band target, locator class, encryption profile, tier horizons
  vault.idx / vault.wal engine index checkpoint + crash-safe WAL
  slabs (slab-<ordinal>-<hash8>.bin)  content-addressed slab files
  snapshots/NNNNNN-<root>.lim         thin snapshot manifests
  catalog.json          committed snapshot catalog (atomic rewrite)
  journal.log           OS change journal
  tiers.json            effective tier overrides (hot/warm/cold)
  limnium.lock          writer advisory lock (exclusive single-writer; shared multi-host #7)
  catalog.lock          short product catalog critical-section lock (#7)
```

`limnium init` writes `vault.toml` with sensible defaults (idempotent:
an existing file is validated and left untouched):

```toml
[vault]
band_target_bytes = 62914560   # aligns to the engine slab max (60 MiB)
locator_class = "local"        # the only locator class implemented today
encryption_profile = "none"    # config profile only (none is the sole accepted value); encryption keys live in vault.key envelopes managed by `limnium key`

[tiers]
hot_days = 7                   # younger slabs stay hot
warm_days = 30                 # up to 30 days warm, older slabs cold
```

Unknown sections/keys or contradictory values are rejected on load, not
silently ignored. `vault.toml` and the other metadata files (`*.json`,
`*.lim`, `*.log`, `*.tmp`, `*.ec`, `vault.idx`, `vault.wal`,
`limnium.lock`, `vault.lock`, `catalog.lock`, `vault.sock`) are excluded from `slab_bytes` accounting.

## Reclaim: exact slab deletes, then compaction for live slabs

Slabs are content-addressed and immutable, so prune never rewrites a
live slab. Deleting a snapshot walks the retained manifests (zero slab
reads), finds the drops that only dead snapshots referenced, and
deletes exactly the slabs that hold none of the surviving drops — no
"fully-empty band only" limitation. After deleting 80% of the files and
pruning to the surviving snapshot the reclaim is slab-exact (pinned by
`limnium-core/tests/sparse_container.rs`).

Dead drops that share a slab with surviving drops keep their bytes
after prune (the drop is gone from the index, the bytes are not).
`limnium compact` repacks those partially-live slabs:

```sh
limnium compact --dry-run   # projection only: reclaimed bytes + retrieval cost
limnium compact             # rewrite, swap index, retire old slabs
```

* **Detection.** Live drops are the union of drops referenced by the
  surviving catalog manifests (the reverse-index view); every other
  drop record physically present in a slab is dead. A slab is a
  candidate when it has at least one live drop and at least one dead
  record.
* **Rewrite.** Surviving drop records and their stored payload bytes
  are copied verbatim into a fresh slab (a new `slab-<ordinal>-<hash8>.bin`
  with the engine's slab id over the new content): codec, AEAD
  ciphertext, dictionary id, seekable flag, and the slab crypto hint
  are preserved, so drop ids and thin manifests do not change.
  Encrypted (sealed) vaults stay sealed — the deterministic per-drop
  nonce derives from the drop id, so no re-seal or master key is
  needed. Erasure-coded or multi-window slabs are reported and left
  untouched.
* **Durability.** The replacement slab is written and fsynced first;
  the drop→slab mapping and locator update commit atomically through
  the engine checkpoint (`vault.idx` temp + fsync + rename, WAL reset);
  only after that is the old slab deleted (or staged as a billable
  horizon tombstone when its storage class carries one). A JSON journal
  (`compact.journal.json`) stages each rewrite, so a `kill -9` at any
  point leaves the vault readable — the index points at either the old
  slab or the complete replacement — and the next `limnium compact`
  resumes: it rolls the staged entry forward when the replacement slab
  landed, or rolls it back when it did not.
* **Dry run mutates nothing.** `--dry-run` reads local slabs only,
  reports the per-slab rewrite plan, the projected reclaimed bytes
  (`before − after`, matching the real run exactly), and the projected
  tier/retrieval cost from the locator registry's cost model. A
  remote-only slab is reported as requiring hydration rather than
  fetched during a dry run.
* **Cold / remote locators.** A real run hydrates a remote-only slab
  through the locator registry and hydration cache (deep-archive
  restore workflow included), rewrites locally, then removes the old
  remote copies via the registry (or stages a billable-horizon tombstone
  first when its storage class carries one, exactly like prune). A slab
  whose locator is unreachable
  or above the retrieval ceiling is reported as skipped and left
  untouched.
* **WORM and holds.** A slab covered by an active WORM/Object Lock is
  skipped with an explicit reason in the report; legal holds on
  snapshots do not block compaction because snapshots, manifests, and
  their drops are preserved. Tombstoned old slabs follow the same
  billable-horizon and GC rules as prune. Like prune/gc, compaction
  assumes quiescent writers in shared multi-host mode.

## Growth: append-only

There is no preallocation, no bitmap, and no resize concept. New data
is new slabs; unchanged files are carried forward by reference and cost
zero bytes.

## rsync / upload story

Slab file names are content-addressed (`slab-<ordinal>-<hash8>.bin`),
immutable, and never renamed while referenced: the name is derived from
the slab bytes. Therefore:

* **Only new slabs need uploading.** After a snapshot, list the vault
  directory and copy files whose names the remote does not have yet —
  e.g. `rsync -a --ignore-existing <vault>/ remote:<vault>/` (add
  `--exclude limnium.lock --exclude vault.lock --exclude catalog.lock --exclude '*.tmp' --exclude '*.wal'` if you
  sync while stopped, or stop `limniumd` first). Slabs already on the
  remote are byte-identical, so skipping them is always correct.
* **Unchanged slabs cost zero bytes even when other slabs changed.**
  This is the structural delta versus sparse bundles, where changing
  anything inside a band re-uploads the whole band (a fixed-size band
  holding 8 MiB of untouched data). Here a changed file produces only
  its own new content-addressed slab(s); every other slab name is
  unchanged and is not transferred.
* **Deploys are crash-safe.** Copy slabs first, then the atomic
  `snapshots/*.lim` manifests and `catalog.json`/`vault.idx`; an
  interrupted sync leaves unreferenced slabs that a later sync or prune
  cleans up. Never upload `limnium.lock` (writer lock), `vault.lock` (engine CAS lock), or `catalog.lock` (catalog lock).
* **Prune propagates as deletion by name.** A reclaimed slab disappears
  from the index and from the source vault; the remote copy is removed
  by name (or left for garbage collection) without touching survivors.

## Crash safety

Slabs and their WAL registration are durable before a snapshot's
manifest is written, and the manifest file and catalog are written
atomically afterwards. A `kill -9` mid-snapshot leaves at most an
orphaned slab or an unreferenced manifest:

* on reopen the vault ignores any manifest the committed catalog does
  not reference (and removes the orphan file),
* the prior snapshots are intact, verify clean, and restore byte-exact,
* orphan slabs are reclaimed by prune even when no catalog snapshot is
  deleted.

Pinned by the direct crash simulation in `limnium-core/src/vault.rs`
and the daemon SIGKILL test in `limnium-cli/tests/cli.rs`.

## Sparsebundle export (sparsebundle-shaped, not hdiutil-mountable)

```sh
limnium export sparsebundle --out ~/lake.sparsebundle
```

writes a directory shaped like an Apple sparsebundle:

```text
lake.sparsebundle/
  Info.plist     XML plist: band-size, size, bundle-backingstore-version,
                 diskimage-bundle-type, plus limnium-band-format /
                 limnium-vault-id
  bands/0, bands/1, ...   band files, lowercase-hex index, packing whole
                 slabs in canonical slab-id order up to band_target_bytes
  bands.json     deterministic band -> slab mapping
  token          format marker `limnium-slab-bands-v1`
```

**Compatibility note:** the standard sparsebundle keys and directory
shape are present so tools that understand band directories recognize
the bundle, but the band bytes are raw Limnium slabs, **not** an APFS or
HFS+ filesystem image — `hdiutil` will not mount it. Mounting is a
separate FUSE/hdiutil bridge; this export exists to move vault bytes in
a Mac-native, rsync-friendly band layout. Export refuses to overwrite a
non-empty directory, writes no timestamps (byte-identical for identical
inputs), and never splits a slab across bands (an oversized slab gets
its own band).
