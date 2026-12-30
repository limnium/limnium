# Block-device and qcow2 disk-image backup (#251)

`limnium disk` backs up raw block devices/images and QCOW2 VM disk images
into a vault and restores or exports them block-for-block.

```sh
# Back up a raw image or block device (auto-detects qcow2 by magic)
limnium disk backup --source /dev/disk4 --tag laptop-ssd
limnium disk backup --source vm.qcow2 --format qcow2 --tag vm

# Incremental backup using a changed-region bitmap
limnium disk backup --source vm.qcow2 --changed-bitmap dirty.json --tag vm

# Restore to a raw image file
limnium disk restore 7 --to restored.raw

# Restore to a block device (requires explicit confirmation)
limnium disk restore 7 --to /dev/disk5 --confirm-block-device

# Export preserving the original partition table (raw or deterministic qcow2)
limnium disk export 7 --to exported.raw --format raw
limnium disk export 7 --to exported.qcow2 --format qcow2

# Show the recorded device metadata
limnium disk info 7
```

## Design

- **Block sources** (`limnium-core/src/device.rs`): `RawSource` reads a raw
  image file or block device; `Qcow2Source` parses QCOW2 v2/v3 headers,
  L1/L2 tables, unallocated/zero clusters, and zlib-compressed clusters.
  Every size, offset, and table length is bounds-checked with checked
  arithmetic and bounded allocation; backing files, encryption, external
  data files, and extended L2 entries are rejected with errors, never
  panics. The parser is exposed through `untrusted::device_qcow2_probe`
  and the `device_qcow2` fuzz target.
- **Sparse chunk stream**: the source is streamed in 1 MiB chunks; all-zero
  chunks are detected as holes (`stream_sparse`) and are never written to
  the sparse `device.img` staging file. Content-defined chunking and the
  vault's drop registry deduplicate unchanged chunks, including the single
  compressed zero drop, so sparse regions do not inflate stored bytes.
- **Flat snapshot model**: the staged `device.img` is committed through
  the same thin-manifest snapshot writer as directory snapshots (no
  per-snapshot layer chains). Device metadata — format, virtual size,
  sector size, partition-table kind and SHA-256 hash, qcow2 cluster size —
  is stored on the snapshot catalog entry (`SnapshotEntry.device`), an
  optional backward-compatible JSON field.
- **Incremental backups**: content-defined dedupe handles unchanged
  regions across snapshots. With `--changed-bitmap`, a JSON file
  `{"block_size": 4096, "changed_blocks": [[start_block, block_count]]}`
  names changed regions: unchanged regions are copied from the previous
  device snapshot of the same source and only changed regions are re-read
  from the live device (zeros are written for changed holes so stale bytes
  are cleared).
- **Restore safety**: restoring to a block device (or any `/dev/...` path)
  requires `--confirm-block-device`; the target must be large enough for
  the image. Directories and character devices are refused, and existing
  regular files require `--overwrite`. Restores verify the partition-table
  hash after writing.
- **Exports**: raw export is byte-identical to the original image (holes
  stay sparse in the output file). QCOW2 export writes a deterministic
  v3 container (unallocated zero clusters, 64 KiB clusters, valid refcount
  tables) whose virtual disk bytes equal the original image, preserving
  the original partition table.
