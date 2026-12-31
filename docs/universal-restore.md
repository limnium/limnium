# Universal restore exports (`limnium restore --export`, #207)

Limnium can materialize a snapshot as a container volume so a snapshot
can be brought up on another machine without installing Limnium there
first.

## Phase 1 — Docker/Podman volume (`--export docker-volume`)

```sh
# Directory volume: restored tree at the root + .limnium-volume.json
limnium restore 1 --export docker-volume --to ./limnium-volume

# TAR archive: same layout for tar -C / docker cp / named-volume import
limnium restore 1 --export docker-volume --to ./limnium-volume.tar
```

Both forms use the normal restore pipeline (cost preview, encrypted
vault unlock with `--identity`, `--max-retrieval-tier`, `--overwrite`)
and run locally — `--export` is not routed through the daemon and does
not accept `--path` (export the whole snapshot).

### Directory layout

```
limnium-volume/
├── .limnium-volume.json   manifest (hidden file at the volume root)
├── app/
│   ├── config.toml
│   ├── index.html
│   └── assets/data.bin
└── root.txt
```

`.limnium-volume.json`:

```json
{
  "version": 1,
  "format": "docker-volume",
  "snapshot": 1,
  "exported_at_ms": 1798456043888,
  "files": 4,
  "logical_bytes": 92,
  "manifest_file": ".limnium-volume.json"
}
```

Because the restored tree sits directly at the volume root, a bind
mount sees the files immediately:

```sh
docker run --rm -it -v "$PWD/limnium-volume:/data" alpine sh
# /data/app, /data/root.txt are present
```

For a named volume from the TAR archive:

```sh
docker volume create limnium-data
docker run --rm -v limnium-data:/target -v "$PWD":/src alpine \
  tar -C /target -xf /src/limnium-volume.tar
docker run --rm -v limnium-data:/data alpine ls -la /data
```

Podman works the same way (`podman run --rm -v ...`).

### Safety and limits

- The TAR archive is written to a `.partial` file, fsynced, and renamed
  into place; the staging restore directory is cleaned up.
- A destination directory that already contains a `.limnium-volume.json`
  manifest is only replaced with `--overwrite`; a TAR target that exists
  is also only replaced with `--overwrite`.
- A snapshot containing a file literally named `.limnium-volume.json`
  is refused (it would collide with the manifest).
- File-level payloads only: symlinks are not recreated, and Windows or
  macOS system volumes are not supported. TAR headers are deterministic
  USTAR (`ustar\0` + `00`, fixed mtime/uid/gid, `0644`, 100-byte name +
  155-byte prefix split); ZIP-style compression is not applied.

## Phase 2 — QCOW2/VHDX VM disk images (`--export qcow2|vhdx`)

```sh
# Bootable GPT disk image with the snapshot tree in an EROFS partition
limnium restore 1 --export qcow2 --to ./restore.qcow2

# Optional companion boot initramfs (busybox + /init)
limnium restore 1 --export qcow2 --to ./restore.qcow2 \
  --initramfs-to ./initramfs.cpio.gz

# Same, wrapped in a VHDX container
limnium restore 1 --export vhdx --to ./restore.vhdx
```

`--export qcow2|vhdx` writes a GPT-partitioned virtual disk whose single
partition (`limnium-root`, Linux filesystem type GUID) is a plain EROFS
filesystem of the restored snapshot tree, written by the engine's
read-only image writer (`limnifs-write`), and wrapped in a pure-Rust
container: QCOW2 v3 (64 KiB clusters, 16-bit refcounts, sparse
allocation) or VHDX v1 (1 MiB blocks, dynamic).

Image bytes are **deterministic**: GPT/VHDX GUIDs are derived from the
manifest digest, no timestamps or random data enter the image, and
re-exporting the same snapshot produces byte-identical output (same
`sha256`).

### Layout

| Region | Offset | Contents |
|---|---|---|
| Protective MBR + primary GPT | 0 | LBA 0 MBR, LBA 1 header, LBAs 2–33 entries |
| Partition 1 (`limnium-root`) | 1 MiB | EROFS filesystem of the snapshot tree |
| Backup GPT | last 33 sectors | entries + header |

The JSON report includes `virtual_size`, `partition_offset`,
`partition_bytes`, `erofs_bytes`, `disk_guid`, `partition_guid`,
`file_size`, `sha256`, `projected_cost`, and (with `--initramfs-to`)
`initramfs`, `initramfs_sha256`, `busybox`.

### EROFS self-verification

Before the QCOW2/VHDX container is written, the export reads back the
staged EROFS image and runs the engine's `verify_erofs` against the
snapshot's metadata blob and slab store: superblock magic and CRC32-C,
extended inodes, directory blocks, data-block bounds, and every entry's
path, mode/uid/gid/mtime/nlink/size, BLAKE3 content, symlink target,
device number, and hard-link NID bijection. A malformed, truncated, or
mismatched image fails the export, and no target is renamed into place.
The report carries the result as `erofs_verification`: `verified`,
`entries`, `inodes`, `blocks`, `bytes`, and the deterministic `sha256`
of the EROFS image (with a top-level `erofs_verified` boolean mirror).

`limnium drill` performs the same self-verification on every run: it
writes the snapshot tree to an EROFS image, runs `verify_erofs`, records
the EROFS checksum, and marks the drill failed on any mismatch
(`erofs_verification` in `limnium drill --json`). EROFS export tests
also run `fsck.erofs` on the image when the tool is installed.

### Booting

The image contains no kernel or bootloader (file-level payload only).
Boot it with any Linux kernel that can see a `virtio` disk and mount
`erofs`:

```sh
qemu-system-x86_64 -m 512 -nographic \
  -kernel /boot/vmlinuz-$(uname -r) \
  -initrd initramfs.cpio.gz \
  -append "console=ttyS0 root=/dev/vda1 ro rootfstype=erofs" \
  -drive file=restore.qcow2,format=qcow2,if=virtio
```

`--initramfs-to <file>` writes a tiny boot initramfs (gzipped newc
cpio): `/init` + a statically linked busybox (from `--busybox <path>`
or `busybox` on `PATH`). On boot it loads any kernel modules listed in
`/modules.order` (optional; the booter can concatenate a modules
archive), mounts `/dev/vda1` as EROFS read-only at `/mnt`, prints
`limnium: restored snapshot <seq> mounted at /mnt …`, and drops into a
shell. With `limnium.selftest` on the kernel command line it prints the
restored files and powers off — the `vm-export` CI job boots both a
QCOW2 and a VHDX export under `qemu-system-x86_64` this way.

### Safety and limits

- File-level payloads only: no Windows or macOS system volumes, no
  kernel/initrd/bootloader payload inside the image, no EFI System
  Partition — boot with `-kernel`/`-initrd` or attach your own boot
  chain.
- The exported tree is read-only EROFS; writes are discarded.
- Image and initramfs are written to `.partial` files and renamed into
  place; existing targets require `--overwrite`.
- `--initramfs-to`/`--busybox` only apply to `--export qcow2|vhdx`.
- Like phase 1, `--export` runs locally (not through the daemon) and
  exports the whole snapshot.


## Boot or attach a snapshot without a full restore

`limnium export nbd` serves the same deterministic GPT + EROFS virtual
disk as `--export qcow2|vhdx` over the Network Block Device protocol
(#252). The image is assembled on the fly: GPT tables, the EROFS
superblock, inode table, and directory blocks come from the snapshot
metadata at startup, and file data blocks are decoded lazily from the
vault's slabs with ranged reads — nothing is materialized on disk and
no full restore is awaited before a client can attach.

```sh
# TCP loopback listener (reads only)
limnium export nbd --snapshot 1 --listen 127.0.0.1:10809

# TCP with a bearer-token preamble: clients must send `Bearer <token>\n`
# before the NBD handshake; the token itself lives behind a credential
# reference (env:VAR, file:PATH, keychain:SERVICE/ACCOUNT)
limnium export nbd --snapshot 1 --listen 0.0.0.0:10809 \
  --auth-token-ref env:LIMNIUM_NBD_TOKEN

# Unix-domain socket (owner-only 0600 permissions)
limnium export nbd --snapshot 1 --listen unix:/run/limnium-nbd.sock

# Cost gate: refuse any read that would touch a slab above the hot
# tier (dry-run), or above an explicit retrieval ceiling
limnium export nbd --snapshot 1 --listen 127.0.0.1:10809 --dry-run
limnium export nbd --snapshot 1 --listen 127.0.0.1:10809 \
  --max-retrieval-tier warm
```

The command prints the projected retrieval cost and the bound listener
(use `--listen 127.0.0.1:0` to pick a free port and read the actual
address from the JSON output with `--json`), then serves until
terminated. Attach the export to QEMU with the `nbd` block driver:

```sh
qemu-system-x86_64 -m 512 -nographic \
  -kernel /boot/vmlinuz-$(uname -r) -initrd initramfs.cpio.gz \
  -append "console=ttyS0 root=/dev/vda1 ro rootfstype=erofs" \
  -drive file=nbd://127.0.0.1:10809/limnium,format=raw,if=virtio
```

or attach the raw block device locally with `nbd-client` / `qemu-nbd`.

### Protocol and layout

- The block device contains the exact bytes of the Phase 2 GPT disk:
  protective MBR + primary GPT at offset 0, the `limnium-root` EROFS
  partition at 1 MiB, and the backup GPT in the last 33 sectors. The
  export is byte-identical to the EROFS partition of a QCOW2/VHDX
  export of the same snapshot and is deterministic.
- Standard fixed newstyle handshake with `NBD_OPT_GO`,
  `NBD_OPT_INFO`, `NBD_OPT_EXPORT_NAME`, `NBD_OPT_LIST`,
  `NBD_OPT_ABORT`, and `NBD_OPT_STRUCTURED_REPLY`. The export name is
  `limnium` (the empty export name and `snapshot-<seq>` are also
  accepted). Transmission supports `NBD_CMD_READ` (up to 32 MiB per
  request), `NBD_CMD_FLUSH`, `NBD_CMD_CACHE`, and `NBD_CMD_DISC`;
  out-of-range or zero-length reads return `EINVAL` without reading
  past the image.
- The export is read-only: the transmission flags advertise
  `NBD_FLAG_READ_ONLY`, and `NBD_CMD_WRITE`, `NBD_CMD_TRIM`, and
  `NBD_CMD_WRITE_ZEROES` are refused with `EPERM` (after draining any
  write payload so the connection stays in sync).
- Structured errors are returned as `NBD_REPLY_TYPE_ERROR` chunks
  when structured replies are negotiated (simple replies otherwise).
- TCP bearer auth is checked before the handshake: an absent, malformed
  or wrong preamble (`Bearer <token>\n`) disconnects the client without
  sending `NBDMAGIC`. Unix sockets rely on owner-only (`0600`)
  permissions instead.
- Cost honesty: the startup report (`projected_cost`) projects the
  retrieval cost of every slab the snapshot references before serving.
  Each read that touches a retrieval-tier slab is checked against the
  configured ceiling (`--max-retrieval-tier` / `tier.json`) and the
  `--dry-run` gate before any byte is fetched; refusals return a
  structured error naming the tier and projected retrieval cost.
- Like the other `export` subcommands, `export nbd` runs locally (not
  through the daemon) and exports the whole snapshot. Encrypted vaults
  need `--identity` (or `$LIMNIUM_IDENTITY`).

## Additional restore targets (#305)

### VMDK and VHD disk images

`--export qcow2|vhdx|vmdk|vhd` all build the same bootable GPT disk
(protective MBR + primary GPT + `limnium-root` EROFS partition at 1 MiB
+ backup GPT) and self-verify the EROFS image before finishing:

- **VMDK** is a VMware `monolithicSparse` container (64 KiB grains,
  redundant grain table, deterministic header/descriptor). The
  descriptor embeds the target file basename, so identical bytes are
  produced for the same target basename in any directory.
- **VHD** is a fixed-disk container: raw disk bytes followed by the
  512-byte `conectix` footer (deterministic timestamp, BE checksum,
  geometry computed from the virtual size, deterministic UUID derived
  from the manifest).

```sh
limnium restore 1 --export vmdk --to first/disk.vmdk
limnium restore 1 --export vhd --to first/disk.vhd
qemu-img convert -f vmdk -O raw first/disk.vmdk disk.raw   # inspect
```

### OCI / Docker container image

`--export oci-image` (alias `docker-image`) writes a deterministic OCI
image layout tar with the snapshot tree under `/data`:

```
oci-layout
index.json
blobs/sha256/<manifest>
blobs/sha256/<config>      # amd64/linux, WorkingDir /data
blobs/sha256/<layer>       # gzip USTAR tar, mtime 0, uid/gid 0, mtime 0 gzip
```

Load it with `podman load -i image.tar`, `skopeo copy
oci-archive:image.tar docker-daemon:limnium/restore:snapshot-1`, or
`docker load -i image.tar` (OCI-layout archive support). The layer files
are byte-identical to the snapshot contents; `sha256` of the archive is
stable across runs.

### Kubernetes PVC restore package

`--export k8s-pvc --to <dir|file.tar>` writes:

- `data.tar.gz` — deterministic gzip tar of the snapshot tree;
- `pvc.yaml` — `PersistentVolumeClaim` (default name derived from the
  target, namespace `default`, storage request with 20% + 64 MiB
  headroom);
- `restore-pod.yaml` — helper Pod (`busybox:1.36`) mounting the PVC at
  `/pvc` and an `emptyDir` at `/transfer`;
- `restore.sh` — `kubectl apply`, `kubectl cp data.tar.gz`, `kubectl
  exec ... tar -xzf /transfer/data.tar.gz -C /pvc`, cleanup;
- `manifest.json` — digests and restore steps.

```sh
limnium restore 1 --export k8s-pvc --to ./pvc-restore
cd pvc-restore && sh restore.sh
```

### NBD / iSCSI client scripts

`limnium export nbd-scripts --snapshot 1 --listen <addr> --out DIR`
writes `nbd-linux.sh` (modprobe nbd, `nbd-client`, read-only mount
instructions), `iscsi-gateway.sh` (`targetcli` bridge over `/dev/nbd0`),
`iscsi-client.sh` (`iscsiadm` discovery/login), `README.md`, and — when
the server requires bearer auth (`--auth-token-ref`) —
`nbd_auth_proxy.py`, a stdlib-only relay that sends
`Bearer $LIMNIUM_NBD_TOKEN` to the server and exposes a local Unix
socket for `nbd-client`. Tokens are never embedded in generated scripts.

## Workload image exports (#301)

`limnium workload restore|export --format raw|qcow2|vmdk|vhdx` writes
verified disk images from cloud/VM workload backups (see
`docs/cloud-workloads.md`). Every export is read back and checked
against the stored SHA-256 before the command reports success; `raw`
is byte-identical to the captured payload and container formats allow
only zero padding.
