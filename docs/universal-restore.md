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

## Phase 2 — QCOW2/VHDX disk images (not yet implemented)

A GPT-partitioned QCOW2/VHDX image with an ext4 payload, a minimal
bootable initramfs, and a `qemu-system` boot test on the Linux CI leg
remains future work; `--export qcow2|vhdx` is refused with a clear
"unknown --export kind" error until then.
