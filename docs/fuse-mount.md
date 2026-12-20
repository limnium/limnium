# Read-only FUSE snapshot mount (`limnium mount`)

`limnium mount <seq|latest> <mountpoint>` mounts one snapshot — or one
subtree via `--path <subtree>` — as a read-only filesystem. The feature
is opt-in so the default air-gapped build keeps its dependency set
unchanged:

```sh
cargo build -p limnium-cli --features fuse
```

The adapter uses the pure-Rust `fuse3` 0.8 crate (MIT, no build script,
no C build dependencies, no `unsafe` in Limnium code) speaking
`/dev/fuse` directly. The filesystem logic lives in
`limnium_core::snapshot_fs`; the CLI module only marshals FUSE requests.

## Prerequisites

- **Linux**: `/dev/fuse` plus the `fuse3` package (`fusermount3`) for
  unprivileged mounts. Root mounts use `mount(2)` directly and require
  `--allow-root`.
- **macOS**: macFUSE (the mount helper at
  `/Library/Filesystems/macfuse.fs/Contents/Resources/mount_macfuse`).
  macFUSE may reject root mounts even with `--allow-root`.
- **Windows**: FUSE is not supported; use `limnium serve --webdav`
  (see [`webdav-bandwidth.md`](webdav-bandwidth.md)).

Without the `fuse` Cargo feature the command still exists but exits with
a clear "not compiled into this build" error pointing at
`limnium serve --webdav`.

## Usage

```sh
limnium --vault /srv/vault mount latest /mnt/snap
limnium --vault /srv/vault mount 12 /mnt/snap --path Documents
limnium --vault /srv/vault mount latest /mnt/snap --json --foreground --read-only
```

- `<seq|latest>` — snapshot sequence number (see `limnium snapshots`) or
  `latest` (case-insensitive).
- `<mountpoint>` — an existing, empty real directory (not a symlink, not
  the filesystem root, and not the vault directory or inside it).
- `--path <subtree>` — expose only this subtree of the snapshot as the
  mount root.
- `--foreground`, `--read-only` — accepted as explicit assertions; the
  mount always serves in the foreground (one process) and is always
  read-only.
- `--allow-root` — required to mount when running as root (Linux
  `mount(2)` path).
- `--identity <file>` (global, or `$LIMNIUM_IDENTITY`) — recipient
  identity unlocking an encrypted vault.
- `--json` — print a machine-readable ready line
  (`snapshot`, `seq`, `mountpoint`, `path`, `manifest`, `entries`,
  `bytes`, `read_only`, `foreground`).

The command blocks until the filesystem is unmounted. Ctrl-C unmounts
cleanly; from another shell use `umount <mountpoint>` (Linux/macOS),
`fusermount3 -u <mountpoint>` (Linux, unprivileged), or
`diskutil unmount <mountpoint>` (macOS).

## Guarantees

- **Read-only (EROFS)**: every mutating FUSE operation (`setattr`,
  `symlink`, `mknod`, `mkdir`, `unlink`, `rmdir`, `rename`/`rename2`,
  `link`, `write`, `setxattr`, `removexattr`, `create`, `fallocate`,
  `copy_file_range`) and writable `open`/`access` requests return
  `EROFS`.
- **No vault lock, no vault writes**: the snapshot manifest is read
  directly without opening the writer lock; the slab source uses an
  in-memory hydration cache and never writes into the vault directory.
- **Mount-point safety**: the mount point must be an existing, empty
  real directory, not `/`, and not the vault directory or inside it.
- **Root guard**: refuses to mount as root unless `--allow-root` is
  passed.
- **Errors**: exit non-zero. With `--json`, failures print
  `{"ok": false, "error": "..."}` on stdout; otherwise the localized
  `error: ...` line goes to stderr.

`limnium serve --webdav` remains the cross-platform, default-build
read-only bridge (Finder/Explorer/`davfs2` clients, no FUSE, no runtime
helper).
