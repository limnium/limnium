//! CLI glue for `limnium mount` — read-only FUSE snapshot mount.
//!
//! The filesystem logic lives in [`limnium_core::snapshot_fs`] (pure Rust,
//! no FUSE types). This module is the thin OS adapter: it is compiled
//! only with the opt-in `fuse` Cargo feature (and only on Unix), using
//! `fuse3` 0.8 — MIT, pure Rust, no build script and no C build
//! dependencies. Without the feature, [`mount_blocking`] returns a clear
//! "not compiled in" error so default air-gapped builds stay unchanged.
//!
//! Runtime prerequisites:
//!
//! - **Linux**: `/dev/fuse` plus the `fuse3` package (`fusermount3`) for
//!   unprivileged mounts; root mounts use `mount(2)` directly and require
//!   `--allow-root`.
//! - **macOS**: macFUSE (the `mount_macfuse` helper at
//!   `/Library/Filesystems/macfuse.fs/Contents/Resources/mount_macfuse`).
//! - **Windows**: not supported; use `limnium serve --webdav`.
//!
//! Mounting never writes to the vault: the manifest is read directly (no
//! vault lock), the slab source uses an in-memory hydration cache, and
//! every mutation returns `EROFS`. `--foreground`/`--read-only` are
//! accepted as explicit assertions; the mount always serves in the
//! foreground (one process) and is always read-only.

use std::path::Path;

use limnium_core::VaultError;
use serde::Serialize;

/// Inputs for `limnium mount`.
#[allow(clippy::struct_excessive_bools)]
pub struct MountCli<'a> {
    /// Vault directory.
    pub vault_dir: &'a Path,
    /// Snapshot sequence number or `latest`.
    pub snapshot: &'a str,
    /// Empty mount point directory.
    pub mountpoint: &'a Path,
    /// Optional subtree of the snapshot to expose as the mount root.
    pub path: Option<&'a str>,
    /// Explicit foreground assertion (mounts always run in the foreground).
    pub foreground: bool,
    /// Explicit read-only assertion (always enforced).
    pub read_only: bool,
    /// Allow mounting as root (Linux `mount(2)` path; macOS may reject root).
    pub allow_root: bool,
    /// Recipient identity file for encrypted vaults (`--identity`).
    pub identity: Option<&'a Path>,
    /// Emit a machine-readable ready line.
    pub json: bool,
}

/// Details printed once the read-only mount is established.
#[derive(Clone, Debug, Serialize)]
pub struct MountReport {
    pub snapshot: String,
    pub seq: u64,
    pub mountpoint: String,
    pub path: String,
    pub manifest: String,
    pub entries: usize,
    pub bytes: u64,
    pub read_only: bool,
    pub foreground: bool,
}

/// Mount a snapshot read-only and serve it until unmounted. Blocks in the
/// foreground; Ctrl-C unmounts cleanly (`umount`/`fusermount3 -u` also
/// end the session). Prints a ready line (`--json`: a JSON object).
///
/// # Errors
///
/// [`VaultError::Unavailable`] when the build lacks FUSE support or the
/// OS mount helper/FUSE device is unavailable; [`VaultError::InvalidInput`]
/// for unsafe/non-empty mount points, bad snapshot selectors, or running
/// as root without `--allow-root`; snapshot/manifest errors from
/// [`limnium_core::SnapshotFs`].
pub fn mount_blocking(args: &MountCli<'_>) -> Result<(), VaultError> {
    #[cfg(all(feature = "fuse", unix))]
    {
        imp::mount_blocking(args)
    }
    #[cfg(not(all(feature = "fuse", unix)))]
    {
        let _ = args;
        Err(VaultError::Unavailable(
            "FUSE mount support is not compiled into this build (rebuild with \
             `cargo build -p limnium-cli --features fuse`); use `limnium serve --webdav` \
             for a read-only filesystem bridge without FUSE"
                .to_string(),
        ))
    }
}

#[cfg(all(feature = "fuse", unix))]
mod imp {
    #![allow(clippy::unused_async_trait_impl, clippy::elidable_lifetime_names)]

    use std::ffi::{OsStr, OsString};
    use std::io;
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use bytes::Bytes;
    use fuse3::raw::reply::{
        DirectoryEntry, DirectoryEntryPlus, FileAttr, ReplyAttr, ReplyCreated, ReplyData,
        ReplyDirectory, ReplyDirectoryPlus, ReplyEntry, ReplyInit, ReplyOpen, ReplyStatFs,
        ReplyWrite,
    };
    use fuse3::raw::Request;
    use fuse3::raw::{Filesystem, MountHandle, Session};
    use fuse3::{Errno, FileType, Inode, MountOptions, SetAttr, Timestamp};
    use limnium_core::locator::LocatorSlabSource;
    use limnium_core::snapshot_fs::{
        load_mount_source, running_as_root, validate_mountpoint, FsAttr, FsError, FsKind,
        SnapshotFs, SnapshotSelector,
    };
    use limnium_core::VaultError;

    use super::{MountCli, MountReport};

    const TTL: Duration = Duration::from_secs(3600);
    const INIT_MAX_WRITE: u32 = 128 * 1024;
    const BLKSIZE: u32 = 4096;

    pub(super) fn mount_blocking(args: &MountCli<'_>) -> Result<(), VaultError> {
        let mountpoint = validate_mountpoint(args.mountpoint, args.vault_dir)?;
        let selector = SnapshotSelector::parse(args.snapshot).ok_or_else(|| {
            VaultError::InvalidInput(format!(
                "invalid snapshot selector `{}`: use a sequence number or `latest`",
                args.snapshot
            ))
        })?;
        let is_root = running_as_root();
        if is_root && !args.allow_root {
            return Err(VaultError::InvalidInput(
                "refusing to mount as root (pass --allow-root to proceed; macOS macFUSE may \
                 reject root mounts)"
                    .to_string(),
            ));
        }
        let loaded = load_mount_source(args.vault_dir, selector, args.path, args.identity)?;
        let report = MountReport {
            snapshot: args.snapshot.to_string(),
            seq: loaded.fs.seq(),
            mountpoint: mountpoint.to_string_lossy().to_string(),
            path: loaded.fs.prefix().to_string(),
            manifest: loaded.fs.manifest_name().to_string(),
            entries: loaded.fs.node_count(),
            bytes: loaded.fs.total_bytes(),
            read_only: true,
            foreground: true,
        };
        let mount = SnapshotMount::new(Arc::new(loaded.fs), loaded.source);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(VaultError::Io)?;
        runtime.block_on(serve(mount, &mountpoint, is_root, &report, args.json))
    }

    async fn serve(
        mount: SnapshotMount,
        mountpoint: &Path,
        is_root: bool,
        report: &MountReport,
        json: bool,
    ) -> Result<(), VaultError> {
        let mut options = MountOptions::default();
        options.fs_name("limnium");
        options.read_only(true);
        options.nonempty(false);
        let session = Session::new(options);

        #[cfg(target_os = "linux")]
        let mounted = if is_root {
            session.mount(mount, mountpoint).await
        } else {
            session.mount_with_unprivileged(mount, mountpoint).await
        };
        #[cfg(target_os = "macos")]
        let mounted = {
            let _ = is_root;
            session.mount(mount, mountpoint).await
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let mounted: io::Result<MountHandle> = {
            let _ = (session, mount, is_root);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "FUSE mount is supported on Linux and macOS; use `limnium serve --webdav`",
            ))
        };

        let handle = mounted.map_err(|error| mount_error(&error, mountpoint))?;
        if json {
            println!(
                "{}",
                serde_json::to_string(report)
                    .map_err(|error| VaultError::Corrupt(error.to_string()))?
            );
        } else {
            println!(
                "mounted snapshot #{} (read-only) at {}",
                report.seq, report.mountpoint
            );
        }
        wait_for_unmount(handle, mountpoint).await
    }

    async fn wait_for_unmount(handle: MountHandle, mountpoint: &Path) -> Result<(), VaultError> {
        use futures_util::future::{select, Either};

        let ctrl_c = tokio::signal::ctrl_c();
        let mut ctrl_c = std::pin::pin!(ctrl_c);
        match select(handle, ctrl_c.as_mut()).await {
            Either::Left((result, _ctrl_c)) => result.map_err(|error| {
                VaultError::Unavailable(format!("FUSE session ended with an error: {error}"))
            }),
            Either::Right((_signal, handle)) => handle.unmount().await.map_err(|error| {
                VaultError::Unavailable(format!(
                    "FUSE unmount failed: {error}; run `umount {}`",
                    mountpoint.display()
                ))
            }),
        }
    }

    fn mount_error(error: &io::Error, mountpoint: &Path) -> VaultError {
        let hint = if cfg!(target_os = "macos") {
            "macOS requires macFUSE (mount helper at \
             /Library/Filesystems/macfuse.fs/Contents/Resources/mount_macfuse)"
        } else {
            "Linux needs /dev/fuse plus the fuse3 package (fusermount3) for unprivileged \
             mounts, or root with --allow-root"
        };
        VaultError::Unavailable(format!(
            "FUSE mount at {} failed: {error} ({hint}; without FUSE use \
             `limnium serve --webdav` for a read-only bridge)",
            mountpoint.display()
        ))
    }

    fn read_only_err() -> Errno {
        Errno::from(libc::EROFS)
    }

    #[allow(clippy::needless_pass_by_value)]
    fn map_err(error: FsError) -> Errno {
        let code = match error {
            FsError::NotFound => libc::ENOENT,
            FsError::NotDirectory => libc::ENOTDIR,
            FsError::IsDirectory => libc::EISDIR,
            FsError::NotRegularFile | FsError::NotSymlink | FsError::Invalid(_) => libc::EINVAL,
            FsError::ReadOnly => libc::EROFS,
            FsError::Io(_) => libc::EIO,
        };
        Errno::from(code)
    }

    fn timestamp(ns: u64) -> Timestamp {
        let sec = (ns / 1_000_000_000) as i64;
        let nsec = (ns % 1_000_000_000) as u32;
        Timestamp { sec, nsec }
    }

    fn file_type(kind: FsKind) -> FileType {
        match kind {
            FsKind::Directory => FileType::Directory,
            FsKind::RegularFile | FsKind::Unknown => FileType::RegularFile,
            FsKind::Symlink => FileType::Symlink,
            FsKind::CharDevice => FileType::CharDevice,
            FsKind::BlockDevice => FileType::BlockDevice,
            FsKind::Fifo => FileType::NamedPipe,
            FsKind::Socket => FileType::Socket,
        }
    }

    fn file_attr(attr: &FsAttr) -> FileAttr {
        FileAttr {
            ino: attr.ino,
            size: attr.size,
            blocks: attr.blocks,
            atime: timestamp(attr.atime_ns),
            mtime: timestamp(attr.mtime_ns),
            ctime: timestamp(attr.ctime_ns),
            #[cfg(target_os = "macos")]
            crtime: timestamp(attr.ctime_ns),
            kind: file_type(attr.kind),
            perm: attr.perm,
            nlink: attr.nlink,
            uid: attr.uid,
            gid: attr.gid,
            rdev: 0,
            #[cfg(target_os = "macos")]
            flags: 0,
            blksize: BLKSIZE,
        }
    }

    /// Read-only `Filesystem` adapter over [`SnapshotFs`] + a vault slab
    /// source. All filesystem semantics live in the core view; this type
    /// only marshals fuse3 requests/replies and maps errors to errno.
    struct SnapshotMount {
        fs: Arc<SnapshotFs>,
        source: Arc<LocatorSlabSource>,
    }

    impl SnapshotMount {
        fn new(fs: Arc<SnapshotFs>, source: Arc<LocatorSlabSource>) -> Self {
            Self { fs, source }
        }

        fn entry(&self, ino: Inode) -> fuse3::Result<ReplyEntry> {
            let attr = self.fs.getattr(ino).map_err(map_err)?;
            Ok(ReplyEntry {
                ttl: TTL,
                attr: file_attr(&attr),
                generation: 0,
            })
        }
    }

    impl Filesystem for SnapshotMount {
        async fn init(&self, _req: Request) -> fuse3::Result<ReplyInit> {
            Ok(ReplyInit {
                max_write: NonZeroU32::new(INIT_MAX_WRITE).unwrap_or(NonZeroU32::MIN),
            })
        }

        async fn destroy(&self, _req: Request) {}

        async fn lookup(
            &self,
            _req: Request,
            parent: Inode,
            name: &OsStr,
        ) -> fuse3::Result<ReplyEntry> {
            let name = name.to_str().ok_or_else(|| map_err(FsError::NotFound))?;
            let ino = self.fs.lookup(parent, name).map_err(map_err)?;
            self.entry(ino)
        }

        async fn getattr(
            &self,
            _req: Request,
            inode: Inode,
            _fh: Option<u64>,
            _flags: u32,
        ) -> fuse3::Result<ReplyAttr> {
            let attr = self.fs.getattr(inode).map_err(map_err)?;
            Ok(ReplyAttr {
                ttl: TTL,
                attr: file_attr(&attr),
            })
        }

        async fn setattr(
            &self,
            _req: Request,
            _inode: Inode,
            _fh: Option<u64>,
            _set_attr: SetAttr,
        ) -> fuse3::Result<ReplyAttr> {
            Err(read_only_err())
        }

        async fn readlink(&self, _req: Request, inode: Inode) -> fuse3::Result<ReplyData> {
            let target = self.fs.readlink(inode).map_err(map_err)?;
            Ok(ReplyData {
                data: Bytes::from(target.into_bytes()),
            })
        }

        async fn symlink(
            &self,
            _req: Request,
            _parent: Inode,
            _name: &OsStr,
            _link: &OsStr,
        ) -> fuse3::Result<ReplyEntry> {
            Err(read_only_err())
        }

        async fn mknod(
            &self,
            _req: Request,
            _parent: Inode,
            _name: &OsStr,
            _mode: u32,
            _rdev: u32,
        ) -> fuse3::Result<ReplyEntry> {
            Err(read_only_err())
        }

        async fn mkdir(
            &self,
            _req: Request,
            _parent: Inode,
            _name: &OsStr,
            _mode: u32,
            _umask: u32,
        ) -> fuse3::Result<ReplyEntry> {
            Err(read_only_err())
        }

        async fn unlink(&self, _req: Request, _parent: Inode, _name: &OsStr) -> fuse3::Result<()> {
            Err(read_only_err())
        }

        async fn rmdir(&self, _req: Request, _parent: Inode, _name: &OsStr) -> fuse3::Result<()> {
            Err(read_only_err())
        }

        async fn rename(
            &self,
            _req: Request,
            _parent: Inode,
            _name: &OsStr,
            _new_parent: Inode,
            _new_name: &OsStr,
        ) -> fuse3::Result<()> {
            Err(read_only_err())
        }

        async fn link(
            &self,
            _req: Request,
            _inode: Inode,
            _new_parent: Inode,
            _new_name: &OsStr,
        ) -> fuse3::Result<ReplyEntry> {
            Err(read_only_err())
        }

        async fn open(&self, _req: Request, inode: Inode, flags: u32) -> fuse3::Result<ReplyOpen> {
            let write_mask =
                (libc::O_WRONLY | libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC | libc::O_APPEND)
                    as u32;
            let fh = self
                .fs
                .open(inode, flags & write_mask != 0)
                .map_err(map_err)?;
            Ok(ReplyOpen { fh, flags: 0 })
        }

        async fn read(
            &self,
            _req: Request,
            inode: Inode,
            _fh: u64,
            offset: u64,
            size: u32,
        ) -> fuse3::Result<ReplyData> {
            let data = self
                .fs
                .read(inode, offset, size, self.source.as_ref())
                .map_err(map_err)?;
            Ok(ReplyData {
                data: Bytes::from(data),
            })
        }

        #[allow(clippy::too_many_arguments)]
        async fn write(
            &self,
            _req: Request,
            _inode: Inode,
            _fh: u64,
            _offset: u64,
            _data: &[u8],
            _write_flags: u32,
            _flags: u32,
        ) -> fuse3::Result<ReplyWrite> {
            Err(read_only_err())
        }

        async fn statfs(&self, _req: Request, _inode: Inode) -> fuse3::Result<ReplyStatFs> {
            let stats = self.fs.stats();
            Ok(ReplyStatFs {
                blocks: stats.blocks,
                bfree: 0,
                bavail: 0,
                files: stats.files,
                ffree: 0,
                bsize: stats.bsize,
                namelen: stats.namelen,
                frsize: stats.bsize,
            })
        }

        async fn release(
            &self,
            _req: Request,
            _inode: Inode,
            _fh: u64,
            _flags: u32,
            _lock_owner: u64,
            _flush: bool,
        ) -> fuse3::Result<()> {
            Ok(())
        }

        async fn fsync(
            &self,
            _req: Request,
            _inode: Inode,
            _fh: u64,
            _datasync: bool,
        ) -> fuse3::Result<()> {
            Ok(())
        }

        async fn flush(
            &self,
            _req: Request,
            _inode: Inode,
            _fh: u64,
            _lock_owner: u64,
        ) -> fuse3::Result<()> {
            Ok(())
        }

        async fn setxattr(
            &self,
            _req: Request,
            _inode: Inode,
            _name: &OsStr,
            _value: &[u8],
            _flags: u32,
            _position: u32,
        ) -> fuse3::Result<()> {
            Err(read_only_err())
        }

        async fn removexattr(
            &self,
            _req: Request,
            _inode: Inode,
            _name: &OsStr,
        ) -> fuse3::Result<()> {
            Err(read_only_err())
        }

        async fn opendir(
            &self,
            _req: Request,
            inode: Inode,
            _flags: u32,
        ) -> fuse3::Result<ReplyOpen> {
            self.fs.opendir(inode).map_err(map_err)?;
            Ok(ReplyOpen {
                fh: inode,
                flags: 0,
            })
        }

        type DirEntryStream<'a>
            = futures_util::stream::Iter<std::vec::IntoIter<fuse3::Result<DirectoryEntry>>>
        where
            Self: 'a;

        async fn readdir<'a>(
            &'a self,
            _req: Request,
            parent: Inode,
            _fh: u64,
            offset: i64,
        ) -> fuse3::Result<ReplyDirectory<Self::DirEntryStream<'a>>> {
            let start = usize::try_from(offset)
                .map_err(|_| map_err(FsError::Invalid("negative readdir offset".to_string())))?;
            let entries = self.fs.readdir(parent, start).map_err(map_err)?;
            let items: Vec<fuse3::Result<DirectoryEntry>> = entries
                .into_iter()
                .map(|entry| {
                    Ok(DirectoryEntry {
                        inode: entry.ino,
                        kind: file_type(entry.kind),
                        name: OsString::from(entry.name),
                        offset: entry.next_offset,
                    })
                })
                .collect();
            Ok(ReplyDirectory {
                entries: futures_util::stream::iter(items),
            })
        }

        async fn releasedir(
            &self,
            _req: Request,
            _inode: Inode,
            _fh: u64,
            _flags: u32,
        ) -> fuse3::Result<()> {
            Ok(())
        }

        type DirEntryPlusStream<'a>
            = futures_util::stream::Iter<std::vec::IntoIter<fuse3::Result<DirectoryEntryPlus>>>
        where
            Self: 'a;

        async fn readdirplus<'a>(
            &'a self,
            _req: Request,
            _parent: Inode,
            _fh: u64,
            _offset: u64,
            _lock_owner: u64,
        ) -> fuse3::Result<ReplyDirectoryPlus<Self::DirEntryPlusStream<'a>>> {
            Err(Errno::from(libc::ENOSYS))
        }

        async fn access(&self, _req: Request, inode: Inode, mask: u32) -> fuse3::Result<()> {
            if mask & (libc::W_OK as u32) != 0 {
                return Err(read_only_err());
            }
            self.fs.getattr(inode).map_err(map_err)?;
            Ok(())
        }

        async fn create(
            &self,
            _req: Request,
            _parent: Inode,
            _name: &OsStr,
            _mode: u32,
            _flags: u32,
        ) -> fuse3::Result<ReplyCreated> {
            Err(read_only_err())
        }

        async fn fallocate(
            &self,
            _req: Request,
            _inode: Inode,
            _fh: u64,
            _offset: u64,
            _length: u64,
            _mode: u32,
        ) -> fuse3::Result<()> {
            Err(read_only_err())
        }

        async fn rename2(
            &self,
            _req: Request,
            _parent: Inode,
            _name: &OsStr,
            _new_parent: Inode,
            _new_name: &OsStr,
            _flags: u32,
        ) -> fuse3::Result<()> {
            Err(read_only_err())
        }

        #[allow(clippy::too_many_arguments)]
        async fn copy_file_range(
            &self,
            _req: Request,
            _inode: Inode,
            _fh_in: u64,
            _off_in: u64,
            _inode_out: Inode,
            _fh_out: u64,
            _off_out: u64,
            _length: u64,
            _flags: u64,
        ) -> fuse3::Result<fuse3::raw::reply::ReplyCopyFileRange> {
            Err(read_only_err())
        }
    }
}
