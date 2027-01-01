//! Vault writer-lock safety: an advisory lock so the daemon and offline
//! CLI commands never write the same vault concurrently (#25). The
//! exclusive lock is the single-writer default; shared mode (#7) takes
//! a shared lock so multiple multi-host snapshot writers can coexist
//! while still excluding an exclusive daemon/CLI owner.

use std::fs::{File, OpenOptions};
use std::path::Path;

use fs2::FileExt;

use crate::error::{Result, VaultError};

pub struct LockGuard {
    file: File,
}

impl LockGuard {
    /// Take the exclusive lock at `path`, or fail immediately if
    /// another process holds it.
    pub fn acquire(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)?;
        FileExt::try_lock_exclusive(&file).map_err(|_| VaultError::Locked)?;
        Ok(Self { file })
    }

    /// Take a shared lock at `path`, or fail immediately if an
    /// exclusive owner (e.g. the daemon) holds it. Multiple shared
    /// holders may coexist (multi-host snapshot writers, #7); their
    /// index and catalog mutations are serialized separately by the
    /// engine CAS and the short catalog lock.
    pub fn acquire_shared(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)?;
        FileExt::try_lock_shared(&file).map_err(|_| VaultError::Locked)?;
        Ok(Self { file })
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        // fs2's trait method, not std's 1.89 inherent `unlock` (unambiguous at MSRV 1.91).
        let _ = FileExt::unlock(&self.file);
    }
}
