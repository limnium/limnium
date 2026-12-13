//! Single-writer safety: an advisory lock so the daemon and offline
//! CLI commands never write the same vault concurrently (#25).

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
        file.try_lock_exclusive().map_err(|_| VaultError::Locked)?;
        Ok(Self { file })
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        // fs2's trait method, not std's 1.89 inherent `unlock` (MSRV 1.85).
        let _ = FileExt::unlock(&self.file);
    }
}
