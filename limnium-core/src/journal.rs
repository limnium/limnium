//! The change journal (#16): an append-only log of paths that changed
//! since the last snapshot, fed by the OS event watcher (`watch`
//! feature) or anything else that knows what changed.
//!
//! The journal is an optimization and a telemetry source, never a
//! correctness dependency: a lost or torn journal degrades to a full
//! stat-walk with carry-forward, which is always correct.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::error::Result;

pub struct ChangeJournal {
    path: PathBuf,
    pending: u64,
}

impl ChangeJournal {
    /// Open (or create) the journal at `path`, counting any entries a
    /// previous run left behind.
    pub fn open(path: &Path) -> Result<Self> {
        let pending = if path.exists() {
            std::fs::read_to_string(path)?
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count() as u64
        } else {
            0
        };
        Ok(Self {
            path: path.to_path_buf(),
            pending,
        })
    }

    /// Entries recorded but not yet consumed by a snapshot.
    #[must_use]
    pub fn pending(&self) -> u64 {
        self.pending
    }

    /// Append changed paths (one `<unix-ms>\t<path>` line each).
    /// Returns the new pending count.
    pub fn record(&mut self, paths: &[PathBuf]) -> Result<u64> {
        if paths.is_empty() {
            return Ok(self.pending);
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        let now = crate::vault::now_ms();
        let mut lines = String::new();
        for p in paths {
            // Tabs and newlines cannot appear in a path separator
            // position we care about; lossily replace them so the
            // line format survives.
            let text = p.to_string_lossy().replace(['\t', '\n'], " ");
            lines.push_str(&now.to_string());
            lines.push('\t');
            lines.push_str(&text);
            lines.push('\n');
        }
        file.write_all(lines.as_bytes())?;
        self.pending += paths.len() as u64;
        Ok(self.pending)
    }

    /// Consume the journal: returns every recorded path (most recent
    /// run only — a snapshot has committed) and truncates the file.
    pub fn drain(&mut self) -> Result<Vec<PathBuf>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let mut text = String::new();
        File::open(&self.path)?.read_to_string(&mut text)?;
        let paths: Vec<PathBuf> = text
            .lines()
            .filter_map(|l| l.split_once('\t').map(|(_, p)| PathBuf::from(p)))
            .collect();
        File::create(&self.path)?.sync_all()?;
        self.pending = 0;
        Ok(paths)
    }
}
