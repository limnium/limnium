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
    first_pending_ms: Option<u64>,
    last_pending_ms: Option<u64>,
}

fn parse_timestamp(line: &str) -> Option<u64> {
    line.split('\t').next()?.trim().parse::<u64>().ok()
}

impl ChangeJournal {
    /// Open (or create) the journal at `path`, counting any entries a
    /// previous run left behind.
    pub fn open(path: &Path) -> Result<Self> {
        let mut pending = 0u64;
        let mut first_pending_ms = None;
        let mut last_pending_ms = None;
        if path.exists() {
            let text = std::fs::read_to_string(path)?;
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                pending += 1;
                if let Some(ts) = parse_timestamp(line) {
                    first_pending_ms.get_or_insert(ts);
                    last_pending_ms = Some(ts);
                }
            }
        }
        Ok(Self {
            path: path.to_path_buf(),
            pending,
            first_pending_ms,
            last_pending_ms,
        })
    }

    /// Entries recorded but not yet consumed by a snapshot.
    #[must_use]
    pub fn pending(&self) -> u64 {
        self.pending
    }

    /// Timestamp (unix ms) of the oldest unconsumed entry, when known.
    #[must_use]
    pub fn first_pending_ms(&self) -> Option<u64> {
        self.first_pending_ms
    }

    /// Timestamp (unix ms) of the most recent unconsumed entry, when
    /// known (also the last observed change activity).
    #[must_use]
    pub fn last_pending_ms(&self) -> Option<u64> {
        self.last_pending_ms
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
        if self.pending == 0 {
            self.first_pending_ms = Some(now);
        }
        self.last_pending_ms = Some(now);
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
        self.first_pending_ms = None;
        self.last_pending_ms = None;
        Ok(paths)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_timestamps_survive_reopen_and_reset_on_drain() {
        let dir = std::env::temp_dir().join(format!(
            "limnium-journal-unit-{}-{}",
            std::process::id(),
            crate::vault::now_ms()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("journal.log");
        let mut journal = ChangeJournal::open(&path).expect("open empty");
        assert_eq!(journal.pending(), 0);
        assert_eq!(journal.first_pending_ms(), None);
        journal
            .record(&[PathBuf::from("/a"), PathBuf::from("/b")])
            .expect("record");
        assert_eq!(journal.pending(), 2);
        let first = journal.first_pending_ms().expect("first ts");
        let last = journal.last_pending_ms().expect("last ts");
        assert!(last >= first);

        // Reopen reads the journal's counts and timestamps back.
        let reopened = ChangeJournal::open(&path).expect("reopen");
        assert_eq!(reopened.pending(), 2);
        assert_eq!(reopened.first_pending_ms(), Some(first));
        assert_eq!(reopened.last_pending_ms(), Some(last));

        let mut journal = reopened;
        let drained = journal.drain().expect("drain");
        assert_eq!(drained.len(), 2);
        assert_eq!(journal.pending(), 0);
        assert_eq!(journal.first_pending_ms(), None);
        assert_eq!(journal.last_pending_ms(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
