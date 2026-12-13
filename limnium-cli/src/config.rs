//! Daemon configuration (`<vault>/daemon.json`): what to protect and
//! how often. Written by `limnium schedule`, read by `limniumd`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use limnium_core::error::{Result, VaultError};
use limnium_core::RetentionPolicy;

const CONFIG_FILE: &str = "daemon.json";

/// One protected tree.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Source {
    pub path: PathBuf,
    #[serde(default = "default_tag")]
    pub tag: String,
}

fn default_tag() -> String {
    "auto".to_string()
}

/// Schedule policy: RPO in seconds and the protected sources.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonConfig {
    #[serde(default)]
    pub sources: Vec<Source>,
    #[serde(default = "default_rpo")]
    pub rpo_secs: u64,
    /// Retention applied automatically after each snapshot (#18).
    #[serde(default)]
    pub retention: Option<RetentionPolicy>,
}

fn default_rpo() -> u64 {
    300
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            sources: Vec::new(),
            rpo_secs: default_rpo(),
            retention: None,
        }
    }
}

impl DaemonConfig {
    #[must_use]
    pub fn path(vault_dir: &Path) -> PathBuf {
        vault_dir.join(CONFIG_FILE)
    }

    /// Load the config, or defaults when none exists yet.
    pub fn load(vault_dir: &Path) -> Result<Self> {
        let path = Self::path(vault_dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path)?;
        Ok(serde_json::from_str(&text)?)
    }

    /// Persist atomically (temp + rename).
    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        let path = Self::path(vault_dir);
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(self)?)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Set or replace the config's RPO, returning the previous value.
    pub fn set_rpo(&mut self, rpo_secs: u64) -> u64 {
        let prev = self.rpo_secs;
        self.rpo_secs = rpo_secs;
        prev
    }
}

/// Parse an RPO literal such as `90`, `5m`, `15m`, `1h`, `2h30m`.
pub fn parse_rpo(text: &str) -> Result<u64> {
    let text = text.trim();
    if let Ok(secs) = text.parse::<u64>() {
        return Ok(secs);
    }
    let mut total: u64 = 0;
    let mut number = String::new();
    let mut saw_unit = false;
    for ch in text.chars() {
        if ch.is_ascii_digit() {
            number.push(ch);
            continue;
        }
        let value: u64 = number
            .parse()
            .map_err(|_| VaultError::Corrupt(format!("invalid RPO literal: {text}")))?;
        number.clear();
        let mult = match ch {
            's' => 1,
            'm' => 60,
            'h' => 3_600,
            'd' => 86_400,
            _ => return Err(VaultError::Corrupt(format!("invalid RPO literal: {text}"))),
        };
        total += value * mult;
        saw_unit = true;
    }
    if !number.is_empty() || !saw_unit {
        return Err(VaultError::Corrupt(format!("invalid RPO literal: {text}")));
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpo_literals() {
        assert_eq!(parse_rpo("90").unwrap(), 90);
        assert_eq!(parse_rpo("5m").unwrap(), 300);
        assert_eq!(parse_rpo("1h").unwrap(), 3_600);
        assert_eq!(parse_rpo("2h30m").unwrap(), 9_000);
        assert_eq!(parse_rpo("1d").unwrap(), 86_400);
        assert!(parse_rpo("soon").is_err());
        assert!(parse_rpo("5x").is_err());
        assert!(parse_rpo("h").is_err());
    }

    #[test]
    fn config_roundtrip() {
        let dir = std::env::temp_dir().join(format!("limnium-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = DaemonConfig::load(&dir).unwrap();
        assert_eq!(cfg.rpo_secs, 300);
        cfg.sources.push(Source {
            path: dir.clone(),
            tag: "laptop".to_string(),
        });
        cfg.set_rpo(900);
        cfg.save(&dir).unwrap();
        let back = DaemonConfig::load(&dir).unwrap();
        assert_eq!(back.rpo_secs, 900);
        assert_eq!(back.sources.len(), 1);
        assert_eq!(back.sources[0].tag, "laptop");
    }
}
