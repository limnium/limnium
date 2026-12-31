//! `vault.toml` — the sparse-container configuration written by
//! `limnium init` (#4).
//!
//! ```toml
//! [vault]
//! band_target_bytes = 62914560   # default: the engine slab max
//! locator_class = "local"
//! encryption_profile = "none"
//!
//! [tiers]
//! hot_days = 7
//! warm_days = 30
//!
//! [remote]
//! cache_dir = "hydration/remote"
//! cache_max_bytes = 67108864
//! remote_prefetch_frames = 0
//! max_attempts_per_locator = 2
//! max_fetch_bytes = 67108864
//! max_total_bytes = 1073741824
//! s3_region = "us-east-1"
//! s3_endpoint = "https://s3.us-east-1.amazonaws.com"
//! s3_credentials_file = ""
//! s3_profile = ""
//! ```
//!
//! The file is a strict TOML subset (sections, `key = value`, ints and
//! basic strings, `#` comments): unknown sections or keys, malformed
//! values, and contradictory horizons are rejected, never silently
//! ignored. Missing keys fall back to sensible defaults so an older
//! or hand-trimmed file still opens.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::remote_read::RemoteReadConfig;
use crate::tierpolicy::TierPolicy;
use crate::vault::atomic_write;

/// Config file name inside the vault directory (metadata: excluded
/// from slab-byte accounting).
pub const VAULT_CONFIG_FILE: &str = "vault.toml";

/// Default band target: aligned to the engine's slab max
/// (`limnifs_write::MAX_SLAB_TOTAL_BYTES`, 60 MiB) so one band holds
/// whole slabs without splitting them.
pub const DEFAULT_BAND_TARGET_BYTES: u64 = limnifs_write::MAX_SLAB_TOTAL_BYTES as u64;

/// Where slab locators resolve. Only local file sidecars exist today
/// (tiered locators arrive with #2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LocatorClass {
    #[default]
    Local,
}

impl LocatorClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        "local"
    }
}

/// Client-side encryption profile. `none` is the only value accepted in
/// `vault.toml` today; encryption keys themselves live in the engine
/// `vault.key` envelopes managed by `limnium key` (see
/// `docs/design/encryption.md`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EncryptionProfile {
    #[default]
    None,
}

impl EncryptionProfile {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        "none"
    }
}

/// Signing profile configuration (`[signing]` in `vault.toml`, or the
/// top-level dotted `signing.mldsa = true` form). Opt-in ML-DSA-65
/// manifest profile (#218): `mldsa = false` (the default) keeps Ed25519
/// manifest signatures. Existing Ed25519 manifests continue to verify
/// when the ML-DSA profile is enabled.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningConfig {
    /// Sign new snapshot manifests with ML-DSA-65 (opt-in; requires an
    /// ML-DSA-65 signing key and `--ml-dsa` or this flag).
    #[serde(default)]
    pub mldsa: bool,
}

/// Parsed and validated `vault.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultConfig {
    pub band_target_bytes: u64,
    pub locator_class: LocatorClass,
    pub encryption_profile: EncryptionProfile,
    pub tiers: TierPolicy,
    /// Read-side controls for network-first remote reads (#271):
    /// [`RemoteReadConfig`].
    #[serde(default)]
    pub remote: RemoteReadConfig,
    /// Opt-in ML-DSA manifest signing profile (#218).
    #[serde(default)]
    pub signing: SigningConfig,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            band_target_bytes: DEFAULT_BAND_TARGET_BYTES,
            locator_class: LocatorClass::Local,
            encryption_profile: EncryptionProfile::None,
            tiers: TierPolicy::default(),
            remote: RemoteReadConfig::default(),
            signing: SigningConfig::default(),
        }
    }
}

impl VaultConfig {
    #[must_use]
    pub fn path(dir: &Path) -> PathBuf {
        dir.join(VAULT_CONFIG_FILE)
    }

    /// Validate cross-field constraints and ranges.
    pub fn validate(&self) -> Result<()> {
        if self.band_target_bytes == 0 {
            return Err(VaultError::Corrupt(
                "vault.toml: band_target_bytes must be > 0".to_string(),
            ));
        }
        self.tiers.validate()?;
        self.remote.validate()?;
        Ok(())
    }

    /// Parse the strict TOML subset. Missing sections/keys take
    /// defaults; every present key is validated.
    pub fn parse(text: &str) -> Result<Self> {
        let mut config = Self::default();
        let mut section = String::new();
        for (index, raw) in text.lines().enumerate() {
            let lineno = index + 1;
            let line = strip_comment(raw).trim().to_string();
            if line.is_empty() {
                continue;
            }
            if let Some(header) = line.strip_prefix('[') {
                let name = header.strip_suffix(']').map(str::trim).ok_or_else(|| {
                    VaultError::Corrupt(format!("vault.toml:{lineno}: malformed section header"))
                })?;
                if !matches!(name, "vault" | "tiers" | "remote" | "signing") {
                    return Err(VaultError::Corrupt(format!(
                        "vault.toml:{lineno}: unknown section [{name}]"
                    )));
                }
                section = name.to_string();
                continue;
            }
            let (key, value) = line.split_once('=').ok_or_else(|| {
                VaultError::Corrupt(format!(
                    "vault.toml:{lineno}: expected `key = value`, got `{line}`"
                ))
            })?;
            let key = key.trim();
            let value = value.trim();
            // Accept the literal dotted form `signing.mldsa = true` at
            // the top of the file as well as the `[signing]` table.
            if section.is_empty() {
                if let Some(dotted) = key.strip_prefix("signing.") {
                    apply_entry(&mut config, "signing", dotted.trim(), value, lineno)?;
                    continue;
                }
            }
            apply_entry(&mut config, &section, key, value, lineno)?;
        }
        config.validate()?;
        Ok(config)
    }

    /// Render the canonical TOML form (deterministic field order).
    #[must_use]
    pub fn render(&self) -> String {
        let cache_dir = self
            .remote
            .cache_dir
            .as_ref()
            .map_or_else(String::new, |path| path.to_string_lossy().to_string());
        let s3_region = self.remote.s3_region.as_deref().unwrap_or("");
        let s3_endpoint = self.remote.s3_endpoint.as_deref().unwrap_or("");
        let s3_credentials_file = self
            .remote
            .s3_credentials_file
            .as_ref()
            .map_or_else(String::new, |path| path.to_string_lossy().to_string());
        let s3_profile = self.remote.s3_profile.as_deref().unwrap_or("");
        format!(
            "# Limnium vault configuration (sparse container, #4).\n\
             # Written by `limnium init`; edit and re-run any command to validate.\n\
             [vault]\n\
             # Target byte size of one band (one slab per band by default).\n\
             band_target_bytes = {}\n\
             # Locator class: \"local\" (only class implemented today).\n\
             locator_class = \"{}\"\n\
             # Config profile: \"none\" (the only accepted value today; vault encryption keys are managed separately by `limnium key`).\n\
             encryption_profile = \"{}\"\n\
             \n\
             [tiers]\n\
             # Age horizons (days) for hot -> warm -> cold transitions.\n\
             hot_days = {}\n\
             warm_days = {}\n\
             \n\
             [remote]\n\
             # Persistent remote slab cache directory (relative to the vault; empty disables the disk cache).\n\
             cache_dir = \"{}\"\n\
             # Byte cap for the persistent remote slab cache (default 64 MiB).\n\
             cache_max_bytes = {}\n\
             # Readahead frames prefetched after each remote read (0 disables).\n\
             remote_prefetch_frames = {}\n\
             # Attempts per locator for a transient failure before failover.\n\
             max_attempts_per_locator = {}\n\
             # Per-request byte ceiling for remote slab reads.\n\
             max_fetch_bytes = {}\n\
             # Lifetime byte budget for remote slab reads.\n\
             max_total_bytes = {}\n\
             # Signing region for s3:// remote locators (empty: AWS_REGION / AWS_DEFAULT_REGION).\n\
             s3_region = \"{}\"\n\
             # Endpoint for s3:// remote locators (empty: AWS_ENDPOINT_URL_S3 / AWS_ENDPOINT_URL / AWS us-east-1).\n\
             s3_endpoint = \"{}\"\n\
             # AWS-style INI credentials file path for s3:// locators (empty: AWS env vars only; never secret values).\n\
             s3_credentials_file = \"{}\"\n\
             # Profile inside the S3 credentials file (empty: AWS_PROFILE / default).\n\
             s3_profile = \"{}\"\n\
             \n\
             [signing]\n\
             # Opt-in ML-DSA-65 manifest signing profile (#218; default false keeps Ed25519).\n\
             mldsa = {}\n",
            self.band_target_bytes,
            self.locator_class.as_str(),
            self.encryption_profile.as_str(),
            self.tiers.hot_days,
            self.tiers.warm_days,
            cache_dir,
            self.remote.cache_max_bytes,
            self.remote.remote_prefetch_frames,
            self.remote.max_attempts_per_locator,
            self.remote.max_fetch_bytes,
            self.remote.max_total_bytes,
            s3_region,
            s3_endpoint,
            s3_credentials_file,
            s3_profile,
            self.signing.mldsa
        )
    }

    /// Load and validate `vault.toml`, or `None` when absent.
    pub fn load(dir: &Path) -> Result<Option<Self>> {
        let path = Self::path(dir);
        if !path.exists() {
            return Ok(None);
        }
        let text = std::fs::read_to_string(&path)?;
        Ok(Some(Self::parse(&text)?))
    }

    /// Load `vault.toml`, or the defaults when absent.
    pub fn load_or_default(dir: &Path) -> Result<Self> {
        Ok(Self::load(dir)?.unwrap_or_default())
    }

    /// Persist atomically (temp + rename).
    pub fn save(&self, dir: &Path) -> Result<()> {
        self.validate()?;
        atomic_write(&Self::path(dir), self.render().as_bytes())
    }

    /// `limnium init`'s idempotent write: create the default config
    /// when absent; load and validate an existing file untouched.
    pub fn init_if_missing(dir: &Path) -> Result<Self> {
        if let Some(existing) = Self::load(dir)? {
            return Ok(existing);
        }
        let config = Self::default();
        config.save(dir)?;
        Ok(config)
    }
}

fn apply_entry(
    config: &mut VaultConfig,
    section: &str,
    key: &str,
    value: &str,
    lineno: usize,
) -> Result<()> {
    match (section, key) {
        ("vault", "band_target_bytes") => {
            config.band_target_bytes = parse_u64(value, lineno, key)?;
        }
        ("vault", "locator_class") => {
            let text = parse_string(value, lineno, key)?;
            config.locator_class = match text.as_str() {
                "local" => LocatorClass::Local,
                other => {
                    return Err(VaultError::Corrupt(format!(
                        "vault.toml:{lineno}: unknown locator_class `{other}` (supported: local)"
                    )))
                }
            };
        }
        ("vault", "encryption_profile") => {
            let text = parse_string(value, lineno, key)?;
            config.encryption_profile = match text.as_str() {
                "none" => EncryptionProfile::None,
                other => {
                    return Err(VaultError::Corrupt(format!(
                    "vault.toml:{lineno}: unknown encryption_profile `{other}` (supported: none)"
                )))
                }
            };
        }
        ("tiers", "hot_days") => {
            config.tiers.hot_days = parse_u32(value, lineno, key)?;
        }
        ("tiers", "warm_days") => {
            config.tiers.warm_days = parse_u32(value, lineno, key)?;
        }
        ("remote", "cache_dir") => {
            let text = parse_string(value, lineno, key)?;
            config.remote.cache_dir = if text.is_empty() {
                None
            } else {
                Some(PathBuf::from(text))
            };
        }
        ("remote", "cache_max_bytes") => {
            config.remote.cache_max_bytes = parse_u64(value, lineno, key)?;
        }
        ("remote", "remote_prefetch_frames") => {
            config.remote.remote_prefetch_frames = parse_usize(value, lineno, key)?;
        }
        ("remote", "max_attempts_per_locator") => {
            config.remote.max_attempts_per_locator = parse_usize(value, lineno, key)?;
        }
        ("remote", "max_fetch_bytes") => {
            config.remote.max_fetch_bytes = parse_usize(value, lineno, key)?;
        }
        ("remote", "max_total_bytes") => {
            config.remote.max_total_bytes = parse_u64(value, lineno, key)?;
        }
        ("remote", "s3_region") => {
            let text = parse_string(value, lineno, key)?;
            config.remote.s3_region = (!text.is_empty()).then_some(text);
        }
        ("remote", "s3_endpoint") => {
            let text = parse_string(value, lineno, key)?;
            config.remote.s3_endpoint = (!text.is_empty()).then_some(text);
        }
        ("remote", "s3_credentials_file") => {
            let text = parse_string(value, lineno, key)?;
            config.remote.s3_credentials_file = (!text.is_empty()).then(|| PathBuf::from(text));
        }
        ("remote", "s3_profile") => {
            let text = parse_string(value, lineno, key)?;
            config.remote.s3_profile = (!text.is_empty()).then_some(text);
        }
        ("signing", "mldsa") => {
            config.signing.mldsa = parse_bool(value, lineno, key)?;
        }
        ("", _) => {
            return Err(VaultError::Corrupt(format!(
                "vault.toml:{lineno}: key `{key}` appears before any section"
            )))
        }
        _ => {
            return Err(VaultError::Corrupt(format!(
                "vault.toml:{lineno}: unknown key `{key}` in [{section}]"
            )))
        }
    }
    Ok(())
}

/// Strip a trailing `#` comment while respecting double-quoted strings.
fn strip_comment(line: &str) -> &str {
    let mut in_string = false;
    for (index, ch) in line.char_indices() {
        match ch {
            '"' => in_string = !in_string,
            '#' if !in_string => return &line[..index],
            _ => {}
        }
    }
    line
}

fn parse_string(value: &str, lineno: usize, key: &str) -> Result<String> {
    let inner = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .ok_or_else(|| {
            VaultError::Corrupt(format!(
                "vault.toml:{lineno}: `{key}` must be a double-quoted string"
            ))
        })?;
    if inner.contains('"') {
        return Err(VaultError::Corrupt(format!(
            "vault.toml:{lineno}: `{key}` has an unterminated string"
        )));
    }
    Ok(inner.to_string())
}

fn parse_bool(value: &str, lineno: usize, key: &str) -> Result<bool> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(VaultError::Corrupt(format!(
            "vault.toml:{lineno}: `{key}` must be `true` or `false`, got `{other}`"
        ))),
    }
}

fn parse_u64(value: &str, lineno: usize, key: &str) -> Result<u64> {
    let cleaned: String = value.chars().filter(|c| *c != '_').collect();
    cleaned.parse::<u64>().map_err(|_| {
        VaultError::Corrupt(format!(
            "vault.toml:{lineno}: `{key}` must be a non-negative integer, got `{value}`"
        ))
    })
}

fn parse_u32(value: &str, lineno: usize, key: &str) -> Result<u32> {
    let parsed = parse_u64(value, lineno, key)?;
    u32::try_from(parsed).map_err(|_| {
        VaultError::Corrupt(format!(
            "vault.toml:{lineno}: `{key}` value {parsed} exceeds u32"
        ))
    })
}

fn parse_usize(value: &str, lineno: usize, key: &str) -> Result<usize> {
    let parsed = parse_u64(value, lineno, key)?;
    usize::try_from(parsed).map_err(|_| {
        VaultError::Corrupt(format!(
            "vault.toml:{lineno}: `{key}` value {parsed} exceeds usize"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_round_trip_through_render_and_parse() {
        let config = VaultConfig::default();
        assert_eq!(config.band_target_bytes, DEFAULT_BAND_TARGET_BYTES);
        let rendered = config.render();
        let parsed = VaultConfig::parse(&rendered).expect("parse rendered defaults");
        assert_eq!(parsed, config);
        assert!(rendered.contains("band_target_bytes = 62914560"));
        assert!(rendered.contains("locator_class = \"local\""));
        assert!(rendered.contains("encryption_profile = \"none\""));
    }

    #[test]
    fn missing_keys_fall_back_to_defaults() {
        let parsed = VaultConfig::parse("[vault]\nlocator_class = \"local\"\n").expect("parse");
        assert_eq!(parsed, VaultConfig::default());
        let empty = VaultConfig::parse("").expect("empty config is defaults");
        assert_eq!(empty, VaultConfig::default());
        let custom = VaultConfig::parse(
            "# comment\n[vault]\nband_target_bytes = 8_388_608 # 8 MiB\n[tiers]\nhot_days = 1\nwarm_days = 14\n",
        )
        .expect("custom");
        assert_eq!(custom.band_target_bytes, 8_388_608);
        assert_eq!(custom.tiers.hot_days, 1);
        assert_eq!(custom.tiers.warm_days, 14);
    }

    #[test]
    fn invalid_configs_are_rejected() {
        let cases: &[(&str, &str)] = &[
            ("[vault]\nband_target_bytes = 0\n", "band_target_bytes"),
            ("[vault]\nlocator_class = \"s3\"\n", "unknown locator_class"),
            (
                "[vault]\nencryption_profile = \"aes\"\n",
                "unknown encryption_profile",
            ),
            ("[tiers]\nhot_days = 30\nwarm_days = 7\n", "warm_days"),
            ("[vault]\nmystery = 1\n", "unknown key"),
            ("[mystery]\nx = 1\n", "unknown section"),
            ("band_target_bytes = 1\n", "before any section"),
            (
                "[vault]\nband_target_bytes = \"big\"\n",
                "non-negative integer",
            ),
            ("[vault]\nlocator_class = local\n", "double-quoted"),
            ("[vault\n", "malformed section"),
            ("[vault]\nnot a pair\n", "expected `key = value`"),
            (
                "[remote]\ns3_endpoint = \"ftp://example\"\n",
                "http:// or https://",
            ),
            (
                "[remote]\ns3_endpoint = \"https://user:pass@example\"\n",
                "must not embed credentials",
            ),
            (
                "[remote]\ns3_endpoint = \"https:///nohost\"\n",
                "missing a host",
            ),
            ("[remote]\ns3_region = 1\n", "double-quoted"),
        ];
        for (text, needle) in cases {
            let err = VaultConfig::parse(text).expect_err(&format!("must reject: {text:?}"));
            let message = err.to_string();
            assert!(
                message.contains(needle),
                "error for {text:?} should mention {needle:?}: {message}"
            );
        }
    }

    #[test]
    fn remote_section_parses_validates_and_renders() {
        let config = VaultConfig::parse(
            "[remote]\ncache_dir = \"remote-cache\"\ncache_max_bytes = 1024\n\
             remote_prefetch_frames = 2\nmax_attempts_per_locator = 1\n\
             max_fetch_bytes = 4096\nmax_total_bytes = 8192\n\
             s3_region = \"eu-west-1\"\n\
             s3_endpoint = \"http://127.0.0.1:9000\"\n\
             s3_credentials_file = \"/tmp/aws-credentials\"\n\
             s3_profile = \"backup\"\n",
        )
        .expect("parse remote section");
        assert_eq!(config.remote.cache_dir, Some(PathBuf::from("remote-cache")));
        assert_eq!(config.remote.cache_max_bytes, 1024);
        assert_eq!(config.remote.remote_prefetch_frames, 2);
        assert_eq!(config.remote.max_attempts_per_locator, 1);
        assert_eq!(config.remote.max_fetch_bytes, 4096);
        assert_eq!(config.remote.max_total_bytes, 8192);
        assert_eq!(config.remote.s3_region.as_deref(), Some("eu-west-1"));
        assert_eq!(
            config.remote.s3_endpoint.as_deref(),
            Some("http://127.0.0.1:9000")
        );
        assert_eq!(
            config.remote.s3_credentials_file,
            Some(PathBuf::from("/tmp/aws-credentials"))
        );
        assert_eq!(config.remote.s3_profile.as_deref(), Some("backup"));
        assert_eq!(
            VaultConfig::parse(&config.render()).expect("render round-trip"),
            config
        );

        let disabled = VaultConfig::parse("[remote]\ncache_dir = \"\"\n").expect("empty dir");
        assert_eq!(disabled.remote.cache_dir, None);
        assert_eq!(
            VaultConfig::parse(&disabled.render()).expect("render disabled cache"),
            disabled
        );

        let cleared_s3 = VaultConfig::parse(
            "[remote]\ns3_region = \"\"\ns3_endpoint = \"\"\n\
             s3_credentials_file = \"\"\ns3_profile = \"\"\n",
        )
        .expect("empty s3 values clear to unset");
        assert_eq!(cleared_s3.remote.s3_region, None);
        assert_eq!(cleared_s3.remote.s3_endpoint, None);
        assert_eq!(cleared_s3.remote.s3_credentials_file, None);
        assert_eq!(cleared_s3.remote.s3_profile, None);
        assert_eq!(
            VaultConfig::parse(&cleared_s3.render()).expect("render cleared s3"),
            cleared_s3
        );

        for text in [
            "[remote]\nmax_attempts_per_locator = 0\n",
            "[remote]\nmax_fetch_bytes = 0\n",
            "[remote]\nmax_total_bytes = 0\n",
        ] {
            assert!(VaultConfig::parse(text).is_err(), "must reject {text:?}");
        }
        let bad = VaultConfig::parse("[remote]\nmystery = 1\n").expect_err("unknown key");
        assert!(bad.to_string().contains("unknown key"), "{bad}");
    }

    #[test]
    fn init_if_missing_is_idempotent_and_validates() {
        let dir = std::env::temp_dir().join(format!("limnium-vcfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        assert!(VaultConfig::load(&dir).expect("load missing").is_none());

        let first = VaultConfig::init_if_missing(&dir).expect("first init");
        assert_eq!(first, VaultConfig::default());
        let on_disk = std::fs::read_to_string(VaultConfig::path(&dir)).expect("vault.toml");
        assert_eq!(on_disk, first.render());

        // Edit the file; a second init must not overwrite it.
        let edited = VaultConfig {
            band_target_bytes: 8 * 1024 * 1024,
            tiers: TierPolicy {
                hot_days: 1,
                warm_days: 10,
            },
            ..VaultConfig::default()
        };
        edited.save(&dir).expect("save edited");
        let second = VaultConfig::init_if_missing(&dir).expect("second init");
        assert_eq!(second, edited);

        // A malformed file fails init rather than being silently replaced.
        std::fs::write(
            VaultConfig::path(&dir),
            "[tiers]\nhot_days = 9\nwarm_days = 2\n",
        )
        .expect("corrupt");
        assert!(VaultConfig::init_if_missing(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
