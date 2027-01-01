//! Threshold legacy and emergency-access kits (#329).
//!
//! A legacy kit composes existing primitives into one portable directory
//! for custodians and beneficiaries:
//!
//! * the deterministic recovery bundle (`limnium`, `limniumd`,
//!   `RECOVERY.md`, `recovery.json`, `restore.sh`, `restore.ps1`);
//! * an M-of-N split of the vault master key recovery shares
//!   (`shares/share-1.txt` …); and
//! * a plain-language `LEGACY.md`, `legacy.json` manifest and top-level
//!   `SHA256SUMS`.
//!
//! Reports and verification output never include share contents. The kit
//! does not auto-release on a timer: release is a deliberate human act.
//! Any M share holders can recover the vault key, so shares must be
//! distributed to separate trusted holders and not kept together.

#![allow(clippy::doc_markdown)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::civil_time::iso8601_utc;
use crate::error::{Result, VaultError};
use crate::recovery::{self, BundleOptions};
use crate::vaultkeys::{atomic_write_private, hex_encode, RecipientIdentity, VaultKeyStore};

/// Manifest schema version.
pub const LEGACY_KIT_VERSION: u32 = 1;
/// Kind marker in `legacy.json`.
pub const LEGACY_KIT_KIND: &str = "limnium.legacy.kit";
/// Manifest file name.
pub const LEGACY_MANIFEST_FILE: &str = "legacy.json";
/// Human instructions file name.
pub const LEGACY_README_FILE: &str = "LEGACY.md";
/// Top-level checksum file name.
pub const LEGACY_SUMS_FILE: &str = "SHA256SUMS";
/// Threshold share directory name.
pub const LEGACY_SHARES_DIR: &str = "shares";
/// Prefix of every threshold share line (never echoed in reports).
pub const SHARE_PREFIX: &str = "LIMNIUM-SHARE-V1:";

/// Options for [`create_legacy_kit`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LegacyOptions {
    /// Threshold M: shares required to recover.
    pub threshold: u8,
    /// Total shares N to generate.
    pub shares: u8,
    /// Directory containing `limnium` / `limniumd` for the recovery
    /// bundle (default: the current executable's directory).
    pub bin_dir: Option<PathBuf>,
    /// Write into a non-empty destination that is not a previous legacy
    /// kit. Existing unrelated files are never deleted.
    pub force: bool,
    /// Optional human label (e.g. `family-2027`).
    pub label: Option<String>,
    /// Recipient identity file used to unlock the vault master key for
    /// splitting (omitted for hardware-custody vaults).
    pub identity: Option<PathBuf>,
}

/// One file covered by the legacy manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyFile {
    /// Relative path (`LEGACY.md`, `limnium`, `shares/share-1.txt`, …).
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

/// The `legacy.json` manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyManifest {
    pub version: u32,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub threshold: u8,
    pub shares_total: u8,
    pub created_ms: u64,
    pub created_utc: String,
    pub vault_id: String,
    pub files: Vec<LegacyFile>,
    pub shares: Vec<LegacyFile>,
}

/// Result of [`create_legacy_kit`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyKitReport {
    pub version: u32,
    pub kit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub threshold: u8,
    pub shares_total: u8,
    pub created_ms: u64,
    pub created_utc: String,
    pub vault_id: String,
    pub recovery_bundle_ok: bool,
    pub files: Vec<LegacyFile>,
    pub shares: Vec<LegacyFile>,
    pub warnings: Vec<String>,
}

/// Result of [`verify_legacy_kit`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyVerification {
    pub ok: bool,
    pub kit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shares_total: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
    pub recovery_bundle_ok: bool,
    pub manifest_valid: bool,
    pub shares_valid: bool,
    pub files_checked: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub errors: Vec<String>,
}

fn sha256_file(path: &Path) -> Result<(String, u64)> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut bytes = 0_u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        bytes += read as u64;
    }
    Ok((hex_encode(hasher.finalize().as_slice()), bytes))
}

fn legacy_file(dir: &Path, rel: &str) -> Result<LegacyFile> {
    let path = dir.join(rel);
    let (sha256, bytes) = sha256_file(&path)?;
    Ok(LegacyFile {
        name: rel.to_string(),
        bytes,
        sha256,
    })
}

fn is_previous_legacy_kit(dir: &Path) -> bool {
    dir.join(LEGACY_MANIFEST_FILE).is_file()
}

fn check_destination(out: &Path, force: bool) -> Result<()> {
    if out.exists() {
        if !out.is_dir() {
            return Err(VaultError::NotADirectory(out.display().to_string()));
        }
        if fs::read_dir(out)?.next().is_some() && !force && !is_previous_legacy_kit(out) {
            return Err(VaultError::InvalidInput(format!(
                "legacy kit destination is not empty: {} (choose a new directory, refresh a \
                 previous legacy kit, or pass --force; existing unrelated files are never deleted)",
                out.display()
            )));
        }
    }
    Ok(())
}

fn validate_threshold(threshold: u8, shares: u8) -> Result<()> {
    if threshold == 0 || shares == 0 || threshold > shares {
        return Err(VaultError::InvalidInput(format!(
            "legacy: threshold must be >= 1 and <= shares (got {threshold}-of-{shares})"
        )));
    }
    Ok(())
}

fn render_legacy_markdown(
    label: Option<&str>,
    threshold: u8,
    shares_total: u8,
    created_utc: &str,
    vault_id: &str,
) -> String {
    let title = label.unwrap_or("Limnium legacy kit");
    format!(
        "# {title}\n\n\
Created: {created_utc}\n\
Vault id: `{vault_id}`\n\
Threshold: **{threshold}-of-{shares_total}**\n\n\
This kit is an emergency-access plan for an encrypted Limnium vault.\n\
It contains the recovery bundle (the `limnium` and `limniumd` binaries, a\n\
redacted recovery plan, and restore scripts) and {shares_total} threshold\n\
key shares in `shares/`. Any **{threshold}** of those shares can recover\n\
the vault master key if the original identity is lost.\n\n\
## Custodian instructions\n\n\
1. Give each share file (`shares/share-N.txt`) to a **different** trusted\n\
   holder (for example, family members, a lawyer, or a safe deposit box).\n\
   Never keep all {shares_total} shares together with the vault or send them\n\
   in one message: any {threshold} holders can unlock the vault.\n\
2. Keep this kit's recovery bundle and `LEGACY.md` with the vault backup or\n\
   in a safe place; it contains no key shares once you distribute them.\n\
3. Verify the kit periodically with `limnium legacy verify --dir <kit>`.\n\
4. Do not rely on a timer: this kit does not release automatically.\n\
   Release is a deliberate decision by the holders and the vault owner.\n\n\
## How a beneficiary recovers access\n\n\
1. Obtain the vault directory (the surviving copy or a restored backup)\n\
   and the kit's `limnium` binary. The recovery bundle's `RECOVERY.md`\n\
   explains the vault restore commands and `recovery.json` summarises the\n\
   catalog.\n\
2. Collect at least {threshold} share files from their holders and run:\n\n\
   ```sh\n\
   limnium key recover --vault <VAULT_DIR> \\\n\
     --share-file share-1.txt \\\n\
     --share-file share-2.txt \\\n\
     --out legacy-identity.json\n\
   ```\n\n\
   (add `--pq` only when the vault's recipients use the post-quantum\n\
   hybrid key-wrap profile; see the vault's documented key configuration).\n\
3. Restore with the recovered identity:\n\n\
   ```sh\n\
   limnium --vault <VAULT_DIR> --identity legacy-identity.json restore <SEQ> --to <DIR>\n\
   ```\n\n\
## Honest limits\n\n\
- **Threshold shares protect the key, not the share files.** Anyone who\n\
  collects {threshold} shares can recover the key; distribute them over\n\
  separate channels and replace the kit if a share is exposed.\n\
- **Shares require an encrypted vault.** Unencrypted vaults have no master\n\
  key to split; use `limnium recovery bundle` alone for those vaults.\n\
- **Shares are random.** `legacy.json` records file hashes and counts, not\n\
  share secrets; repeated creation with the same inputs produces different\n\
  share files.\n\
- **The kit is not a substitute for encrypted backups.** Keep at least one\n\
  offline copy of the vault and test a restore with `limnium drill`.\n"
    )
}

/// Create a threshold legacy kit in `out`.
///
/// # Errors
///
/// Returns an error for invalid threshold parameters, a missing recipient
/// identity on an encrypted vault, a non-empty destination without
/// `--force`/previous kit, a missing recovery-bundle binary, or any I/O
/// failure.
#[allow(clippy::too_many_lines)]
pub fn create_legacy_kit(
    vault_dir: &Path,
    out: &Path,
    options: &LegacyOptions,
    now_ms: u64,
) -> Result<LegacyKitReport> {
    validate_threshold(options.threshold, options.shares)?;
    check_destination(out, options.force)?;
    let bundle = recovery::write_recovery_bundle(
        vault_dir,
        out,
        &BundleOptions {
            bin_dir: options.bin_dir.clone(),
            force: true,
        },
    )?;
    let store = VaultKeyStore::new(vault_dir);
    let identity = if store.custody_state()?.is_some() {
        None
    } else {
        let path = options.identity.as_deref().ok_or_else(|| {
            VaultError::InvalidInput(
                "legacy: an identity file is required to unlock the vault master key for \
                 splitting (pass global --identity <FILE>, or omit legacy shares on an \
                 unencrypted vault)"
                    .to_string(),
            )
        })?;
        Some(RecipientIdentity::load(path)?)
    };
    let split =
        store.split_recovery_shares_with(identity.as_ref(), options.threshold, options.shares)?;
    if split.shares.len() != usize::from(options.shares) {
        return Err(VaultError::Corrupt(format!(
            "legacy: split produced {} shares, expected {}",
            split.shares.len(),
            options.shares
        )));
    }
    let shares_dir = out.join(LEGACY_SHARES_DIR);
    fs::create_dir_all(&shares_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(&shares_dir, fs::Permissions::from_mode(0o700));
    }
    let mut shares_files = Vec::with_capacity(split.shares.len());
    for (index, text) in split.shares.iter().enumerate() {
        let rel = format!("{LEGACY_SHARES_DIR}/share-{}.txt", index + 1);
        let path = out.join(&rel);
        atomic_write_private(&path, format!("{text}\n").as_bytes())?;
        shares_files.push(legacy_file(out, &rel)?);
    }
    shares_files.sort_by(|left, right| left.name.cmp(&right.name));

    let label = options
        .label
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let created_utc = iso8601_utc(now_ms);
    let readme = render_legacy_markdown(
        label.as_deref(),
        split.threshold,
        split.shares_total,
        &created_utc,
        &split.vault_id,
    );
    fs::write(out.join(LEGACY_README_FILE), readme.as_bytes())?;

    // Top-level files covered by the manifest: the bundle files + LEGACY.md.
    let mut top_names: Vec<String> = bundle
        .files
        .iter()
        .map(|file| file.name.clone())
        .filter(|name| name != LEGACY_README_FILE && name != LEGACY_SUMS_FILE)
        .collect();
    top_names.push(LEGACY_README_FILE.to_string());
    top_names.sort();
    top_names.dedup();
    let mut files = Vec::with_capacity(top_names.len());
    for name in &top_names {
        files.push(legacy_file(out, name)?);
    }
    let manifest = LegacyManifest {
        version: LEGACY_KIT_VERSION,
        kind: LEGACY_KIT_KIND.to_string(),
        label: label.clone(),
        threshold: split.threshold,
        shares_total: split.shares_total,
        created_ms: now_ms,
        created_utc: created_utc.clone(),
        vault_id: split.vault_id.clone(),
        files: files.clone(),
        shares: shares_files.clone(),
    };
    let manifest_text = format!("{}\n", serde_json::to_string_pretty(&manifest)?);
    fs::write(out.join(LEGACY_MANIFEST_FILE), manifest_text.as_bytes())?;

    // Whole-kit top-level checksums (recovery bundle verify accepts extra
    // top-level entries; share files are covered by legacy.json because
    // the bundle checksum parser only accepts top-level names).
    let legacy_json = legacy_file(out, LEGACY_MANIFEST_FILE)?;
    let mut sums_entries: BTreeMap<String, String> = BTreeMap::new();
    for file in files.iter().chain(std::iter::once(&legacy_json)) {
        sums_entries.insert(file.name.clone(), file.sha256.clone());
    }
    let mut sums = String::new();
    for (name, sha256) in &sums_entries {
        let _ = writeln!(sums, "{sha256}  {name}");
    }
    fs::write(out.join(LEGACY_SUMS_FILE), sums.as_bytes())?;

    let bundle_verification = recovery::verify_recovery_bundle(out)?;
    if !bundle_verification.ok {
        return Err(VaultError::Corrupt(format!(
            "legacy: generated recovery bundle failed verification: {:?} {:?} {:?}",
            bundle_verification.missing, bundle_verification.mismatches, bundle_verification.errors
        )));
    }
    let warnings = vec![
        "Distribute shares to separate trusted holders; the kit directory holds all shares, so \
         storing it intact defeats the threshold."
            .to_string(),
    ];
    Ok(LegacyKitReport {
        version: LEGACY_KIT_VERSION,
        kit: out.to_string_lossy().replace('\\', "/"),
        label,
        threshold: split.threshold,
        shares_total: split.shares_total,
        created_ms: now_ms,
        created_utc,
        vault_id: split.vault_id,
        recovery_bundle_ok: true,
        files,
        shares: shares_files,
        warnings,
    })
}

fn parse_sums(text: &str) -> (BTreeMap<String, String>, Vec<String>) {
    let mut entries = BTreeMap::new();
    let mut errors = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let hash = parts.next().unwrap_or_default();
        let name = parts.next().unwrap_or_default().trim_start();
        if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            errors.push(format!(
                "{LEGACY_SUMS_FILE} line {}: invalid SHA-256",
                index + 1
            ));
            continue;
        }
        if name.is_empty() || name.contains('/') || name.contains('\\') || name == ".." {
            errors.push(format!(
                "{LEGACY_SUMS_FILE} line {}: invalid file name",
                index + 1
            ));
            continue;
        }
        if entries
            .insert(name.to_string(), hash.to_ascii_lowercase())
            .is_some()
        {
            errors.push(format!("{LEGACY_SUMS_FILE}: duplicate entry for {name:?}"));
        }
    }
    (entries, errors)
}

/// Verify a legacy kit: recovery bundle integrity, manifest schema and
/// file hashes, share count/shape/permissions, and top-level checksums.
/// Never returns or prints share contents.
///
/// # Errors
///
/// Returns an error when `dir` is not a readable directory.
#[allow(clippy::too_many_lines, clippy::if_not_else)]
pub fn verify_legacy_kit(dir: &Path) -> Result<LegacyVerification> {
    if !dir.is_dir() {
        return Err(VaultError::NotADirectory(dir.display().to_string()));
    }
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    let bundle_verification = recovery::verify_recovery_bundle(dir)?;
    let recovery_bundle_ok = bundle_verification.ok;
    if !recovery_bundle_ok {
        let mut detail = Vec::new();
        detail.extend(
            bundle_verification
                .missing
                .iter()
                .map(|name| format!("missing {name}")),
        );
        detail.extend(
            bundle_verification
                .mismatches
                .iter()
                .map(|name| format!("mismatch {name}")),
        );
        detail.extend(bundle_verification.errors.iter().cloned());
        errors.push(format!("recovery bundle: {}", detail.join("; ")));
    }

    let manifest_path = dir.join(LEGACY_MANIFEST_FILE);
    let manifest = if manifest_path.is_file() {
        match fs::read_to_string(&manifest_path)
            .map_err(|error| error.to_string())
            .and_then(|text| {
                serde_json::from_str::<LegacyManifest>(&text).map_err(|error| error.to_string())
            }) {
            Ok(manifest) => Some(manifest),
            Err(error) => {
                errors.push(format!("{LEGACY_MANIFEST_FILE}: {error}"));
                None
            }
        }
    } else {
        errors.push(format!("{LEGACY_MANIFEST_FILE}: missing"));
        None
    };

    let mut manifest_valid = manifest.is_some();
    let mut shares_valid = false;
    let mut files_checked = 0_usize;
    let (mut threshold, mut shares_total, mut created_ms, mut created_utc, mut vault_id, mut label) =
        (None, None, None, None, None, None);

    if let Some(manifest) = &manifest {
        if manifest.version != LEGACY_KIT_VERSION || manifest.kind != LEGACY_KIT_KIND {
            manifest_valid = false;
            errors.push(format!(
                "legacy manifest version/kind {}/{} is not supported",
                manifest.version, manifest.kind
            ));
        }
        if manifest.threshold == 0
            || manifest.threshold > manifest.shares_total
            || manifest.shares_total == 0
        {
            manifest_valid = false;
            errors.push(format!(
                "legacy manifest threshold {} is invalid for {} shares",
                manifest.threshold, manifest.shares_total
            ));
        }
        threshold = Some(manifest.threshold);
        shares_total = Some(manifest.shares_total);
        created_ms = Some(manifest.created_ms);
        created_utc = Some(manifest.created_utc.clone());
        vault_id = Some(manifest.vault_id.clone());
        label.clone_from(&manifest.label);

        for file in &manifest.files {
            files_checked += 1;
            if file.name.contains('/') || file.name.contains('\\') || file.name == ".." {
                manifest_valid = false;
                errors.push(format!("legacy manifest: unsafe file name {:?}", file.name));
                continue;
            }
            let path = dir.join(&file.name);
            match sha256_file(&path) {
                Ok((actual, bytes)) => {
                    if bytes != file.bytes || actual != file.sha256 {
                        manifest_valid = false;
                        errors.push(format!(
                            "legacy manifest: hash/size mismatch for {:?}",
                            file.name
                        ));
                    }
                }
                Err(error) => {
                    manifest_valid = false;
                    errors.push(format!("legacy manifest: {}: {error}", file.name));
                }
            }
        }

        // Top-level SHA256SUMS must cover every manifest file + legacy.json.
        let sums_path = dir.join(LEGACY_SUMS_FILE);
        if !sums_path.is_file() {
            manifest_valid = false;
            errors.push(format!("{LEGACY_SUMS_FILE}: missing"));
        } else {
            match fs::read_to_string(&sums_path) {
                Ok(text) => {
                    let (entries, mut parse_errors) = parse_sums(&text);
                    if !parse_errors.is_empty() {
                        manifest_valid = false;
                        errors.append(&mut parse_errors);
                    }
                    for name in manifest
                        .files
                        .iter()
                        .map(|file| file.name.clone())
                        .chain(std::iter::once(LEGACY_MANIFEST_FILE.to_string()))
                    {
                        if !entries.contains_key(&name) {
                            manifest_valid = false;
                            errors.push(format!("{LEGACY_SUMS_FILE}: missing entry for {name:?}"));
                        }
                    }
                    for (name, expected) in &entries {
                        let path = dir.join(name);
                        match sha256_file(&path) {
                            Ok((actual, _)) if actual == *expected => {}
                            Ok(_) => {
                                manifest_valid = false;
                                errors.push(format!(
                                    "{LEGACY_SUMS_FILE}: hash mismatch for {name:?}"
                                ));
                            }
                            Err(error) => {
                                manifest_valid = false;
                                errors.push(format!("{LEGACY_SUMS_FILE}: {name}: {error}"));
                            }
                        }
                    }
                }
                Err(error) => {
                    manifest_valid = false;
                    errors.push(format!("{LEGACY_SUMS_FILE}: {error}"));
                }
            }
        }

        shares_valid = manifest.shares.len() == usize::from(manifest.shares_total);
        if !shares_valid {
            errors.push(format!(
                "legacy manifest lists {} share(s), expected {}",
                manifest.shares.len(),
                manifest.shares_total
            ));
        }
        for file in &manifest.shares {
            files_checked += 1;
            let expected_prefix = format!("{LEGACY_SHARES_DIR}/share-");
            let has_txt_extension = Path::new(&file.name)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("txt"));
            if !file.name.starts_with(&expected_prefix) || !has_txt_extension {
                shares_valid = false;
                errors.push(format!(
                    "legacy manifest: unexpected share path {:?}",
                    file.name
                ));
                continue;
            }
            let path = dir.join(&file.name);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                match fs::metadata(&path) {
                    Ok(metadata) => {
                        let mode = metadata.permissions().mode() & 0o777;
                        if mode != 0o600 {
                            shares_valid = false;
                            errors.push(format!(
                                "share file {} has mode {mode:o}, expected 600",
                                file.name
                            ));
                        }
                    }
                    Err(error) => {
                        shares_valid = false;
                        errors.push(format!("share file {}: {error}", file.name));
                    }
                }
            }
            match sha256_file(&path) {
                Ok((actual, bytes)) => {
                    if bytes != file.bytes || actual != file.sha256 {
                        shares_valid = false;
                        errors.push(format!("share file {} hash/size mismatch", file.name));
                    }
                    match fs::read_to_string(&path) {
                        Ok(text) => {
                            let trimmed = text.trim();
                            if trimmed.is_empty() || !trimmed.starts_with(SHARE_PREFIX) {
                                shares_valid = false;
                                errors.push(format!(
                                    "share file {} does not contain a threshold share",
                                    file.name
                                ));
                            }
                        }
                        Err(error) => {
                            shares_valid = false;
                            errors.push(format!("share file {}: {error}", file.name));
                        }
                    }
                }
                Err(error) => {
                    shares_valid = false;
                    errors.push(format!("share file {}: {error}", file.name));
                }
            }
        }
    }
    warnings.push(
        "Keep shares with separate holders; a copy of this kit with all shares intact defeats \
         the threshold."
            .to_string(),
    );
    errors.sort();
    errors.dedup();
    let ok = errors.is_empty()
        && recovery_bundle_ok
        && manifest_valid
        && shares_valid
        && manifest.is_some();
    Ok(LegacyVerification {
        ok,
        kit: dir.to_string_lossy().replace('\\', "/"),
        label,
        threshold,
        shares_total,
        created_ms,
        created_utc,
        vault_id,
        recovery_bundle_ok,
        manifest_valid,
        shares_valid,
        files_checked,
        warnings,
        errors,
    })
}
