//! iOS/iPadOS device backup ingestion (#94): inspect a Finder/iTunes-style
//! local backup directory (`Info.plist`, `Manifest.plist`, hashed `xx/…`
//! file tree) and snapshot it into a Limnium vault.
//!
//! XML plist metadata is parsed with a small pure-Rust reader (no
//! C dependencies, no subprocesses). Binary `bplist00` plists are
//! reported as unsupported for display metadata, while the whole backup
//! tree is still snapshotted. Encrypted backups are imported as opaque
//! trees — no fake decryption: content-level metadata requires an
//! unencrypted backup.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::snapshot_verify::{verify_snapshot_from_source, RestoreVerification, VerifyMode};
use crate::vault::{SnapshotEntry, SnapshotOptions, Vault};

/// Default snapshot tag recorded for an iOS/iPadOS backup import.
pub const DEFAULT_IOS_BACKUP_TAG: &str = "ios-backup";
/// Default deterministic sample seed for import validation.
const DEFAULT_VERIFY_SEED: u64 = 42;

/// Parsed Finder/iTunes-style local iOS backup metadata and tree stats.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IosBackupInfo {
    pub path: String,
    pub device_name: Option<String>,
    pub display_name: Option<String>,
    pub product_type: Option<String>,
    pub product_version: Option<String>,
    pub build_version: Option<String>,
    /// Device UDID / unique identifier.
    pub unique_identifier: Option<String>,
    pub serial_number: Option<String>,
    /// `IsEncrypted` from `Manifest.plist` (fallback `Info.plist`).
    pub is_encrypted: Option<bool>,
    /// `xml`, `binary`, `missing`, or `invalid`.
    pub info_plist_format: String,
    pub manifest_plist_format: String,
    /// `Manifest.db` (SQLite file index) is present. Never parsed here.
    pub manifest_db_present: bool,
    /// Files under the two-hex-character hashed tree (`xx/<hash>`).
    pub hashed_files: u64,
    pub hashed_bytes: u64,
    pub total_files: u64,
    pub total_bytes: u64,
    /// Deterministic metadata notes (binary plist, encrypted content).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Knobs for one iOS/iPadOS backup import.
#[derive(Clone, Debug)]
pub struct IosImportOptions {
    /// Snapshot tag (default `ios-backup`).
    pub tag: String,
    pub snapshot: SnapshotOptions,
    /// Restore validation after the snapshot (default: deterministic
    /// sample restore + byte comparison).
    pub verify: VerifyMode,
    pub seed: u64,
    /// Parent directory for the verification scratch restore (default:
    /// the system temp directory; must be outside the vault).
    pub scratch_parent: Option<PathBuf>,
}

impl Default for IosImportOptions {
    fn default() -> Self {
        Self {
            tag: DEFAULT_IOS_BACKUP_TAG.to_string(),
            snapshot: SnapshotOptions::default(),
            verify: VerifyMode::Sample(crate::snapshot_verify::DEFAULT_VERIFY_SAMPLE),
            seed: DEFAULT_VERIFY_SEED,
            scratch_parent: None,
        }
    }
}

/// What one iOS/iPadOS backup import did.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IosImportReport {
    pub source: String,
    pub tag: String,
    pub snapshot: SnapshotEntry,
    pub info: IosBackupInfo,
    pub verification: RestoreVerification,
    /// True when the requested restore validation ran and passed.
    pub verified: bool,
}

// ---------------------------------------------------------------------------
// Minimal XML plist reader
// ---------------------------------------------------------------------------

mod plist {
    use std::collections::BTreeMap;

    #[derive(Clone, Debug, PartialEq)]
    pub(super) enum Value {
        String(String),
        Bool(bool),
        Integer(i64),
        Real(f64),
        Date(String),
        Data(usize),
        Array(Vec<Value>),
        Dict(BTreeMap<String, Value>),
    }

    impl Value {
        pub(super) fn as_str(&self) -> Option<&str> {
            match self {
                Self::String(text) => Some(text),
                _ => None,
            }
        }

        pub(super) fn as_bool(&self) -> Option<bool> {
            match self {
                Self::Bool(value) => Some(*value),
                _ => None,
            }
        }
    }

    /// Parse an XML property list (`<plist version="1.0">…</plist>`).
    pub(super) fn parse(text: &str) -> Result<Value, String> {
        let mut parser = Parser { text, pos: 0 };
        parser.skip_misc();
        let open = parser.open_tag()?;
        if open.name != "plist" {
            return Err(format!("expected <plist>, found <{}>", open.name));
        }
        if open.self_closing {
            return Err("empty <plist/>".to_string());
        }
        let value = parser.parse_value()?;
        parser.skip_misc();
        let close = parser.close_tag()?;
        if close != "plist" {
            return Err(format!("expected </plist>, found </{close}>"));
        }
        Ok(value)
    }

    struct OpenTag {
        name: String,
        self_closing: bool,
    }

    struct Parser<'a> {
        text: &'a str,
        pos: usize,
    }

    impl<'a> Parser<'a> {
        fn rest(&self) -> &'a str {
            &self.text[self.pos..]
        }

        fn skip_ws(&mut self) {
            while let Some(ch) = self.rest().chars().next() {
                if ch.is_ascii_whitespace() {
                    self.pos += ch.len_utf8();
                } else {
                    break;
                }
            }
        }

        fn skip_misc(&mut self) {
            loop {
                self.skip_ws();
                if self.rest().starts_with("<?") {
                    if let Some(end) = self.rest().find("?>") {
                        self.pos += end + 2;
                        continue;
                    }
                    self.pos = self.text.len();
                    return;
                }
                if self.rest().starts_with("<!--") {
                    if let Some(end) = self.rest().find("-->") {
                        self.pos += end + 3;
                        continue;
                    }
                    self.pos = self.text.len();
                    return;
                }
                if self.rest().starts_with("<!") {
                    let bytes = self.rest().as_bytes();
                    let mut i = 2;
                    let mut bracket = 0i32;
                    while i < bytes.len() {
                        match bytes[i] {
                            b'[' => bracket += 1,
                            b']' => bracket -= 1,
                            b'>' if bracket <= 0 => {
                                i += 1;
                                break;
                            }
                            _ => {}
                        }
                        i += 1;
                    }
                    self.pos += i;
                    continue;
                }
                break;
            }
        }

        fn open_tag(&mut self) -> Result<OpenTag, String> {
            self.skip_misc();
            if !self.rest().starts_with('<') {
                return Err("expected `<`".to_string());
            }
            let Some(end) = self.rest().find('>') else {
                return Err("unterminated tag".to_string());
            };
            let inner = self.rest().get(1..end).unwrap_or("");
            self.pos += end + 1;
            let trimmed = inner.trim_end();
            let (body, self_closing) = match trimmed.strip_suffix('/') {
                Some(stripped) => (stripped.trim_end(), true),
                None => (trimmed, false),
            };
            let name = body
                .split(|ch: char| ch.is_ascii_whitespace())
                .next()
                .unwrap_or("")
                .to_string();
            if name.is_empty() {
                return Err("empty tag name".to_string());
            }
            Ok(OpenTag { name, self_closing })
        }

        fn close_tag(&mut self) -> Result<String, String> {
            self.skip_misc();
            if !self.rest().starts_with("</") {
                return Err("expected closing tag".to_string());
            }
            let Some(end) = self.rest().find('>') else {
                return Err("unterminated closing tag".to_string());
            };
            let name = self.rest().get(2..end).unwrap_or("").trim().to_string();
            self.pos += end + 1;
            Ok(name)
        }

        fn read_text_until(&mut self, tag: &str) -> Result<String, String> {
            let closing = format!("</{tag}>");
            let Some(index) = self.rest().find(&closing) else {
                return Err(format!("unterminated <{tag}>"));
            };
            let raw = &self.rest()[..index];
            self.pos += index + closing.len();
            Ok(decode_entities(raw))
        }

        fn parse_value(&mut self) -> Result<Value, String> {
            let open = self.open_tag()?;
            match open.name.as_str() {
                "dict" => self.parse_dict(open.self_closing),
                "array" => self.parse_array(open.self_closing),
                "string" => self.parse_text_value(&open, "string", Value::String),
                "date" => self.parse_text_value(&open, "date", Value::Date),
                "integer" => {
                    if open.self_closing {
                        Ok(Value::Integer(0))
                    } else {
                        let text = self.read_text_until("integer")?;
                        Ok(Value::Integer(text.trim().parse::<i64>().unwrap_or(0)))
                    }
                }
                "real" => {
                    if open.self_closing {
                        Ok(Value::Real(0.0))
                    } else {
                        let text = self.read_text_until("real")?;
                        Ok(Value::Real(text.trim().parse::<f64>().unwrap_or(0.0)))
                    }
                }
                "data" => {
                    if open.self_closing {
                        Ok(Value::Data(0))
                    } else {
                        let text = self.read_text_until("data")?;
                        Ok(Value::Data(text.trim().len()))
                    }
                }
                "true" => {
                    if !open.self_closing {
                        let _ = self.read_text_until("true")?;
                    }
                    Ok(Value::Bool(true))
                }
                "false" => {
                    if !open.self_closing {
                        let _ = self.read_text_until("false")?;
                    }
                    Ok(Value::Bool(false))
                }
                other => Err(format!("unsupported plist element <{other}>")),
            }
        }

        fn parse_text_value(
            &mut self,
            open: &OpenTag,
            tag: &str,
            wrap: fn(String) -> Value,
        ) -> Result<Value, String> {
            if open.self_closing {
                Ok(wrap(String::new()))
            } else {
                Ok(wrap(self.read_text_until(tag)?))
            }
        }

        fn parse_dict(&mut self, self_closing: bool) -> Result<Value, String> {
            let mut map = BTreeMap::new();
            if self_closing {
                return Ok(Value::Dict(map));
            }
            loop {
                self.skip_misc();
                if self.rest().starts_with("</") {
                    let name = self.close_tag()?;
                    if name != "dict" {
                        return Err(format!("expected </dict>, found </{name}>"));
                    }
                    return Ok(Value::Dict(map));
                }
                let open = self.open_tag()?;
                if open.name != "key" {
                    return Err(format!("expected <key>, found <{}>", open.name));
                }
                let key = if open.self_closing {
                    String::new()
                } else {
                    self.read_text_until("key")?
                };
                let value = self.parse_value()?;
                map.insert(key, value);
            }
        }

        fn parse_array(&mut self, self_closing: bool) -> Result<Value, String> {
            let mut items = Vec::new();
            if self_closing {
                return Ok(Value::Array(items));
            }
            loop {
                self.skip_misc();
                if self.rest().starts_with("</") {
                    let name = self.close_tag()?;
                    if name != "array" {
                        return Err(format!("expected </array>, found </{name}>"));
                    }
                    return Ok(Value::Array(items));
                }
                items.push(self.parse_value()?);
            }
        }
    }

    fn decode_entities(raw: &str) -> String {
        if !raw.contains('&') {
            return raw.to_string();
        }
        let mut out = String::with_capacity(raw.len());
        let mut rest = raw;
        while let Some(index) = rest.find('&') {
            out.push_str(&rest[..index]);
            let after = &rest[index..];
            let Some(end) = after.find(';') else {
                out.push_str(after);
                return out;
            };
            let entity = &after[1..end];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                text if text.starts_with("#x") || text.starts_with("#X") => {
                    u32::from_str_radix(&text[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                text if text.starts_with('#') => {
                    text[1..].parse::<u32>().ok().and_then(char::from_u32)
                }
                _ => None,
            };
            match decoded {
                Some(ch) => out.push(ch),
                None => out.push_str(&after[..=end]),
            }
            rest = &after[end + 1..];
        }
        out.push_str(rest);
        out
    }
}

#[derive(Clone, Debug)]
struct PlistFile {
    format: &'static str,
    dict: Option<BTreeMap<String, plist::Value>>,
    note: Option<String>,
}

fn read_plist(path: &Path, label: &str) -> PlistFile {
    let Ok(bytes) = fs::read(path) else {
        return PlistFile {
            format: "missing",
            dict: None,
            note: Some(format!("{label}: missing")),
        };
    };
    if bytes.starts_with(b"bplist") {
        return PlistFile {
            format: "binary",
            dict: None,
            note: Some(format!(
                "binary plist unsupported for display metadata: {label}"
            )),
        };
    }
    let text = String::from_utf8_lossy(&bytes);
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if !trimmed.starts_with('<') {
        return PlistFile {
            format: "invalid",
            dict: None,
            note: Some(format!("{label}: unsupported plist encoding")),
        };
    }
    match plist::parse(trimmed) {
        Ok(plist::Value::Dict(map)) => PlistFile {
            format: "xml",
            dict: Some(map),
            note: None,
        },
        Ok(_) => PlistFile {
            format: "xml",
            dict: None,
            note: Some(format!("{label}: plist root is not a dictionary")),
        },
        Err(error) => PlistFile {
            format: "invalid",
            dict: None,
            note: Some(format!("{label}: invalid XML plist: {error}")),
        },
    }
}

fn dict_str(dict: Option<&BTreeMap<String, plist::Value>>, keys: &[&str]) -> Option<String> {
    let dict = dict?;
    for key in keys {
        if let Some(value) = dict.get(*key).and_then(plist::Value::as_str) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn dict_bool(dict: Option<&BTreeMap<String, plist::Value>>, key: &str) -> Option<bool> {
    dict?.get(key).and_then(plist::Value::as_bool)
}

fn is_hashed_path(relative: &Path) -> bool {
    let mut components = relative.components();
    let Some(Component::Normal(first)) = components.next() else {
        return false;
    };
    let Some(Component::Normal(_)) = components.next() else {
        return false;
    };
    if components.next().is_some() {
        return false;
    }
    let name = first.to_string_lossy();
    name.len() == 2 && name.bytes().all(|byte| byte.is_ascii_hexdigit())
}

struct TreeStats {
    hashed_files: u64,
    hashed_bytes: u64,
    total_files: u64,
    total_bytes: u64,
}

fn scan_backup_tree(root: &Path) -> Result<TreeStats> {
    let mut stats = TreeStats {
        hashed_files: 0,
        hashed_bytes: 0,
        total_files: 0,
        total_bytes: 0,
    };
    let mut stack = vec![root.to_path_buf()];
    while let Some(directory) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&directory)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let file_type = entry.file_type()?;
            let path = entry.path();
            if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file() {
                let len = entry.metadata()?.len();
                stats.total_files += 1;
                stats.total_bytes = stats.total_bytes.saturating_add(len);
                let relative = path.strip_prefix(root).unwrap_or(&path);
                if is_hashed_path(relative) {
                    stats.hashed_files += 1;
                    stats.hashed_bytes = stats.hashed_bytes.saturating_add(len);
                }
            }
        }
    }
    Ok(stats)
}

/// Inspect a Finder/iTunes-style local iOS/iPadOS backup directory.
///
/// Requires a directory with `Info.plist` and `Manifest.plist`. Binary
/// plists yield metadata warnings instead of failing; the hashed file
/// tree is counted in all cases.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] when `path` is not a directory
/// or lacks the two plist files, and I/O errors while scanning the tree.
pub fn inspect_ios_backup(path: &Path) -> Result<IosBackupInfo> {
    let metadata = fs::metadata(path).map_err(|error| {
        VaultError::InvalidInput(format!(
            "not an iOS backup directory: {} ({error})",
            path.display()
        ))
    })?;
    if !metadata.is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "not an iOS backup directory: {} (not a directory)",
            path.display()
        )));
    }
    let info_path = path.join("Info.plist");
    let manifest_path = path.join("Manifest.plist");
    let mut missing = Vec::new();
    if !info_path.is_file() {
        missing.push("Info.plist");
    }
    if !manifest_path.is_file() {
        missing.push("Manifest.plist");
    }
    if !missing.is_empty() {
        return Err(VaultError::InvalidInput(format!(
            "not an iOS backup directory: {} (missing {})",
            path.display(),
            missing.join(", ")
        )));
    }
    let PlistFile {
        format: info_format,
        dict: info_dict,
        note: info_note,
    } = read_plist(&info_path, "Info.plist");
    let PlistFile {
        format: manifest_format,
        dict: manifest_dict,
        note: manifest_note,
    } = read_plist(&manifest_path, "Manifest.plist");
    let stats = scan_backup_tree(path)?;

    let mut warnings: Vec<String> = info_note.into_iter().chain(manifest_note).collect();
    let is_encrypted = dict_bool(manifest_dict.as_ref(), "IsEncrypted")
        .or_else(|| dict_bool(info_dict.as_ref(), "IsEncrypted"));
    if is_encrypted == Some(true) {
        warnings.push(
            "encrypted backup: content-level metadata requires an unencrypted backup; the opaque backup tree is still imported as-is"
                .to_string(),
        );
    }
    Ok(IosBackupInfo {
        path: path.to_string_lossy().to_string(),
        device_name: dict_str(info_dict.as_ref(), &["Device Name"]),
        display_name: dict_str(info_dict.as_ref(), &["Display Name"]),
        product_type: dict_str(info_dict.as_ref(), &["Product Type"]),
        product_version: dict_str(info_dict.as_ref(), &["Product Version"]),
        build_version: dict_str(info_dict.as_ref(), &["Build Version"]),
        unique_identifier: dict_str(
            info_dict.as_ref(),
            &["Unique Identifier", "Target Identifier"],
        )
        .or_else(|| dict_str(manifest_dict.as_ref(), &["Target Identifier"])),
        serial_number: dict_str(info_dict.as_ref(), &["Serial Number"]),
        is_encrypted,
        info_plist_format: info_format.to_string(),
        manifest_plist_format: manifest_format.to_string(),
        manifest_db_present: path.join("Manifest.db").is_file(),
        hashed_files: stats.hashed_files,
        hashed_bytes: stats.hashed_bytes,
        total_files: stats.total_files,
        total_bytes: stats.total_bytes,
        warnings,
    })
}

/// Snapshot an iOS/iPadOS backup directory into the vault (tag default
/// `ios-backup`), then validate the imported content by restoring the
/// snapshot (sample or full) into a scratch directory and comparing the
/// restored bytes with the source backup tree.
///
/// Incrementality comes from the existing snapshot engine: unchanged
/// files are carried forward and new content deduplicates against the
/// whole vault. Encrypted backups are imported as opaque trees; their
/// metadata warnings are reported in [`IosImportReport::info`].
///
/// # Errors
///
/// Propagates inspection, snapshot, scratch, and restore errors.
pub fn import_ios_backup(
    vault: &mut Vault,
    source: &Path,
    opts: &IosImportOptions,
) -> Result<IosImportReport> {
    let info = inspect_ios_backup(source)?;
    let snapshot = vault.snapshot(source, &opts.tag, &opts.snapshot)?;
    let verification = verify_snapshot_from_source(
        vault,
        snapshot.seq,
        source,
        opts.verify,
        opts.seed,
        opts.scratch_parent.as_deref(),
    )?;
    let verified = verification.verified;
    Ok(IosImportReport {
        source: source.to_string_lossy().to_string(),
        tag: opts.tag.clone(),
        snapshot,
        info,
        verification,
        verified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_plist_parses_scalars_and_entities() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Device Name</key>
    <string>Alice &amp; Bob&#39;s iPhone</string>
    <key>IsEncrypted</key>
    <false/>
    <key>Count</key>
    <integer>42</integer>
    <key>Nested</key>
    <dict>
        <key>Inner</key>
        <array>
            <string>one</string>
            <true/>
        </array>
    </dict>
    <key>Blob</key>
    <data>AAAA</data>
    <key>Empty</key>
    <string/>
</dict>
</plist>"#;
        let value = plist::parse(xml).expect("parse");
        let plist::Value::Dict(dict) = value else {
            panic!("expected dict");
        };
        assert_eq!(
            dict.get("Device Name").and_then(plist::Value::as_str),
            Some("Alice & Bob's iPhone")
        );
        assert_eq!(
            dict.get("IsEncrypted").and_then(plist::Value::as_bool),
            Some(false)
        );
        assert!(matches!(dict.get("Count"), Some(plist::Value::Integer(42))));
        assert!(matches!(dict.get("Empty"), Some(plist::Value::String(s)) if s.is_empty()));
        assert!(matches!(dict.get("Blob"), Some(plist::Value::Data(4))));
        let Some(plist::Value::Dict(nested)) = dict.get("Nested") else {
            panic!("nested dict");
        };
        assert!(
            matches!(nested.get("Inner"), Some(plist::Value::Array(items)) if items.len() == 2)
        );
    }

    #[test]
    fn xml_plist_rejects_malformed_input() {
        assert!(plist::parse("<dict><key>A</key>").is_err());
        assert!(plist::parse("<notplist/>").is_err());
        assert!(plist::parse("<plist><dict><key>K</key><weird/></dict></plist>").is_err());
    }

    #[test]
    fn hashed_path_detection() {
        assert!(is_hashed_path(Path::new("0a/0a1b2c3d4e5f")));
        assert!(is_hashed_path(Path::new("FF/abcdef")));
        assert!(!is_hashed_path(Path::new("Info.plist")));
        assert!(!is_hashed_path(Path::new("abc/deadbeef")));
        assert!(!is_hashed_path(Path::new("0a/nested/deadbeef")));
        assert!(!is_hashed_path(Path::new("0a")));
    }

    #[test]
    fn binary_plist_is_reported_not_parsed() {
        let dir = std::env::temp_dir().join(format!(
            "limnium-ios-plist-test-{}-{}",
            std::process::id(),
            crate::vault::now_ms()
        ));
        fs::create_dir_all(&dir).expect("temp");
        fs::write(dir.join("Info.plist"), b"bplist00\x00\x01").expect("info");
        fs::write(
            dir.join("Manifest.plist"),
            b"<plist version=\"1.0\"><dict></dict></plist>",
        )
        .expect("manifest");
        let info = inspect_ios_backup(&dir).expect("inspect");
        assert_eq!(info.info_plist_format, "binary");
        assert_eq!(info.manifest_plist_format, "xml");
        assert_eq!(info.device_name, None);
        assert!(info
            .warnings
            .iter()
            .any(|w| w.contains("binary plist unsupported for display metadata: Info.plist")));
        let _ = fs::remove_dir_all(&dir);
    }
}
