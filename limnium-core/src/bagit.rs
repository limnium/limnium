//! BagIt 1.0 / RO-Crate 1.1 preservation packages (#327).
//!
//! A BagIt bag is the interchange format archives, libraries, research
//! data repositories, courts, and compliance teams already know how to
//! ingest (RFC 8493). [`export_bagit`] restores a snapshot into a
//! deterministic bag:
//!
//! ```text
//! <bag>/
//!   bagit.txt
//!   bag-info.txt
//!   manifest-sha256.txt
//!   tagmanifest-sha256.txt
//!   limnium-snapshot.json   (snapshot root, seq, timestamps, symlinks)
//!   ro-crate-metadata.json  (optional, with `--rocrate`)
//!   data/...                (the snapshot tree)
//! ```
//!
//! Regular payload files are hashed (SHA-256) into `manifest-sha256.txt`;
//! `Payload-Oxum`, `Bagging-Date` and all tag files are deterministic
//! (no wall-clock time — the date comes from the snapshot), so the same
//! snapshot and options produce a byte-identical bag. Symlinks are
//! materialized under `data/` and recorded in `limnium-snapshot.json`
//! (with their targets) instead of being followed. [`verify_bagit`]
//! validates the structure, manifest and tag-manifest hashes,
//! Payload-Oxum, missing/extra payload files, symlink metadata, and the
//! RO-Crate JSON when present.

#![allow(clippy::doc_markdown)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::civil_time::{civil_from_ms, iso8601_utc};
use crate::error::{Result, VaultError};
use crate::restore::{FidelityMode, RestoreOptions};
use crate::vault::Vault;
use crate::vaultkeys::hex_encode;

/// BagIt specification version emitted.
pub const BAGIT_VERSION: &str = "1.0";
/// Payload manifest file name.
pub const PAYLOAD_MANIFEST_FILE: &str = "manifest-sha256.txt";
/// Tag manifest file name.
pub const TAG_MANIFEST_FILE: &str = "tagmanifest-sha256.txt";
/// Tag file carrying Limnium snapshot and symlink metadata.
pub const SNAPSHOT_TAG_FILE: &str = "limnium-snapshot.json";
/// Optional RO-Crate metadata file.
pub const ROCRATE_FILE: &str = "ro-crate-metadata.json";
/// Report schema version.
pub const BAGIT_REPORT_VERSION: u32 = 1;

/// Options for [`export_bagit`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BagitOptions {
    /// Also write a RO-Crate 1.1 `ro-crate-metadata.json` tag file.
    pub rocrate: bool,
    /// `Source-Organization` bag-info value (default `Limnium`).
    pub source_organization: Option<String>,
    /// Contact: `Name <email>` becomes `Contact-Name` + `Contact-Email`;
    /// a plain string becomes `Contact-Name`.
    pub contact: Option<String>,
    /// `External-Description` bag-info value (default: snapshot summary).
    pub description: Option<String>,
}

/// Result of [`export_bagit`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BagitReport {
    pub version: u32,
    /// Bag directory.
    pub bag: String,
    pub bagit_version: String,
    /// Snapshot sequence number exported.
    pub snapshot: u64,
    /// Snapshot manifest root (hex).
    pub manifest_root: String,
    /// Snapshot creation time (unix ms, also the `Bagging-Date` origin).
    pub created_ms: u64,
    pub bagging_date: String,
    pub payload_files: usize,
    pub payload_bytes: u64,
    pub symlinks: usize,
    pub tag_files: usize,
    pub rocrate: bool,
    /// `External-Identifier` written into `bag-info.txt`.
    pub external_identifier: String,
    /// SHA-256 of `manifest-sha256.txt`.
    pub manifest_sha256: String,
    /// SHA-256 of `tagmanifest-sha256.txt`.
    pub tagmanifest_sha256: String,
}

/// Result of [`verify_bagit`]. Tamper and structural problems are
/// reported in `errors` with `ok: false`; the function itself returns
/// an error only when `dir` is not a readable directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BagitVerification {
    pub ok: bool,
    pub bag: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bagit_version: Option<String>,
    pub payload_files: usize,
    pub payload_bytes: u64,
    pub tag_files: usize,
    pub rocrate: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_root: Option<String>,
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SnapshotTag {
    version: u32,
    snapshot: SnapshotInfo,
    #[serde(default)]
    symlinks: Vec<SymlinkRecord>,
    #[serde(default)]
    skipped_by_restore: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SnapshotInfo {
    seq: u64,
    root: String,
    created_ms: u64,
    created_utc: String,
    tag: String,
    source: String,
    logical_bytes: u64,
    regular_files: u64,
    signed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SymlinkRecord {
    /// Snapshot-relative payload path (no `data/` prefix).
    path: String,
    target: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PayloadKind {
    File { sha256: String, bytes: u64 },
    Symlink { target: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PayloadItem {
    rel: String,
    kind: PayloadKind,
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(hasher.finalize().as_slice())
}

fn sha256_file(path: &Path) -> Result<(String, u64)> {
    let mut file = File::open(path)?;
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

fn sanitize_tag_value(value: &str) -> String {
    value.replace(['\r', '\n'], " ").trim().to_string()
}

fn encode_manifest_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for character in path.chars() {
        match character {
            '%' => out.push_str("%25"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            other => out.push(other),
        }
    }
    out
}

fn decode_manifest_path(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(index) = rest.find('%') {
        out.push_str(&rest[..index]);
        let after = &rest[index + 1..];
        if let Some(tail) = after.strip_prefix("25") {
            out.push('%');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("0A") {
            out.push('\n');
            rest = tail;
        } else {
            rest = after.strip_prefix("0D")?;
            out.push('\r');
        }
    }
    out.push_str(rest);
    if out.contains('\0') {
        return None;
    }
    Some(out)
}

fn walk_payload(
    root: &Path,
    dir: &Path,
    prefix: &str,
    items: &mut BTreeMap<String, PayloadItem>,
) -> Result<()> {
    let mut entries = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let rel = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        let file_type = entry.file_type()?;
        let kind = if file_type.is_symlink() {
            let target = fs::read_link(entry.path())?;
            Some(PayloadKind::Symlink {
                target: target.to_string_lossy().into_owned(),
            })
        } else if file_type.is_dir() {
            walk_payload(root, &entry.path(), &rel, items)?;
            None
        } else if file_type.is_file() {
            let (sha256, bytes) = sha256_file(&entry.path())?;
            Some(PayloadKind::File { sha256, bytes })
        } else {
            return Err(VaultError::InvalidInput(format!(
                "bagit: unsupported special file in payload: {}",
                entry.path().display()
            )));
        };
        if let Some(kind) = kind {
            if items
                .insert(
                    rel.clone(),
                    PayloadItem {
                        rel: rel.clone(),
                        kind,
                    },
                )
                .is_some()
            {
                return Err(VaultError::InvalidInput(format!(
                    "bagit: duplicate payload path {rel}"
                )));
            }
        }
    }
    let _ = root;
    Ok(())
}

fn parse_contact(contact: &str) -> (Option<String>, Option<String>) {
    let trimmed = sanitize_tag_value(contact);
    if trimmed.is_empty() {
        return (None, None);
    }
    if let (Some(open), Some(close)) = (trimmed.find('<'), trimmed.rfind('>')) {
        if close > open {
            let name = trimmed[..open].trim();
            let email = trimmed[open + 1..close].trim();
            let name = (!name.is_empty()).then(|| name.to_string());
            let email = (!email.is_empty()).then(|| email.to_string());
            return (name, email);
        }
    }
    (Some(trimmed), None)
}

fn build_bag_info(
    snapshot: &SnapshotInfo,
    options: &BagitOptions,
    payload_files: usize,
    payload_bytes: u64,
    external_identifier: &str,
) -> String {
    let civil = civil_from_ms(snapshot.created_ms);
    let bagging_date = format!("{:04}-{:02}-{:02}", civil.year, civil.month, civil.day);
    let source_organization = options
        .source_organization
        .as_deref()
        .map(sanitize_tag_value)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "Limnium".to_string());
    let description = options
        .description
        .as_deref()
        .map(sanitize_tag_value)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| {
            format!(
                "Limnium snapshot #{} ({} files, {} bytes, root {})",
                snapshot.seq, payload_files, payload_bytes, snapshot.root
            )
        });
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Bag-Software-Agent: Limnium {}",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(out, "Source-Organization: {source_organization}");
    if let Some(contact) = &options.contact {
        let (name, email) = parse_contact(contact);
        if let Some(name) = name {
            let _ = writeln!(out, "Contact-Name: {name}");
        }
        if let Some(email) = email {
            let _ = writeln!(out, "Contact-Email: {email}");
        }
    }
    let _ = writeln!(out, "External-Description: {description}");
    let _ = writeln!(out, "Bagging-Date: {bagging_date}");
    let _ = writeln!(out, "External-Identifier: {external_identifier}");
    let _ = writeln!(out, "Payload-Oxum: {payload_bytes}.{payload_files}");
    let _ = writeln!(out, "Limnium-Snapshot-Seq: {}", snapshot.seq);
    let _ = writeln!(out, "Limnium-Manifest-Root: {}", snapshot.root);
    out
}

fn build_rocrate(
    snapshot: &SnapshotInfo,
    options: &BagitOptions,
    items: &BTreeMap<String, PayloadItem>,
    external_identifier: &str,
) -> serde_json::Value {
    let source_organization = options
        .source_organization
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("Limnium");
    let description = options
        .description
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map_or_else(
            || format!("Limnium snapshot #{} of {}", snapshot.seq, snapshot.source),
            str::to_string,
        );
    let mut has_part = Vec::new();
    let mut graph = vec![
        serde_json::json!({
            "@id": ROCRATE_FILE,
            "@type": "CreativeWork",
            "conformsTo": { "@id": "https://w3id.org/ro/crate/1.1" },
            "about": { "@id": "./" }
        }),
        serde_json::json!({
            "@id": "./",
            "@type": "Dataset",
            "name": format!("Limnium snapshot #{}", snapshot.seq),
            "description": description,
            "datePublished": snapshot.created_utc,
            "identifier": external_identifier,
            "publisher": { "@id": "#publisher" },
            "hasPart": [] // filled below
        }),
        serde_json::json!({
            "@id": "#publisher",
            "@type": "Organization",
            "name": source_organization
        }),
    ];
    for item in items.values() {
        if let PayloadKind::File { sha256, bytes } = &item.kind {
            let id = format!("data/{}", item.rel);
            has_part.push(serde_json::json!({ "@id": id }));
            let name = item.rel.rsplit('/').next().unwrap_or(&item.rel);
            graph.push(serde_json::json!({
                "@id": id,
                "@type": "File",
                "name": name,
                "contentSize": bytes,
                "sha256": sha256
            }));
        }
    }
    if let Some(serde_json::Value::Object(dataset)) = graph.get_mut(1) {
        dataset.insert("hasPart".to_string(), serde_json::Value::Array(has_part));
    }
    serde_json::json!({
        "@context": "https://w3id.org/ro/crate/1.1/context",
        "@graph": graph
    })
}

fn check_export_destination(to: &Path) -> Result<()> {
    if to.exists() {
        if !to.is_dir() {
            return Err(VaultError::NotADirectory(to.display().to_string()));
        }
        if fs::read_dir(to)?.next().is_some() {
            return Err(VaultError::InvalidInput(format!(
                "bagit destination is not empty: {} (choose a new or empty directory)",
                to.display()
            )));
        }
    }
    Ok(())
}

/// Export snapshot `seq` from `vault` as a verified BagIt 1.0 bag.
///
/// The destination must be new or an empty directory; nothing outside
/// it is written, and the vault is only read. For encrypted vaults the
/// caller unlocks the vault first (CLI `--identity` does this).
#[allow(clippy::too_many_lines)]
pub fn export_bagit(
    vault: &mut Vault,
    seq: u64,
    to: &Path,
    options: &BagitOptions,
) -> Result<BagitReport> {
    let entry = vault
        .snapshots()
        .iter()
        .find(|entry| entry.seq == seq)
        .cloned()
        .ok_or(VaultError::SnapshotNotFound(seq))?;
    check_export_destination(to)?;
    if !to.exists() {
        fs::create_dir_all(to)?;
    }
    let data_dir = to.join("data");
    fs::create_dir_all(&data_dir)?;
    let restore = vault.restore_with(
        seq,
        None,
        &data_dir,
        &RestoreOptions {
            overwrite: false,
            fidelity: FidelityMode::Off,
        },
    )?;

    let mut items = BTreeMap::new();
    walk_payload(&data_dir, &data_dir, "", &mut items)?;
    let mut payload_files = 0_usize;
    let mut payload_bytes = 0_u64;
    let mut symlinks = Vec::new();
    let mut manifest = String::new();
    for item in items.values() {
        match &item.kind {
            PayloadKind::File { sha256, bytes } => {
                payload_files += 1;
                payload_bytes += bytes;
                let _ = writeln!(
                    manifest,
                    "{sha256}  {}",
                    encode_manifest_path(&format!("data/{}", item.rel))
                );
            }
            PayloadKind::Symlink { target } => {
                symlinks.push(SymlinkRecord {
                    path: item.rel.clone(),
                    target: target.clone(),
                });
            }
        }
    }
    let snapshot = SnapshotInfo {
        seq: entry.seq,
        root: entry.root.clone(),
        created_ms: entry.created_ms,
        created_utc: iso8601_utc(entry.created_ms),
        tag: entry.tag.clone(),
        source: entry.source.clone(),
        logical_bytes: entry.logical_bytes,
        regular_files: entry.regular_files,
        signed: entry.signature.is_some(),
    };
    let external_identifier = format!("urn:limnium:snapshot:{}:{}", entry.seq, entry.root);
    let civil = civil_from_ms(entry.created_ms);
    let bagging_date = format!("{:04}-{:02}-{:02}", civil.year, civil.month, civil.day);
    let bagit_txt = format!("BagIt-Version: {BAGIT_VERSION}\nTag-File-Character-Encoding: UTF-8\n");
    let bag_info = build_bag_info(
        &snapshot,
        options,
        payload_files,
        payload_bytes,
        &external_identifier,
    );
    let snapshot_tag = SnapshotTag {
        version: 1,
        snapshot,
        symlinks,
        skipped_by_restore: restore.skipped.clone(),
    };
    let snapshot_tag_text = format!("{}\n", serde_json::to_string_pretty(&snapshot_tag)?);
    let rocrate_text = if options.rocrate {
        let value = build_rocrate(
            &snapshot_tag.snapshot,
            options,
            &items,
            &external_identifier,
        );
        Some(serde_json::to_string_pretty(&value).map(|mut text| {
            text.push('\n');
            text
        })?)
    } else {
        None
    };

    fs::write(to.join("bagit.txt"), bagit_txt.as_bytes())?;
    fs::write(to.join("bag-info.txt"), bag_info.as_bytes())?;
    fs::write(to.join(PAYLOAD_MANIFEST_FILE), manifest.as_bytes())?;
    fs::write(to.join(SNAPSHOT_TAG_FILE), snapshot_tag_text.as_bytes())?;
    if let Some(text) = &rocrate_text {
        fs::write(to.join(ROCRATE_FILE), text.as_bytes())?;
    }

    let mut tag_files: Vec<(&str, String)> = vec![
        ("bag-info.txt", sha256_bytes(bag_info.as_bytes())),
        ("bagit.txt", sha256_bytes(bagit_txt.as_bytes())),
        (
            SNAPSHOT_TAG_FILE,
            sha256_bytes(snapshot_tag_text.as_bytes()),
        ),
        (PAYLOAD_MANIFEST_FILE, sha256_bytes(manifest.as_bytes())),
    ];
    if let Some(text) = &rocrate_text {
        tag_files.push((ROCRATE_FILE, sha256_bytes(text.as_bytes())));
    }
    tag_files.sort_by(|left, right| left.0.cmp(right.0));
    let mut tagmanifest = String::new();
    for (name, digest) in &tag_files {
        let _ = writeln!(tagmanifest, "{digest}  {name}");
    }
    fs::write(to.join(TAG_MANIFEST_FILE), tagmanifest.as_bytes())?;

    Ok(BagitReport {
        version: BAGIT_REPORT_VERSION,
        bag: to.to_string_lossy().replace('\\', "/"),
        bagit_version: BAGIT_VERSION.to_string(),
        snapshot: entry.seq,
        manifest_root: entry.root,
        created_ms: entry.created_ms,
        bagging_date,
        payload_files,
        payload_bytes,
        symlinks: snapshot_tag.symlinks.len(),
        tag_files: tag_files.len(),
        rocrate: options.rocrate,
        external_identifier,
        manifest_sha256: sha256_bytes(manifest.as_bytes()),
        tagmanifest_sha256: sha256_bytes(tagmanifest.as_bytes()),
    })
}

struct ManifestLine {
    checksum: String,
    path: String,
}

fn parse_manifest_text(text: &str) -> (Vec<ManifestLine>, Vec<String>) {
    let mut lines = Vec::new();
    let mut errors = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line_number = index + 1;
        if raw.is_empty() {
            continue;
        }
        let mut parts = raw.splitn(2, char::is_whitespace);
        let checksum = parts.next().unwrap_or_default();
        let rest = parts.next().unwrap_or_default();
        let encoded_path = rest.trim_start_matches(char::is_whitespace);
        if checksum.len() != 64 || !checksum.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            errors.push(format!(
                "manifest line {line_number}: invalid SHA-256 checksum"
            ));
            continue;
        }
        if encoded_path.is_empty() {
            errors.push(format!("manifest line {line_number}: missing file path"));
            continue;
        }
        let Some(path) = decode_manifest_path(encoded_path) else {
            errors.push(format!(
                "manifest line {line_number}: invalid percent-encoding in path"
            ));
            continue;
        };
        lines.push(ManifestLine {
            checksum: checksum.to_ascii_lowercase(),
            path,
        });
    }
    (lines, errors)
}

fn validate_payload_path(path: &str) -> Option<PathBuf> {
    let rest = path.strip_prefix("data/")?;
    if rest.is_empty() {
        return None;
    }
    let mut out = PathBuf::new();
    for component in rest.split('/') {
        if component.is_empty() || component == "." || component == ".." || component.contains('\\')
        {
            return None;
        }
        out.push(component);
    }
    Some(out)
}

fn validate_tag_path(path: &str) -> Option<PathBuf> {
    if path.is_empty() || path.starts_with("data/") || path.contains('/') || path.contains('\\') {
        return None;
    }
    if path == "." || path == ".." {
        return None;
    }
    Some(PathBuf::from(path))
}

fn parse_bag_info(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(':') {
            map.insert(key.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    map
}

/// Verify a BagIt bag directory produced by [`export_bagit`] (or a
/// compatible BagIt 1.0 bag with SHA-256 manifests): structure,
/// manifest and tag-manifest hashes, Payload-Oxum, missing/extra
/// payload files, symlinks, and RO-Crate metadata when present.
#[allow(clippy::too_many_lines, clippy::if_not_else)]
pub fn verify_bagit(dir: &Path) -> Result<BagitVerification> {
    if !dir.is_dir() {
        return Err(VaultError::NotADirectory(dir.display().to_string()));
    }
    let mut errors: Vec<String> = Vec::new();
    let bagit_path = dir.join("bagit.txt");
    let mut bagit_version = None;
    match fs::read_to_string(&bagit_path) {
        Ok(text) => {
            let info = parse_bag_info(&text);
            let version = info.get("bagit-version").cloned();
            let encoding = info.get("tag-file-character-encoding").cloned();
            if version.as_deref() != Some(BAGIT_VERSION) {
                errors.push(format!(
                    "bagit.txt: BagIt-Version must be {BAGIT_VERSION} (got {})",
                    version.as_deref().unwrap_or("missing")
                ));
            }
            if encoding
                .as_deref()
                .is_none_or(|value| !value.eq_ignore_ascii_case("UTF-8"))
            {
                errors.push(format!(
                    "bagit.txt: Tag-File-Character-Encoding must be UTF-8 (got {})",
                    encoding.as_deref().unwrap_or("missing")
                ));
            }
            bagit_version = version;
        }
        Err(error) => errors.push(format!("bagit.txt: {error}")),
    }

    let bag_info = fs::read_to_string(dir.join("bag-info.txt"))
        .map(|text| parse_bag_info(&text))
        .unwrap_or_default();

    // Manifest + payload verification.
    let mut manifest_entries: BTreeMap<String, String> = BTreeMap::new();
    match fs::read_to_string(dir.join(PAYLOAD_MANIFEST_FILE)) {
        Ok(text) => {
            let (lines, mut parse_errors) = parse_manifest_text(&text);
            errors.append(&mut parse_errors);
            for line in lines {
                if validate_payload_path(&line.path).is_none() {
                    errors.push(format!(
                        "manifest: unsafe or non-payload path {:?}",
                        line.path
                    ));
                    continue;
                }
                if manifest_entries
                    .insert(line.path.clone(), line.checksum)
                    .is_some()
                {
                    errors.push(format!("manifest: duplicate path {:?}", line.path));
                }
            }
        }
        Err(error) => errors.push(format!("{PAYLOAD_MANIFEST_FILE}: {error}")),
    }

    let data_dir = dir.join("data");
    let mut items = BTreeMap::new();
    if data_dir.is_dir() {
        if let Err(error) = walk_payload(&data_dir, &data_dir, "", &mut items) {
            errors.push(format!("payload: {error}"));
        }
    } else {
        errors.push("data/: missing payload directory".to_string());
    }

    let mut payload_files = 0_usize;
    let mut payload_bytes = 0_u64;
    let mut actual_files: BTreeMap<String, (String, u64)> = BTreeMap::new();
    let mut actual_symlinks: BTreeMap<String, String> = BTreeMap::new();
    for item in items.values() {
        match &item.kind {
            PayloadKind::File { sha256, bytes } => {
                payload_files += 1;
                payload_bytes += bytes;
                actual_files.insert(format!("data/{}", item.rel), (sha256.clone(), *bytes));
            }
            PayloadKind::Symlink { target } => {
                actual_symlinks.insert(item.rel.clone(), target.clone());
            }
        }
    }
    for (path, expected) in &manifest_entries {
        match actual_files.get(path) {
            None => errors.push(format!("manifest lists missing payload file {path:?}")),
            Some((actual, _)) if actual != expected => {
                errors.push(format!("sha256 mismatch for {path:?}"));
            }
            Some(_) => {}
        }
    }
    for path in actual_files.keys() {
        if !manifest_entries.contains_key(path) {
            errors.push(format!("payload file not listed in manifest: {path:?}"));
        }
    }

    // Payload-Oxum check (when present, and always for our bags).
    if let Some(oxum) = bag_info.get("payload-oxum") {
        let parsed = oxum.split_once('.').and_then(|(bytes, files)| {
            Some((bytes.parse::<u64>().ok()?, files.parse::<u64>().ok()?))
        });
        match parsed {
            Some((bytes, files)) if bytes == payload_bytes && files == payload_files as u64 => {}
            Some(_) | None => errors.push(format!(
                "Payload-Oxum mismatch: bag-info says {oxum:?}, payload has {payload_bytes}.{payload_files}"
            )),
        }
    } else {
        errors.push("bag-info.txt: missing Payload-Oxum".to_string());
    }

    // Litmus for our snapshot tag file: symlinks and snapshot identity.
    let snapshot_tag_path = dir.join(SNAPSHOT_TAG_FILE);
    let mut snapshot = None;
    let mut manifest_root = None;
    if snapshot_tag_path.is_file() {
        match fs::read_to_string(&snapshot_tag_path)
            .map_err(|error| error.to_string())
            .and_then(|text| {
                serde_json::from_str::<SnapshotTag>(&text).map_err(|error| error.to_string())
            }) {
            Ok(tag) => {
                snapshot = Some(tag.snapshot.seq);
                manifest_root = Some(tag.snapshot.root.clone());
                let mut declared: BTreeMap<String, String> = BTreeMap::new();
                for link in tag.symlinks {
                    declared.insert(link.path, link.target);
                }
                for (path, target) in &declared {
                    match actual_symlinks.get(path) {
                        None => {
                            errors.push(format!("declared symlink missing from payload: {path:?}"));
                        }
                        Some(actual) if actual != target => {
                            errors.push(format!("symlink target mismatch for {path:?}"));
                        }
                        Some(_) => {}
                    }
                }
                for path in actual_symlinks.keys() {
                    if !declared.contains_key(path) {
                        errors.push(format!(
                            "payload symlink not recorded in {SNAPSHOT_TAG_FILE}: {path:?}"
                        ));
                    }
                }
            }
            Err(error) => errors.push(format!("{SNAPSHOT_TAG_FILE}: {error}")),
        }
    } else if !actual_symlinks.is_empty() {
        errors.push(format!(
            "payload contains symlinks but {SNAPSHOT_TAG_FILE} is missing"
        ));
    }

    // Tag manifest verification.
    let mut tag_files_count = 0_usize;
    let tagmanifest_path = dir.join(TAG_MANIFEST_FILE);
    if !tagmanifest_path.is_file() {
        errors.push(format!("{TAG_MANIFEST_FILE}: missing"));
    } else {
        let mut tag_digests: BTreeMap<String, String> = BTreeMap::new();
        match fs::read_to_string(&tagmanifest_path) {
            Ok(text) => {
                let (lines, mut parse_errors) = parse_manifest_text(&text);
                errors.append(&mut parse_errors);
                for line in lines {
                    if validate_tag_path(&line.path).is_none() {
                        errors.push(format!("tagmanifest: unsafe tag path {:?}", line.path));
                        continue;
                    }
                    if tag_digests
                        .insert(line.path.clone(), line.checksum)
                        .is_some()
                    {
                        errors.push(format!("tagmanifest: duplicate tag file {:?}", line.path));
                    }
                }
            }
            Err(error) => errors.push(format!("{TAG_MANIFEST_FILE}: {error}")),
        }
        let mut actual_tag_files = BTreeSet::new();
        match fs::read_dir(dir) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name == TAG_MANIFEST_FILE || name == "data" {
                        continue;
                    }
                    let path = entry.path();
                    if path.is_dir() {
                        errors.push(format!("unexpected directory at bag root: {name:?}"));
                        continue;
                    }
                    actual_tag_files.insert(name);
                }
            }
            Err(error) => errors.push(format!("bag directory: {error}")),
        }
        for (name, expected) in &tag_digests {
            if actual_tag_files.contains(name) {
                match fs::read(dir.join(name)) {
                    Ok(bytes) => {
                        if sha256_bytes(&bytes) != *expected {
                            errors.push(format!("sha256 mismatch for tag file {name:?}"));
                        }
                    }
                    Err(error) => errors.push(format!("tag file {name:?}: {error}")),
                }
            } else {
                errors.push(format!("tagmanifest lists missing tag file {name:?}"));
            }
        }
        for name in &actual_tag_files {
            if !tag_digests.contains_key(name) {
                errors.push(format!("tag file not listed in tagmanifest: {name:?}"));
            }
        }
        tag_files_count = actual_tag_files.len();
    }

    // Optional RO-Crate metadata sanity check.
    let rocrate_path = dir.join(ROCRATE_FILE);
    let rocrate = rocrate_path.is_file();
    if rocrate {
        match fs::read_to_string(&rocrate_path)
            .map_err(|error| error.to_string())
            .and_then(|text| {
                serde_json::from_str::<serde_json::Value>(&text).map_err(|error| error.to_string())
            }) {
            Ok(value) => {
                let context_ok = value
                    .get("@context")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|context| {
                        context.contains("ro/crate") || context.contains("ro-crate")
                    });
                let dataset_ok = value
                    .get("@graph")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|graph| {
                        graph.iter().any(|node| {
                            node.get("@id").and_then(serde_json::Value::as_str) == Some("./")
                                && node.get("@type").and_then(serde_json::Value::as_str)
                                    == Some("Dataset")
                        })
                    });
                if !context_ok || !dataset_ok {
                    errors.push(
                        "ro-crate-metadata.json: missing RO-Crate context or root Dataset"
                            .to_string(),
                    );
                }
                if let Some(graph) = value.get("@graph").and_then(serde_json::Value::as_array) {
                    for node in graph {
                        let Some(id) = node.get("@id").and_then(serde_json::Value::as_str) else {
                            continue;
                        };
                        if !id.starts_with("data/") {
                            continue;
                        }
                        let Some(declared_sha) =
                            node.get("sha256").and_then(serde_json::Value::as_str)
                        else {
                            continue;
                        };
                        match actual_files.get(id) {
                            Some((actual_sha, bytes)) => {
                                if declared_sha != actual_sha {
                                    errors.push(format!(
                                        "ro-crate-metadata.json: sha256 mismatch for {id:?}"
                                    ));
                                }
                                if let Some(size) =
                                    node.get("contentSize").and_then(serde_json::Value::as_u64)
                                {
                                    if size != *bytes {
                                        errors.push(format!(
                                            "ro-crate-metadata.json: contentSize mismatch for {id:?}"
                                        ));
                                    }
                                }
                            }
                            None => errors.push(format!(
                                "ro-crate-metadata.json: file entity {id:?} is not in the payload"
                            )),
                        }
                    }
                }
            }
            Err(error) => errors.push(format!("{ROCRATE_FILE}: {error}")),
        }
    }

    errors.sort();
    errors.dedup();
    Ok(BagitVerification {
        ok: errors.is_empty(),
        bag: dir.to_string_lossy().replace('\\', "/"),
        bagit_version,
        payload_files,
        payload_bytes,
        tag_files: tag_files_count,
        rocrate,
        snapshot,
        manifest_root,
        errors,
    })
}
