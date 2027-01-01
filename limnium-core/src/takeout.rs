//! Google Takeout photo-export repair and import (#326).
//!
//! Consumer Takeout exports are awkward to own: the same photo bytes
//! appear in `Photos from YYYY` year folders and again in album
//! folders, capture dates are not in the file mtime, and the real
//! metadata (capture time, title, description, geo, favourited flag,
//! album membership) lives in sidecar JSON files next to the media
//! (`<file>.json` or `<file>.supplemental-metadata.json`).
//!
//! [`import_takeout`] reads an extracted Takeout directory without
//! modifying it and writes a clean staging library:
//!
//! * media files are content-hashed (SHA-256) and exact duplicates
//!   across year and album folders are collapsed to one canonical copy
//!   in the staging tree — deterministic, and only exact duplicates are
//!   auto-resolved (Trust law); near-duplicates are not touched;
//! * capture timestamps from sidecars become the staged files' mtimes
//!   (unless disabled), and title, description, geo, favourited flag,
//!   album membership, all source paths, and sidecar paths are kept in
//!   `.limnium-takeout-report.json`;
//! * the input is read-only: symlinks, special files, and OS metadata
//!   (`__MACOSX`, `._*`, `.DS_Store`) are skipped and reported, never
//!   followed;
//! * the report has no wall-clock fields: the same source and options
//!   produce the same report and staged tree.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, VaultError};
use crate::vaultkeys::hex_encode;

/// Report file written at the root of the staged library.
pub const TAKEOUT_REPORT_FILE: &str = ".limnium-takeout-report.json";
/// Report schema version.
pub const TAKEOUT_REPORT_VERSION: u32 = 1;

/// Options for [`import_takeout`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TakeoutOptions {
    /// Set staged file mtimes from Takeout sidecar capture timestamps
    /// (default `true`). When disabled, the copied files keep their
    /// source mtime.
    pub recover_timestamps: bool,
    /// Allow writing into a non-empty destination that is not a
    /// previous Takeout import. Existing unrelated files are left in
    /// place (never deleted).
    pub force: bool,
}

impl Default for TakeoutOptions {
    fn default() -> Self {
        Self {
            recover_timestamps: true,
            force: false,
        }
    }
}

/// One clean staged media file (the canonical copy of one content hash).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TakeoutEntry {
    /// Output-relative path in the staged library.
    pub path: String,
    /// SHA-256 hex of the file bytes.
    pub sha256: String,
    pub bytes: u64,
    /// Capture time recovered from a Takeout sidecar (unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latitude: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub longitude: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub altitude: Option<f64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub favorited: bool,
    /// Album names this content belonged to in any source copy, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub albums: Vec<String>,
    /// Every source-relative path carrying these bytes, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    /// Source-relative sidecar paths found for any copy, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sidecars: Vec<String>,
}

/// One exact-duplicate group collapsed to its canonical copy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeoutDuplicateGroup {
    pub sha256: String,
    pub bytes: u64,
    /// Canonical staged path kept.
    pub canonical: String,
    /// Other source-relative paths whose bytes are identical, sorted.
    pub duplicates: Vec<String>,
}

/// One album reconstructed from album folders.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeoutAlbum {
    pub name: String,
    /// Number of distinct canonical files in the album.
    pub files: usize,
    /// Canonical staged paths in the album, sorted.
    pub members: Vec<String>,
}

/// An input entry that was not staged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeoutSkipped {
    pub path: String,
    pub reason: String,
}

/// Result of [`import_takeout`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TakeoutReport {
    pub version: u32,
    /// The Google Photos root that was scanned.
    pub root: String,
    /// The destination directory.
    pub destination: String,
    /// Media files found in the source (including duplicate copies).
    pub media_files: usize,
    /// JSON sidecar/metadata files found in the source.
    pub sidecar_files: usize,
    /// Media files written to the staged library.
    pub copied_files: usize,
    /// Bytes written to the staged library.
    pub copied_bytes: u64,
    /// Duplicate copies omitted from the staged library.
    pub duplicate_files: usize,
    /// Bytes of the omitted duplicate copies.
    pub duplicate_bytes: u64,
    /// Staged files whose mtime came from a sidecar capture timestamp.
    pub timestamps_recovered: usize,
    pub albums: Vec<TakeoutAlbum>,
    pub duplicates: Vec<TakeoutDuplicateGroup>,
    pub entries: Vec<TakeoutEntry>,
    pub skipped: Vec<TakeoutSkipped>,
    pub warnings: Vec<String>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug)]
struct DiscoveredFile {
    rel: String,
    abs: PathBuf,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct SidecarMeta {
    captured_ms: Option<u64>,
    title: Option<String>,
    description: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    altitude: Option<f64>,
    favorited: bool,
}

/// Resolve the Google Photos root inside an extracted Takeout directory.
fn resolve_root(source: &Path) -> Result<PathBuf> {
    if !source.is_dir() {
        return Err(VaultError::NotADirectory(source.display().to_string()));
    }
    for candidate in [
        source.join("Takeout").join("Google Photos"),
        source.join("Google Photos"),
    ] {
        if candidate.is_dir() {
            return Ok(candidate);
        }
    }
    if source.join("Takeout").is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "takeout: no `Google Photos` folder under {} (point --source at the \
             extracted Takeout directory or the Google Photos folder)",
            source.display()
        )));
    }
    Ok(source.to_path_buf())
}

fn is_system_metadata(name: &str) -> bool {
    name == "__MACOSX" || name == ".DS_Store" || name.starts_with("._")
}

fn is_sidecar_name(name: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
}

fn walk_source(
    dir: &Path,
    rel_prefix: &str,
    media: &mut Vec<DiscoveredFile>,
    sidecars: &mut BTreeMap<String, PathBuf>,
    skipped: &mut Vec<TakeoutSkipped>,
) -> Result<()> {
    let mut entries = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if is_system_metadata(&name) {
            continue;
        }
        let rel = if rel_prefix.is_empty() {
            name.to_string()
        } else {
            format!("{rel_prefix}/{name}")
        };
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            walk_source(&entry.path(), &rel, media, sidecars, skipped)?;
        } else if file_type.is_symlink() {
            skipped.push(TakeoutSkipped {
                path: rel,
                reason: "symlink".to_string(),
            });
        } else if file_type.is_file() {
            if name == "archive_browser.html" {
                skipped.push(TakeoutSkipped {
                    path: rel,
                    reason: "takeout_ui".to_string(),
                });
            } else if is_sidecar_name(&name) {
                sidecars.insert(rel, entry.path());
            } else {
                media.push(DiscoveredFile {
                    rel,
                    abs: entry.path(),
                });
            }
        } else {
            skipped.push(TakeoutSkipped {
                path: rel,
                reason: "special".to_string(),
            });
        }
    }
    Ok(())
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

fn string_field(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Option<String> {
    let value = obj.get(key)?.as_str()?.trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

fn finite_number(value: Option<&serde_json::Value>) -> Option<f64> {
    let number = value?.as_f64()?;
    number.is_finite().then_some(number)
}

fn timestamp_ms(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Option<u64> {
    let raw = obj.get(key)?.get("timestamp")?;
    let seconds = match raw {
        serde_json::Value::Number(number) => number.as_u64()?,
        serde_json::Value::String(text) => text.trim().parse::<u64>().ok()?,
        _ => return None,
    };
    if seconds == 0 {
        return None;
    }
    seconds.checked_mul(1000)
}

fn geo_from(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<(Option<f64>, Option<f64>, Option<f64>)> {
    let geo = obj.get(key)?.as_object()?;
    let latitude = finite_number(geo.get("latitude"));
    let longitude = finite_number(geo.get("longitude"));
    let altitude = finite_number(geo.get("altitude"));
    // Takeout uses 0/0 for unknown locations; do not record a null island.
    if latitude == Some(0.0) && longitude == Some(0.0) {
        return None;
    }
    if latitude.is_none() && longitude.is_none() && altitude.is_none() {
        return None;
    }
    Some((latitude, longitude, altitude))
}

fn parse_sidecar_bytes(bytes: &[u8]) -> std::result::Result<SidecarMeta, String> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|error| format!("malformed JSON: {error}"))?;
    let Some(obj) = value.as_object() else {
        return Err("sidecar is not a JSON object".to_string());
    };
    let captured_ms =
        timestamp_ms(obj, "photoTakenTime").or_else(|| timestamp_ms(obj, "creationTime"));
    let (latitude, longitude, altitude) = geo_from(obj, "geoData")
        .or_else(|| geo_from(obj, "geoDataExif"))
        .unwrap_or((None, None, None));
    Ok(SidecarMeta {
        captured_ms,
        title: string_field(obj, "title"),
        description: string_field(obj, "description"),
        latitude,
        longitude,
        altitude,
        favorited: obj
            .get("favorited")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
    })
}

fn canonical_rank(rel: &str) -> (u8, usize, String) {
    let in_year_folder = rel
        .split('/')
        .any(|segment| segment.starts_with("Photos from "));
    let depth = rel.matches('/').count();
    (u8::from(!in_year_folder), depth, rel.to_string())
}

fn album_of(rel: &str) -> Option<String> {
    let (first, rest) = rel.split_once('/')?;
    if first.starts_with("Photos from ") || rest.is_empty() {
        None
    } else {
        Some(first.to_string())
    }
}

fn validate_relative(rel: &str) -> Result<PathBuf> {
    let path = Path::new(rel);
    if rel.is_empty()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(VaultError::InvalidInput(format!(
            "takeout: unsafe relative path `{rel}`"
        )));
    }
    Ok(path.to_path_buf())
}

fn absolute_lexical(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
    };
    let mut out = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn check_destination(destination: &Path, options: TakeoutOptions) -> Result<()> {
    if !destination.exists() {
        return Ok(());
    }
    if !destination.is_dir() {
        return Err(VaultError::NotADirectory(destination.display().to_string()));
    }
    let non_empty = fs::read_dir(destination)?.next().is_some();
    if non_empty && !options.force && !destination.join(TAKEOUT_REPORT_FILE).is_file() {
        return Err(VaultError::InvalidInput(format!(
            "takeout destination is not empty: {} (choose an empty directory, or \
             pass --force to write into it; existing files are never deleted)",
            destination.display()
        )));
    }
    Ok(())
}

fn copy_verified(
    source: &Path,
    destination: &Path,
    expected_sha256: &str,
    expected_bytes: u64,
    mtime: SystemTime,
) -> Result<()> {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    if destination
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.file_type().is_symlink())
    {
        return Err(VaultError::InvalidInput(format!(
            "takeout: refusing to overwrite symlink at {}",
            destination.display()
        )));
    }
    let mut reader = File::open(source)?;
    let mut writer = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(destination)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut bytes = 0_u64;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        writer.write_all(&buffer[..read])?;
        bytes += read as u64;
    }
    writer.flush()?;
    let actual = hex_encode(hasher.finalize().as_slice());
    if bytes != expected_bytes || actual != expected_sha256 {
        return Err(VaultError::Corrupt(format!(
            "takeout: source changed while copying {} (expected {expected_bytes} bytes, \
             sha256 {expected_sha256}; copied {bytes} bytes, sha256 {actual})",
            source.display()
        )));
    }
    writer.set_times(fs::FileTimes::new().set_modified(mtime))?;
    Ok(())
}

struct HashedMedia {
    rel: String,
    abs: PathBuf,
    sha256: String,
    bytes: u64,
    sidecars: Vec<String>,
}

/// Repair an extracted Google Takeout photo export into `destination`.
///
/// The source directory is never modified. The destination must be new
/// or empty, a previous Takeout import report's directory, or (with
/// `options.force`) any existing directory; existing files are never
/// deleted.
#[allow(clippy::too_many_lines)]
pub fn import_takeout(
    source: &Path,
    destination: &Path,
    options: &TakeoutOptions,
) -> Result<TakeoutReport> {
    let root = resolve_root(source)?;
    let root_abs = absolute_lexical(&root);
    let dest_abs = absolute_lexical(destination);
    if dest_abs == root_abs || dest_abs.starts_with(&root_abs) {
        return Err(VaultError::InvalidInput(
            "takeout: destination must be outside the Takeout source directory".to_string(),
        ));
    }

    let mut media = Vec::new();
    let mut sidecar_map = BTreeMap::new();
    let mut skipped = Vec::new();
    walk_source(&root, "", &mut media, &mut sidecar_map, &mut skipped)?;
    media.sort_by(|left, right| left.rel.cmp(&right.rel));

    // Match sidecars to media first, then parse only the matched ones.
    let mut matched_sidecars: BTreeSet<String> = BTreeSet::new();
    let mut media_sidecars: Vec<Vec<String>> = Vec::with_capacity(media.len());
    for item in &media {
        let mut found = Vec::new();
        for candidate in [
            format!("{}.json", item.rel),
            format!("{}.supplemental-metadata.json", item.rel),
        ] {
            if sidecar_map.contains_key(&candidate) {
                matched_sidecars.insert(candidate.clone());
                found.push(candidate);
            }
        }
        media_sidecars.push(found);
    }

    let mut warnings = Vec::new();
    let mut parsed_sidecars: BTreeMap<String, SidecarMeta> = BTreeMap::new();
    for rel in &matched_sidecars {
        let bytes = fs::read(&sidecar_map[rel])?;
        match parse_sidecar_bytes(&bytes) {
            Ok(meta) => {
                parsed_sidecars.insert(rel.clone(), meta);
            }
            Err(error) => warnings.push(format!("malformed sidecar {rel}: {error}")),
        }
    }

    let mut hashed: Vec<HashedMedia> = Vec::with_capacity(media.len());
    for (item, sidecars) in media.iter().zip(media_sidecars) {
        let (sha256, bytes) = sha256_file(&item.abs)?;
        hashed.push(HashedMedia {
            rel: item.rel.clone(),
            abs: item.abs.clone(),
            sha256,
            bytes,
            sidecars,
        });
    }

    // Unmatched JSON files: album/folder metadata is expected; others are reported.
    for rel in sidecar_map.keys() {
        if matched_sidecars.contains(rel) {
            continue;
        }
        let basename = rel.rsplit('/').next().unwrap_or(rel);
        let reason = if basename == "metadata.json" {
            "takeout_metadata"
        } else {
            "orphan_sidecar"
        };
        skipped.push(TakeoutSkipped {
            path: rel.clone(),
            reason: reason.to_string(),
        });
    }

    // Group by content hash (exact duplicates only).
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (index, item) in hashed.iter().enumerate() {
        groups.entry(item.sha256.clone()).or_default().push(index);
    }

    let mut entries = Vec::with_capacity(groups.len());
    let mut duplicates = Vec::new();
    let mut album_members: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut copied_files = 0_usize;
    let mut copied_bytes = 0_u64;
    let mut duplicate_files = 0_usize;
    let mut duplicate_bytes = 0_u64;
    let mut timestamps_recovered = 0_usize;
    let mut copy_plan: Vec<(String, PathBuf, String, u64, Option<u64>)> =
        Vec::with_capacity(groups.len());

    for (sha256, mut members) in groups {
        members.sort_by(|left, right| {
            canonical_rank(&hashed[*left].rel).cmp(&canonical_rank(&hashed[*right].rel))
        });
        let canonical_index = members[0];
        let canonical = &hashed[canonical_index];
        let mut sources: Vec<String> = members
            .iter()
            .map(|index| hashed[*index].rel.clone())
            .collect();
        sources.sort();
        let mut sidecars: BTreeSet<String> = BTreeSet::new();
        let mut albums: BTreeSet<String> = BTreeSet::new();
        let mut chosen_meta: Option<(String, SidecarMeta)> = None;
        let mut conflict = false;
        for index in &members {
            let member = &hashed[*index];
            for sidecar in &member.sidecars {
                sidecars.insert(sidecar.clone());
                let Some(meta) = parsed_sidecars.get(sidecar) else {
                    continue;
                };
                match &chosen_meta {
                    None => chosen_meta = Some((sidecar.clone(), meta.clone())),
                    Some((_, current)) if current != meta => conflict = true,
                    Some(_) => {}
                }
            }
            if let Some(album) = album_of(&member.rel) {
                albums.insert(album);
            }
        }
        if conflict {
            let chosen = chosen_meta
                .as_ref()
                .map_or_else(String::new, |(rel, _)| rel.clone());
            warnings.push(format!(
                "conflicting sidecar metadata for {}; using {chosen}",
                canonical.rel
            ));
        }
        let meta = chosen_meta.map(|(_, meta)| meta).unwrap_or_default();
        for album in &albums {
            album_members
                .entry(album.clone())
                .or_default()
                .insert(canonical.rel.clone());
        }
        let mut group_duplicates: Vec<String> = members
            .iter()
            .filter(|index| **index != canonical_index)
            .map(|index| hashed[*index].rel.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        group_duplicates.sort();
        if !group_duplicates.is_empty() {
            duplicate_files += group_duplicates.len();
            duplicate_bytes += canonical.bytes * group_duplicates.len() as u64;
            duplicates.push(TakeoutDuplicateGroup {
                sha256: sha256.clone(),
                bytes: canonical.bytes,
                canonical: canonical.rel.clone(),
                duplicates: group_duplicates,
            });
        }
        let entry = TakeoutEntry {
            path: canonical.rel.clone(),
            sha256: sha256.clone(),
            bytes: canonical.bytes,
            captured_ms: meta.captured_ms,
            title: meta.title,
            description: meta.description,
            latitude: meta.latitude,
            longitude: meta.longitude,
            altitude: meta.altitude,
            favorited: meta.favorited,
            albums: albums.into_iter().collect(),
            sources,
            sidecars: sidecars.into_iter().collect(),
        };
        if options.recover_timestamps && entry.captured_ms.is_some() {
            timestamps_recovered += 1;
        }
        copied_files += 1;
        copied_bytes += entry.bytes;
        copy_plan.push((
            entry.path.clone(),
            canonical.abs.clone(),
            entry.sha256.clone(),
            entry.bytes,
            entry.captured_ms,
        ));
        entries.push(entry);
    }

    entries.sort_by(|left, right| left.path.cmp(&right.path));
    duplicates.sort_by(|left, right| left.canonical.cmp(&right.canonical));
    skipped.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.reason.cmp(&right.reason))
    });
    warnings.sort();
    warnings.dedup();

    check_destination(destination, *options)?;
    if !destination.exists() {
        fs::create_dir_all(destination)?;
    }
    for (rel, source_abs, sha256, bytes, captured_ms) in &copy_plan {
        let rel_path = validate_relative(rel)?;
        let dest_path = destination.join(rel_path);
        let source_meta = fs::metadata(source_abs)?;
        let mtime = if options.recover_timestamps {
            captured_ms.and_then(millis_to_system_time)
        } else {
            None
        }
        .or_else(|| source_meta.modified().ok())
        .unwrap_or(SystemTime::UNIX_EPOCH);
        copy_verified(source_abs, &dest_path, sha256, *bytes, mtime)?;
    }

    let albums = album_members
        .into_iter()
        .map(|(name, members)| {
            let members: Vec<String> = members.into_iter().collect();
            TakeoutAlbum {
                name,
                files: members.len(),
                members,
            }
        })
        .collect();

    let report = TakeoutReport {
        version: TAKEOUT_REPORT_VERSION,
        root: root.to_string_lossy().replace('\\', "/"),
        destination: destination.to_string_lossy().replace('\\', "/"),
        media_files: media.len(),
        sidecar_files: sidecar_map.len(),
        copied_files,
        copied_bytes,
        duplicate_files,
        duplicate_bytes,
        timestamps_recovered,
        albums,
        duplicates,
        entries,
        skipped,
        warnings,
    };
    let json = serde_json::to_string_pretty(&report)?;
    fs::write(
        destination.join(TAKEOUT_REPORT_FILE),
        format!("{json}\n").as_bytes(),
    )?;
    Ok(report)
}

fn millis_to_system_time(ms: u64) -> Option<SystemTime> {
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_millis(ms))
}
