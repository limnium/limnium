//! Restore-side metadata fidelity (#19, #23).
//!
//! Snapshots record a portable metadata superset: POSIX mode/ownership/
//! timestamps plus host xattrs and the engine's reserved
//! `limnifs.meta.*` fields (birthtime, BSD flags, Windows attributes,
//! ACLs, ADS, unknown future keys) in the inode xattr block. Restore
//! materializes what the target OS can represent and keeps an explicit
//! preservation report for everything it cannot.
//!
//! Attributes are never dropped from the vault — the manifest keeps
//! every field, including unknown `limnifs.meta.*` keys, so a snapshot
//! restored on a different OS can still be restored losslessly later on
//! its source OS. [`FidelityReport`] is that lossless/lossy boundary,
//! field by field.

use std::collections::BTreeMap;
use std::fs::{File, FileTimes, OpenOptions};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use limnifs_core::inode::Inode;
use limnifs_core::metadata_ext::{
    assess_inode_fidelity, is_reserved_meta_xattr, AclKind, ExtendedMetadata, Platform,
};
use serde::{Deserialize, Serialize};

#[cfg(target_vendor = "apple")]
use std::os::darwin::fs::FileTimesExt;
#[cfg(windows)]
use std::os::windows::fs::FileTimesExt;

/// One attribute that could not be materialized on the restore target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FidelityLossEntry {
    pub path: String,
    pub attribute: String,
    pub reason: String,
}

/// Preservation report for a restore: what was materialized and where
/// the target OS boundary is lossy. `preserved` and `unsupported` map a
/// field label (`mtime`, `mode`, `birthtime`, `xattr:com.apple....`,
/// `acl:Darwin`, `ads:...`) to the number of entries it applied to.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FidelityReport {
    /// Restore target platform: `macos`, `linux`, `windows`, or `other`.
    pub target: String,
    pub entries: u64,
    pub lossless_entries: u64,
    pub preserved: BTreeMap<String, u64>,
    pub unsupported: BTreeMap<String, u64>,
    pub losses: Vec<FidelityLossEntry>,
    /// True iff no entry lost an attribute on this target.
    pub lossless: bool,
}

/// Linux userspace interface for `NFSv4` ACLs: the kernel `NFSv4` client
/// exposes the ACL as the `system.nfs4_acl` xattr (raw XDR, RFC 7530
/// `nfsace4<>`), the same interface `nfs4-acl-tools` reads and
/// writes. Local Linux filesystems (ext4, XFS, btrfs, tmpfs) have no
/// native `NFSv4` ACL support and refuse the xattr (`EOPNOTSUPP`/
/// `EPERM`); writing it on an `NFSv4` mount issues SETACL to the
/// server. A refusal is recorded as a loss in the fidelity report.
#[cfg(target_os = "linux")]
const NFSV4_ACL_XATTR: &str = "system.nfs4_acl";
/// Defensive ceilings for the XDR validator (no legitimate ACL is near
/// either bound).
#[cfg(any(target_os = "linux", test))]
const NFSV4_ACL_MAX_ACES: usize = 4096;
#[cfg(any(target_os = "linux", test))]
const NFSV4_ACL_MAX_WHO_BYTES: usize = 2048;

/// Why macOS cannot materialize an engine `AclKind::NfsV4` record:
/// the native ACL API accepts only the Darwin `!#acl` text form (with
/// UUID/user principals) that macOS itself captures as `acl:Darwin`;
/// it has no entry point for an RFC 7530 XDR `nfsace4<>` payload, and
/// translating one is not lossless (different principal and ACE models).
const NFSV4_MACOS_GAP: &str = "NFSv4 ACL records carry an RFC 7530 XDR payload (`system.nfs4_acl` form); \
macOS's native ACL API (`acl_set_link_np` with `ACL_TYPE_EXTENDED`) accepts only Darwin `!#acl` text \
with user/group principals, and macOS captures its own ACLs as `acl:Darwin` records";

fn platform_name(platform: Platform) -> &'static str {
    match platform {
        Platform::MacOs => "macos",
        Platform::Linux => "linux",
        Platform::Windows => "windows",
        Platform::Other => "other",
    }
}

/// True iff the engine's fidelity model calls `(kind, target)`
/// lossless (mirrors `assess_inode_fidelity`).
fn engine_model_acl_supported(kind: AclKind, target: Platform) -> bool {
    matches!(
        (kind, target),
        (
            AclKind::PosixAccess | AclKind::PosixDefault,
            Platform::Linux
        ) | (AclKind::Darwin, Platform::MacOs)
            | (AclKind::NfsV4, Platform::MacOs | Platform::Linux)
    )
}

/// True iff this restore implementation materializes `(kind, target)`.
/// Linux `NFSv4` records go through the kernel's `system.nfs4_acl`
/// xattr (whether the destination filesystem accepts it is reported
/// at apply time); macOS has no native path for the XDR payload.
fn product_acl_supported(kind: AclKind, target: Platform) -> bool {
    matches!(
        (kind, target),
        (
            AclKind::PosixAccess | AclKind::PosixDefault | AclKind::NfsV4,
            Platform::Linux
        ) | (AclKind::Darwin, Platform::MacOs)
    )
}

fn product_gap_reason(kind: AclKind, target: Platform) -> String {
    match (kind, target) {
        (AclKind::NfsV4, Platform::MacOs) => NFSV4_MACOS_GAP.to_string(),
        _ => format!("ACL kind {kind:?} materialization is not supported on this platform"),
    }
}

/// True iff `inode` carries a field that the engine's model calls
/// lossless on `target` but this restore implementation cannot apply
/// yet (the product-boundary gaps stay explicit rather than silent).
fn product_gap_loss(inode: &Inode, rel: &str, target: Platform) -> Option<FidelityLossEntry> {
    let ext = ExtendedMetadata::from_inode(inode);
    ext.acls
        .iter()
        .find(|acl| {
            engine_model_acl_supported(acl.kind, target) && !product_acl_supported(acl.kind, target)
        })
        .map(|acl| FidelityLossEntry {
            path: rel.to_string(),
            attribute: format!("acl:{:?}", acl.kind),
            reason: product_gap_reason(acl.kind, target),
        })
}

/// Pre-flight loss check for `--fidelity strict`: the first field that
/// cannot be materialized losslessly on the current target, if any.
pub(crate) fn preflight_loss(
    inode: &Inode,
    rel: &str,
    target: Platform,
) -> Option<FidelityLossEntry> {
    let assessment = assess_inode_fidelity(inode, target);
    if let Some(loss) = assessment.losses.first() {
        return Some(FidelityLossEntry {
            path: rel.to_string(),
            attribute: loss.attribute.clone(),
            reason: loss.reason.clone(),
        });
    }
    product_gap_loss(inode, rel, target)
}

/// Accumulates a [`FidelityReport`] while entries are materialized.
pub(crate) struct FidelityAccum {
    target: Platform,
    report: FidelityReport,
}

impl FidelityAccum {
    pub(crate) fn new() -> Self {
        Self::with_target(Platform::current())
    }

    pub(crate) fn with_target(target: Platform) -> Self {
        Self {
            target,
            report: FidelityReport {
                target: platform_name(target).to_string(),
                ..FidelityReport::default()
            },
        }
    }

    pub(crate) fn loss_count(&self) -> usize {
        self.report.losses.len()
    }

    pub(crate) fn finish(mut self) -> FidelityReport {
        self.report
            .losses
            .sort_by(|a, b| (&a.path, &a.attribute).cmp(&(&b.path, &b.attribute)));
        self.report.lossless = self.report.losses.is_empty();
        self.report
    }

    fn preserve(&mut self, field: &str) {
        *self.report.preserved.entry(field.to_string()).or_insert(0) += 1;
    }

    fn record_loss(&mut self, path: &str, attribute: &str, reason: &str) {
        *self
            .report
            .unsupported
            .entry(attribute.to_string())
            .or_insert(0) += 1;
        self.report.losses.push(FidelityLossEntry {
            path: path.to_string(),
            attribute: attribute.to_string(),
            reason: reason.to_string(),
        });
    }

    fn attempt(
        &mut self,
        rel: &str,
        attr: &str,
        predicted: &BTreeMap<String, String>,
        apply: impl FnOnce() -> std::io::Result<()>,
    ) {
        if let Some(reason) = predicted.get(attr) {
            self.record_loss(rel, attr, reason);
            return;
        }
        match apply() {
            Ok(()) => self.preserve(attr),
            Err(e) => self.record_loss(rel, attr, &e.to_string()),
        }
    }

    /// Apply every supported metadata field of `inode` to `out`,
    /// recording preserved fields and losses into the report.
    pub(crate) fn apply(&mut self, out: &Path, rel: &str, inode: &Inode, is_symlink: bool) {
        self.report.entries += 1;
        let before = self.report.losses.len();
        if !is_symlink {
            let assessment = assess_inode_fidelity(inode, self.target);
            let predicted: BTreeMap<String, String> = assessment
                .losses
                .iter()
                .map(|l| (l.attribute.clone(), l.reason.clone()))
                .collect();
            self.apply_host_xattrs(out, rel, inode, &predicted);
            self.apply_extended(out, rel, inode, &predicted);
            #[cfg(unix)]
            self.apply_posix_owner_mode(out, rel, inode);
        }
        if self.report.losses.len() == before {
            self.report.lossless_entries += 1;
        }
    }

    fn apply_host_xattrs(
        &mut self,
        out: &Path,
        rel: &str,
        inode: &Inode,
        predicted: &BTreeMap<String, String>,
    ) {
        for xattr in inode.xattrs.iter().filter(|x| !is_reserved_meta_xattr(x)) {
            let attr = format!("xattr:{}", xattr.key);
            self.attempt(rel, &attr, predicted, || {
                apply_host_xattr(out, &xattr.key, &xattr.value)
            });
        }
    }

    fn apply_extended(
        &mut self,
        out: &Path,
        rel: &str,
        inode: &Inode,
        predicted: &BTreeMap<String, String>,
    ) {
        let ext = ExtendedMetadata::from_inode(inode);
        let created_ns = self.birthtime_plan(rel, ext.birthtime_ns, predicted);
        self.apply_times(out, rel, inode, created_ns);
        if let Some(flags) = ext.bsd_flags {
            self.attempt(rel, "bsd_flags", predicted, || set_bsd_flags(out, flags));
        }
        if let Some(flags) = ext.linux_flags {
            self.attempt(rel, "linux_flags", predicted, || {
                set_linux_flags(out, flags)
            });
        }
        if let Some(attrs) = ext.win_attrs {
            self.attempt(rel, "win_attrs", predicted, || {
                set_windows_attrs(out, attrs)
            });
        }
        if let Some(sd) = ext.win_security_descriptor.as_deref() {
            self.attempt(rel, "win_sd", predicted, || apply_windows_sd(out, sd));
        }
        for acl in &ext.acls {
            let attr = format!("acl:{:?}", acl.kind);
            self.attempt(rel, &attr, predicted, || apply_acl(out, acl.kind, &acl.raw));
        }
        for (stream, data) in &ext.alternate_data_streams {
            let attr = format!("ads:{stream}");
            self.attempt(rel, &attr, predicted, || apply_ads(out, stream, data));
        }
        for (key, _) in &ext.unknown_meta {
            let reason = predicted.get(key).map_or(
                "unrecognized limnifs.meta.* field (preserved opaquely)",
                String::as_str,
            );
            self.record_loss(rel, key, reason);
        }
    }

    /// Return the birthtime to set as creation time, or `None` when the
    /// target cannot represent it (the loss is recorded here).
    fn birthtime_plan(
        &mut self,
        rel: &str,
        birthtime_ns: Option<u64>,
        predicted: &BTreeMap<String, String>,
    ) -> Option<u64> {
        let ns = birthtime_ns?;
        if let Some(reason) = predicted.get("birthtime") {
            self.record_loss(rel, "birthtime", reason);
            None
        } else {
            Some(ns)
        }
    }

    fn apply_times(&mut self, out: &Path, rel: &str, inode: &Inode, created_ns: Option<u64>) {
        let modified = system_time(inode.mtime_ns);
        let accessed = inode.atime_ns.map(system_time);
        let created = created_ns.map(system_time);
        let first = open_for_times(out)
            .and_then(|file| file.set_times(make_times(modified, accessed, created)));
        if first.is_ok() {
            self.record_times(accessed.is_some(), created.is_some());
            return;
        }
        let err = first.err().map_or_else(String::new, |e| e.to_string());
        if created.is_some() {
            let retry = open_for_times(out)
                .and_then(|file| file.set_times(make_times(modified, accessed, None)));
            if retry.is_ok() {
                self.preserve("mtime");
                if accessed.is_some() {
                    self.preserve("atime");
                }
                self.record_loss(rel, "birthtime", &err);
                return;
            }
        }
        self.record_loss(rel, "mtime", &err);
        if accessed.is_some() {
            self.record_loss(rel, "atime", &err);
        }
        if created.is_some() {
            self.record_loss(rel, "birthtime", &err);
        }
    }

    fn record_times(&mut self, had_atime: bool, had_birthtime: bool) {
        self.preserve("mtime");
        if had_atime {
            self.preserve("atime");
        }
        if had_birthtime {
            self.preserve("birthtime");
        }
    }

    #[cfg(unix)]
    fn apply_posix_owner_mode(&mut self, out: &Path, rel: &str, inode: &Inode) {
        use std::os::unix::fs::PermissionsExt;
        match std::os::unix::fs::chown(out, Some(inode.uid), Some(inode.gid)) {
            Ok(()) => self.preserve("uid_gid"),
            Err(e) => self.record_loss(rel, "uid_gid", &e.to_string()),
        }
        match std::fs::symlink_metadata(out) {
            Ok(meta) => {
                let mut perms = meta.permissions();
                perms.set_mode(inode.mode & 0o7_777);
                match std::fs::set_permissions(out, perms) {
                    Ok(()) => self.preserve("mode"),
                    Err(e) => self.record_loss(rel, "mode", &e.to_string()),
                }
            }
            Err(e) => self.record_loss(rel, "mode", &e.to_string()),
        }
    }
}

fn system_time(ns: u64) -> SystemTime {
    UNIX_EPOCH + Duration::new(ns / 1_000_000_000, (ns % 1_000_000_000) as u32)
}

fn make_times(
    modified: SystemTime,
    accessed: Option<SystemTime>,
    created: Option<SystemTime>,
) -> FileTimes {
    let mut times = FileTimes::new().set_modified(modified);
    if let Some(atime) = accessed {
        times = times.set_accessed(atime);
    }
    if let Some(btime) = created {
        times = set_created(times, btime);
    }
    times
}

fn set_created(times: FileTimes, time: SystemTime) -> FileTimes {
    #[cfg(any(target_vendor = "apple", windows))]
    {
        times.set_created(time)
    }
    #[cfg(not(any(target_vendor = "apple", windows)))]
    {
        let _ = time;
        times
    }
}

fn open_for_times(path: &Path) -> std::io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES,
        };
        let access = FILE_READ_ATTRIBUTES.0 | FILE_WRITE_ATTRIBUTES.0;
        OpenOptions::new()
            .access_mode(access)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(path)
    }
    #[cfg(not(windows))]
    {
        match OpenOptions::new().write(true).open(path) {
            Ok(file) => Ok(file),
            Err(_) => File::open(path),
        }
    }
}

fn apply_host_xattr(path: &Path, key: &str, value: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        xattr::set(path, key, value)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, key, value);
        Err(unsupported(
            "host extended attributes are not supported on this platform",
        ))
    }
}

/// Validate an `NFSv4` ACL payload in the Linux `system.nfs4_acl` xattr
/// form: XDR-encoded `nfsace4<>` (RFC 7530 §6.2.1) — a big-endian ACE
/// count, then per ACE `type`, `flag`, `access_mask`, and `who` as an
/// XDR variable-length UTF-8 string padded to a 4-byte boundary.
///
/// Structural checks only: a malformed payload is rejected before any
/// `setxattr`, and a well-formed one is handed to the kernel, whose
/// own validation (ACE types/masks) decides.
#[cfg(any(target_os = "linux", test))]
fn validate_nfsv4_acl_xdr(raw: &[u8]) -> Result<(), String> {
    fn be_u32(bytes: &[u8], pos: &mut usize, what: &str) -> Result<u32, String> {
        let end = pos
            .checked_add(4)
            .ok_or_else(|| format!("NFSv4 ACL XDR: {what} offset overflow"))?;
        let slice = bytes
            .get(*pos..end)
            .ok_or_else(|| format!("NFSv4 ACL XDR: truncated {what}"))?;
        *pos = end;
        Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    let mut pos = 0usize;
    let count = be_u32(raw, &mut pos, "ACE count")? as usize;
    if count > NFSV4_ACL_MAX_ACES {
        return Err(format!(
            "NFSv4 ACL XDR: ACE count {count} exceeds {NFSV4_ACL_MAX_ACES}"
        ));
    }
    for index in 0..count {
        for what in ["ACE type", "ACE flags", "ACE access mask"] {
            be_u32(raw, &mut pos, what).map_err(|e| format!("{e} (ACE {index})"))?;
        }
        let who_len = be_u32(raw, &mut pos, "ACE who length")? as usize;
        if who_len > NFSV4_ACL_MAX_WHO_BYTES {
            return Err(format!(
                "NFSv4 ACL XDR: ACE {index} who length {who_len} exceeds {NFSV4_ACL_MAX_WHO_BYTES}"
            ));
        }
        let padded = who_len
            .checked_add(3)
            .map(|n| n & !3)
            .ok_or_else(|| format!("NFSv4 ACL XDR: ACE {index} who length overflow"))?;
        let end = pos
            .checked_add(padded)
            .ok_or_else(|| format!("NFSv4 ACL XDR: ACE {index} who offset overflow"))?;
        let who_slice = raw
            .get(pos..end)
            .ok_or_else(|| format!("NFSv4 ACL XDR: truncated ACE {index} who"))?;
        std::str::from_utf8(&who_slice[..who_len])
            .map_err(|_| format!("NFSv4 ACL XDR: ACE {index} who is not UTF-8"))?;
        if who_slice[who_len..].iter().any(|b| *b != 0) {
            return Err(format!(
                "NFSv4 ACL XDR: ACE {index} has non-zero who padding"
            ));
        }
        pos = end;
    }
    if pos != raw.len() {
        return Err(format!(
            "NFSv4 ACL XDR: {} trailing byte(s) after ACE list",
            raw.len() - pos
        ));
    }
    Ok(())
}

fn apply_acl(path: &Path, kind: AclKind, raw: &[u8]) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        match kind {
            AclKind::Darwin => set_darwin_acl(path, raw),
            AclKind::NfsV4 => Err(unsupported(NFSV4_MACOS_GAP)),
            other => Err(unsupported(&format!(
                "ACL kind {other:?} is not supported on macOS"
            ))),
        }
    }
    #[cfg(target_os = "linux")]
    {
        match kind {
            AclKind::PosixAccess => xattr::set(path, "system.posix_acl_access", raw),
            AclKind::PosixDefault => xattr::set(path, "system.posix_acl_default", raw),
            AclKind::NfsV4 => {
                validate_nfsv4_acl_xdr(raw).map_err(|reason| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, reason)
                })?;
                xattr::set(path, NFSV4_ACL_XATTR, raw)
            }
            other => Err(unsupported(&format!(
                "ACL kind {other:?} is not supported on Linux"
            ))),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (path, raw);
        Err(unsupported(&format!(
            "ACL kind {kind:?} materialization is not supported on this platform"
        )))
    }
}

/// Restore a macOS extended ACL stored as the engine's canonical
/// `!#acl 1\n...` text form via the native ACL API.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn set_darwin_acl(path: &Path, raw: &[u8]) -> std::io::Result<()> {
    use std::ffi::{c_char, c_int, c_void, CString};
    use std::os::unix::ffi::OsStrExt as _;

    const ACL_TYPE_EXTENDED: u32 = 0x0000_0100;
    extern "C" {
        fn acl_from_text(text: *const c_char) -> *mut c_void;
        fn acl_set_link_np(path_p: *const c_char, acl_type: u32, acl: *mut c_void) -> c_int;
        fn acl_free(obj: *mut c_void) -> c_int;
    }

    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains a NUL byte")
    })?;
    let text = CString::new(raw).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "ACL record contains a NUL byte",
        )
    })?;
    // SAFETY: `text` is a valid NUL-terminated C string; the returned
    // ACL handle is null on parse failure and must be released with
    // acl_free.
    let acl = unsafe { acl_from_text(text.as_ptr()) };
    if acl.is_null() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "could not parse macOS ACL record",
        ));
    }
    // SAFETY: `c_path` is a valid NUL-terminated path and `acl` is a
    // live ACL handle; acl_set_link_np does not retain it.
    let rc = unsafe { acl_set_link_np(c_path.as_ptr(), ACL_TYPE_EXTENDED, acl) };
    // SAFETY: `acl` was returned by acl_from_text and is owned here.
    unsafe {
        let _ = acl_free(acl);
    }
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Restore a Windows self-relative `SECURITY_DESCRIPTOR` (owner, group,
/// DACL — the same information the engine captures) with
/// `SetFileSecurityW`.
#[allow(unsafe_code)]
fn apply_windows_sd(path: &Path, sd: &[u8]) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::os::windows::ffi::OsStrExt as _;

        const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
        const GROUP_SECURITY_INFORMATION: u32 = 0x0000_0002;
        const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;

        #[link(name = "advapi32")]
        extern "system" {
            #[link_name = "SetFileSecurityW"]
            fn set_file_security_w(
                file_name: *const u16,
                security_information: u32,
                security_descriptor: *const c_void,
            ) -> i32;
        }

        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let info =
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 path and `sd`
        // is a self-relative SECURITY_DESCRIPTOR captured by the engine.
        let ok = unsafe { set_file_security_w(wide.as_ptr(), info, sd.as_ptr().cast()) };
        if ok != 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (path, sd);
        Err(unsupported(
            "Windows security descriptor is Windows-specific",
        ))
    }
}

fn apply_ads(path: &Path, stream: &str, data: &[u8]) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let mut name = path.as_os_str().to_os_string();
        name.push(":");
        name.push(stream);
        std::fs::write(std::path::PathBuf::from(name), data)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, stream, data);
        Err(unsupported(
            "NTFS alternate data streams are Windows-specific",
        ))
    }
}

fn set_linux_flags(path: &Path, flags: u32) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        limnifs_core::metadata_ext::restore_linux_flags(path, flags)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, flags);
        Err(unsupported("Linux inode flags are Linux-specific"))
    }
}

#[allow(unsafe_code)]
fn set_bsd_flags(path: &Path, flags: u32) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains a NUL byte")
        })?;
        // SAFETY: `c_path` is a valid NUL-terminated path for the
        // duration of the call; `chflags` reads it only.
        let rc = unsafe { libc::chflags(c_path.as_ptr(), flags) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, flags);
        Err(unsupported("BSD st_flags are macOS/BSD-specific"))
    }
}

#[allow(unsafe_code)]
fn set_windows_attrs(path: &Path, attrs: u32) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{SetFileAttributesW, FILE_FLAGS_AND_ATTRIBUTES};
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 path for the
        // duration of the call; `SetFileAttributesW` reads it only.
        let result =
            unsafe { SetFileAttributesW(PCWSTR(wide.as_ptr()), FILE_FLAGS_AND_ATTRIBUTES(attrs)) };
        result.map_err(|e| std::io::Error::other(e.to_string()))
    }
    #[cfg(not(windows))]
    {
        let _ = (path, attrs);
        Err(unsupported("Windows FILE_ATTRIBUTE_* is Windows-specific"))
    }
}

fn unsupported(message: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::Unsupported, message)
}

/// Strict pre-flight over one entry; returns `Err` naming the first
/// lossy field so nothing is materialized before the check fails.
pub(crate) fn enforce_strict(inode: &Inode, rel: &str) -> crate::error::Result<()> {
    if let Some(loss) = preflight_loss(inode, rel, Platform::current()) {
        return Err(crate::error::VaultError::FidelityStrict(format!(
            "{}: {} ({})",
            loss.path, loss.attribute, loss.reason
        )));
    }
    Ok(())
}

/// Keep this module's host-xattr helper honest across platforms: on
/// Unix it is the real xattr setter; elsewhere it reports unsupported.
#[cfg(test)]
mod tests {
    use super::*;
    use limnifs_core::inode::{ContentHandle, Inode, XAttr};

    fn synthetic_inode(xattrs: Vec<XAttr>) -> Inode {
        Inode {
            number: 1,
            mode: 0x8000 | 0o644,
            uid: 1000,
            gid: 1000,
            mtime_ns: 1_700_000_000_000_000_000,
            ctime_ns: 1_700_000_000_000_000_000,
            nlink: 1,
            atime_ns: None,
            xattrs,
            content_handle: ContentHandle::InlineData(b"x".to_vec()),
        }
    }

    /// A well-formed `NFSv4` ACL in the Linux `system.nfs4_acl` xattr
    /// form: XDR `nfsace4<>` with one ALLOW ACE for `OWNER@`
    /// (`READ_DATA`).
    fn nfsv4_acl_xdr_sample() -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&1u32.to_be_bytes()); // naces
        raw.extend_from_slice(&0u32.to_be_bytes()); // type: access allowed
        raw.extend_from_slice(&0u32.to_be_bytes()); // flags
        raw.extend_from_slice(&0x0000_0001u32.to_be_bytes()); // READ_DATA
        raw.extend_from_slice(&6u32.to_be_bytes()); // who length
        raw.extend_from_slice(b"OWNER@");
        raw.extend_from_slice(&[0, 0]); // pad to a 4-byte boundary
        raw
    }

    fn nfsv4_inode(raw: Vec<u8>) -> Inode {
        let ext = ExtendedMetadata {
            acls: vec![limnifs_core::metadata_ext::AclRecord {
                kind: AclKind::NfsV4,
                raw,
            }],
            ..ExtendedMetadata::default()
        };
        synthetic_inode(ext.to_xattrs())
    }

    #[test]
    fn cross_os_boundary_is_precise_for_a_macos_snapshot_on_linux() {
        let ext = ExtendedMetadata {
            birthtime_ns: Some(1_600_000_000_000_000_000),
            bsd_flags: Some(0x8000),
            linux_flags: None,
            win_attrs: None,
            win_security_descriptor: None,
            acls: vec![limnifs_core::metadata_ext::AclRecord {
                kind: AclKind::Darwin,
                raw: b"acl".to_vec(),
            }],
            alternate_data_streams: vec![("Zone.Identifier".to_string(), b"z".to_vec())],
            unknown_meta: vec![("limnifs.meta.future".to_string(), vec![7])],
        };
        let mut xattrs = ext.to_xattrs();
        xattrs.push(XAttr {
            namespace: 0,
            key: "com.apple.ResourceFork".to_string(),
            value: b"fork".to_vec(),
        });
        xattrs.push(XAttr {
            namespace: 0,
            key: "user.portable".to_string(),
            value: b"ok".to_vec(),
        });
        let inode = synthetic_inode(xattrs);
        let loss = preflight_loss(&inode, "f", Platform::Linux).expect("lossy on Linux");
        // The first engine-reported loss is birthtime (order of the
        // assessment categories); the full set must cover every
        // macOS-only attribute.
        let assessment = assess_inode_fidelity(&inode, Platform::Linux);
        let attrs: Vec<&str> = assessment
            .losses
            .iter()
            .map(|l| l.attribute.as_str())
            .collect();
        assert!(attrs.contains(&"birthtime"), "{attrs:?}");
        assert!(attrs.contains(&"bsd_flags"), "{attrs:?}");
        assert!(attrs.contains(&"acl:Darwin"), "{attrs:?}");
        assert!(attrs.contains(&"ads:Zone.Identifier"), "{attrs:?}");
        assert!(attrs.contains(&"xattr:com.apple.ResourceFork"), "{attrs:?}");
        assert!(
            !attrs.contains(&"xattr:user.portable"),
            "portable user xattr must stay lossless: {attrs:?}"
        );
        assert_eq!(loss.path, "f");
    }

    #[test]
    fn cross_os_boundary_reports_product_gaps_and_same_os_is_lossless() {
        let ext = ExtendedMetadata {
            birthtime_ns: Some(1_600_000_000_000_000_000),
            bsd_flags: Some(0x8000),
            ..ExtendedMetadata::default()
        };
        let mut xattrs = ext.to_xattrs();
        xattrs.push(XAttr {
            namespace: 0,
            key: "user.portable".to_string(),
            value: b"ok".to_vec(),
        });
        let inode = synthetic_inode(xattrs);
        assert!(
            preflight_loss(&inode, "f", Platform::MacOs).is_none(),
            "same-OS macOS snapshot fields are lossless"
        );
        assert!(preflight_loss(&inode, "f", Platform::Linux).is_some());

        // A Windows security descriptor is lossless in the engine model
        // on Windows and materialized by apply_windows_sd: no gap.
        let sd = ExtendedMetadata {
            win_security_descriptor: Some(vec![1, 2, 3]),
            ..ExtendedMetadata::default()
        };
        let inode = synthetic_inode(sd.to_xattrs());
        assert!(
            preflight_loss(&inode, "f", Platform::Windows).is_none(),
            "win_sd is materialized on Windows"
        );

        // NFSv4 ACLs are materialized natively on Linux through the
        // kernel's `system.nfs4_acl` xattr (the filesystem decides at
        // apply time whether it accepts it); macOS's native ACL API
        // accepts only Darwin text records, so the engine's lossless
        // NFSv4 model stays an explicit product gap there.
        let nfs = ExtendedMetadata {
            acls: vec![limnifs_core::metadata_ext::AclRecord {
                kind: AclKind::NfsV4,
                raw: nfsv4_acl_xdr_sample(),
            }],
            ..ExtendedMetadata::default()
        };
        let inode = synthetic_inode(nfs.to_xattrs());
        assert!(
            preflight_loss(&inode, "f", Platform::Linux).is_none(),
            "Linux NFSv4 ACLs go through the system.nfs4_acl xattr"
        );
        let loss = preflight_loss(&inode, "f", Platform::MacOs).expect("macOS product gap");
        assert_eq!(loss.attribute, "acl:NfsV4");
        assert!(loss.reason.contains("XDR"), "{}", loss.reason);
        assert!(loss.reason.contains("Darwin"), "{}", loss.reason);
    }

    #[test]
    fn nfsv4_acl_xdr_validator_accepts_well_formed_payloads() {
        let one = nfsv4_acl_xdr_sample();
        assert_eq!(validate_nfsv4_acl_xdr(&one), Ok(()));
        // Zero ACEs is a valid XDR array (clears the ACL).
        assert_eq!(validate_nfsv4_acl_xdr(&0u32.to_be_bytes()), Ok(()));
        // Two ACEs: one whose who string needs padding and one already
        // 4-byte aligned.
        let mut two = Vec::new();
        two.extend_from_slice(&2u32.to_be_bytes());
        two.extend_from_slice(&0u32.to_be_bytes()); // allow
        two.extend_from_slice(&0u32.to_be_bytes());
        two.extend_from_slice(&0x0000_0001u32.to_be_bytes());
        two.extend_from_slice(&9u32.to_be_bytes());
        two.extend_from_slice(b"EVERYONE@");
        two.extend_from_slice(&[0, 0, 0]);
        two.extend_from_slice(&1u32.to_be_bytes()); // deny
        two.extend_from_slice(&0u32.to_be_bytes());
        two.extend_from_slice(&0x0000_0004u32.to_be_bytes());
        two.extend_from_slice(&4u32.to_be_bytes());
        two.extend_from_slice(b"1000");
        assert_eq!(validate_nfsv4_acl_xdr(&two), Ok(()));
    }

    #[test]
    fn nfsv4_acl_xdr_validator_rejects_malformed_payloads() {
        let valid = nfsv4_acl_xdr_sample();
        assert!(validate_nfsv4_acl_xdr(&[]).is_err(), "empty");
        assert!(
            validate_nfsv4_acl_xdr(&[0, 0, 1]).is_err(),
            "short ACE count"
        );
        assert!(
            validate_nfsv4_acl_xdr(&[0, 0, 0, 1]).is_err(),
            "missing ACE record"
        );
        assert!(
            validate_nfsv4_acl_xdr(&valid[..valid.len() - 1]).is_err(),
            "truncated who string"
        );
        let mut trailing = valid.clone();
        trailing.push(0);
        assert!(validate_nfsv4_acl_xdr(&trailing).is_err(), "trailing bytes");
        let mut bad_utf8 = valid.clone();
        let who_at = 4 + 12 + 4;
        bad_utf8[who_at..who_at + 6].copy_from_slice(&[0xFF; 6]);
        assert!(
            validate_nfsv4_acl_xdr(&bad_utf8).is_err(),
            "non-UTF-8 who string"
        );
        let mut bad_pad = valid.clone();
        let last = bad_pad.len() - 1;
        bad_pad[last] = 1;
        assert!(
            validate_nfsv4_acl_xdr(&bad_pad).is_err(),
            "non-zero who padding"
        );
        let mut huge_count = Vec::new();
        huge_count.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(
            validate_nfsv4_acl_xdr(&huge_count).is_err(),
            "huge ACE count"
        );
        let mut huge_who = Vec::new();
        huge_who.extend_from_slice(&1u32.to_be_bytes());
        huge_who.extend_from_slice(&[0u8; 12]);
        huge_who.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(
            validate_nfsv4_acl_xdr(&huge_who).is_err(),
            "huge who length"
        );
    }

    #[test]
    fn nfsv4_acl_lossless_boundary_is_accurate_per_platform() {
        let inode = nfsv4_inode(nfsv4_acl_xdr_sample());
        assert!(assess_inode_fidelity(&inode, Platform::Linux).is_lossless());
        assert!(assess_inode_fidelity(&inode, Platform::MacOs).is_lossless());
        assert!(preflight_loss(&inode, "f", Platform::Linux).is_none());
        assert!(preflight_loss(&inode, "f", Platform::MacOs).is_some());
        let win = preflight_loss(&inode, "f", Platform::Windows).expect("lossy on Windows");
        assert_eq!(win.attribute, "acl:NfsV4");
        assert!(win.reason.contains("not native"), "{}", win.reason);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nfsv4_acl_apply_validates_before_setxattr_and_uses_system_xattr() {
        let dir = std::env::temp_dir().join(format!("limnium-nfsv4-acl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let file = dir.join("acl.txt");
        std::fs::write(&file, b"acl").expect("write");
        // Malformed raw is rejected before the kernel sees it.
        let err = apply_acl(&file, AclKind::NfsV4, &[1, 2, 3]).expect_err("malformed payload");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
        // A well-formed payload goes to the kernel `system.nfs4_acl`
        // interface: NFSv4-mounted filesystems accept it, local
        // filesystems without native NFSv4 ACLs refuse it with an OS
        // error (recorded as a fidelity loss by the restore path).
        let raw = nfsv4_acl_xdr_sample();
        match apply_acl(&file, AclKind::NfsV4, &raw) {
            Ok(()) => assert!(
                xattr::get(&file, NFSV4_ACL_XATTR)
                    .expect("get system.nfs4_acl")
                    .is_some_and(|bytes| !bytes.is_empty()),
                "NFSv4 ACL must be readable through system.nfs4_acl"
            ),
            Err(e) => assert_ne!(
                e.kind(),
                std::io::ErrorKind::InvalidData,
                "well-formed payload must reach the kernel: {e}"
            ),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_acl_materializes_and_recaptures() {
        let dir = std::env::temp_dir().join(format!("limnium-macos-acl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let file = dir.join("acl.txt");
        std::fs::write(&file, b"acl").expect("write");
        let raw = b"!#acl 1\ngroup:ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C:everyone:12:allow:read\n";
        apply_acl(&file, AclKind::Darwin, raw).expect("apply macOS ACL");
        let ext = limnifs_core::metadata_ext::capture_from_path(&file);
        let acl = ext
            .acls
            .iter()
            .find(|acl| acl.kind == AclKind::Darwin)
            .expect("Darwin ACL recaptured");
        assert_eq!(
            String::from_utf8_lossy(&acl.raw),
            String::from_utf8_lossy(raw)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn windows_security_descriptor_materializes() {
        let dir = std::env::temp_dir().join(format!("limnium-win-sd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let source = dir.join("source.txt");
        std::fs::write(&source, b"source").expect("write");
        let captured = limnifs_core::metadata_ext::capture_from_path(&source);
        let sd = captured
            .win_security_descriptor
            .expect("security descriptor captured");
        let copy = dir.join("copy.txt");
        std::fs::write(&copy, b"copy").expect("write copy");
        apply_windows_sd(&copy, &sd).expect("apply security descriptor");
        let after = limnifs_core::metadata_ext::capture_from_path(&copy);
        assert!(
            after.win_security_descriptor.is_some(),
            "security descriptor readable after restore"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn windows_ads_and_attributes_materialize() {
        use std::os::windows::fs::MetadataExt as _;
        let dir = std::env::temp_dir().join(format!("limnium-win-meta-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let file = dir.join("host.txt");
        std::fs::write(&file, b"main stream").expect("write");
        apply_ads(&file, "Zone.Identifier", b"[ZoneTransfer]\r\n").expect("ADS");
        let mut stream = file.as_os_str().to_os_string();
        stream.push(":Zone.Identifier");
        assert_eq!(
            std::fs::read(std::path::PathBuf::from(stream)).expect("read ADS"),
            b"[ZoneTransfer]\r\n"
        );
        // FILE_ATTRIBUTE_HIDDEN (0x2) round-trips through SetFileAttributesW.
        set_windows_attrs(&file, 0x2).expect("set attributes");
        let attrs = std::fs::metadata(&file).expect("meta").file_attributes();
        assert_ne!(attrs & 0x2, 0, "hidden attribute applied: {attrs:#x}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
