//! Chain-of-custody case files on top of the verifiable-storage
//! primitives (#328).
//!
//! A [`CustodyReport`] is a deterministic, signable record for one
//! snapshot: the snapshot identity and manifest root, a digest of the
//! complete entry listing, legal-hold status, WORM policy/audit-chain
//! status, catalog-anchor/witness context, and an optional
//! OpenTimestamps-compatible storage-anchor proof bound to the snapshot
//! root. [`sign_report`] signs the canonical unsigned document with the
//! vault signing identity and pins the signer in `keys/signers.json`
//! (the same `.limsig` pattern as compliance reports, drill
//! attestations and manifests); [`verify_report`] verifies the digest
//! and signature and confirms the snapshot root still matches the live
//! vault catalog.
//!
//! [`build_proof`] wraps the existing selective-disclosure proof
//! (`limnium prove`) as a valid proof document with optional case
//! bindings; `limnium prove-verify` still verifies the file directly.
//!
//! Honesty: the report records what the vault can cryptographically
//! prove. It is not a legal admissibility guarantee, and the strength of
//! any external timestamp depends on the storage anchor and witness the
//! operator configured.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::anomaly;
use crate::catalog_anchor::{self, CatalogAnchorStatus};
use crate::civil_time::iso8601_utc;
use crate::disclosure;
use crate::error::{Result, VaultError};
use crate::policy;
use crate::vault::{NodeKind, Vault};
use crate::vaultkeys::{
    self, blake3_hex, hex_decode, hex_encode, register_signer, sign_manifest, trusted_signers,
    verify_manifest_signature, SigningIdentity,
};
use crate::witness;
use crate::worm;

/// Schema version of [`CustodyReport`].
pub const CUSTODY_REPORT_VERSION: u32 = 1;
/// Document kind marker inside every custody report.
pub const CUSTODY_KIND: &str = "limnium.custody.report";
/// Document kind marker for a custody-bound selective-disclosure proof.
pub const CUSTODY_PROOF_KIND: &str = "limnium.custody.proof";

/// Options for [`build_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustodyOptions {
    /// Operator case identifier (e.g. `case-2027-001`).
    pub case_id: Option<String>,
    /// Free-form redacted note.
    pub note: Option<String>,
    /// Existing storage-anchor proof file (JSON or `.ots`) to bind to
    /// the snapshot root. The report is refused when the proof does not
    /// verify against the snapshot's manifest root.
    pub storage_anchor: Option<std::path::PathBuf>,
}

/// Snapshot identity recorded in the report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodySnapshot {
    pub seq: u64,
    pub root: String,
    pub created_ms: u64,
    pub created_utc: String,
    pub tag: String,
    pub source: String,
    pub logical_bytes: u64,
    pub regular_files: u64,
    pub signed: bool,
}

/// Digest of the complete snapshot listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyEntries {
    pub entries: usize,
    pub files: usize,
    pub directories: usize,
    /// Sum of listed regular-file sizes (manifest sizes).
    pub bytes: u64,
    /// BLAKE3 (hex) of the canonical listing lines
    /// (`kind<TAB>size<TAB>json_path\n`, sorted by path).
    pub listing_blake3: String,
}

/// Legal holds at report time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyHolds {
    pub legal_holds: Vec<u64>,
    pub snapshot_held: bool,
}

/// WORM policy and audit-chain state at report time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyWorm {
    pub mode: String,
    pub active: bool,
    pub retention_days: u32,
    pub local_append_only: bool,
    pub eligible_providers: usize,
    pub active_locks: usize,
    pub audit_entries: usize,
    pub audit_chain_valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_head_hash: Option<String>,
}

/// Catalog anchor / witness context at report time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyAnchor {
    pub present: bool,
    pub ok: bool,
    pub status: String,
    pub signature_valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_created_ms: Option<u64>,
    pub snapshots: u64,
    pub max_seq: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// Verified storage-anchor proof bound to the snapshot root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyStorageAnchor {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_file: Option<String>,
    pub proof_blake3: String,
    pub root: String,
    pub digest: String,
    pub status: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_height: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_time: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merkle_root: Option<String>,
}

/// A signed (or unsigned) custody report document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyReport {
    pub version: u32,
    pub kind: String,
    /// Report generation time (unix ms).
    pub generated_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub snapshot: CustodySnapshot,
    pub entries: CustodyEntries,
    pub holds: CustodyHolds,
    pub worm: CustodyWorm,
    pub anchor: CustodyAnchor,
    pub witness_receipts: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_anchor: Option<CustodyStorageAnchor>,
    /// BLAKE3 (hex) of the unsigned report payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_blake3: Option<String>,
    /// Hex-encoded `.limsig` bundle over the unsigned payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Public key hex of the signer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
}

/// Result of [`verify_report`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyVerification {
    pub ok: bool,
    pub version_ok: bool,
    pub digest_valid: bool,
    pub signature_valid: bool,
    pub snapshot_present: bool,
    pub snapshot_root_matches: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub errors: Vec<String>,
}

/// Optional case binding embedded in a custody proof document.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustodyProofBinding {
    pub case_id: Option<String>,
    pub report_blake3: Option<String>,
    pub report_seq: Option<u64>,
    pub report_root: Option<String>,
}

fn canonical_listing(rows: &[crate::vault::ListingRow]) -> String {
    let mut ordered: Vec<&crate::vault::ListingRow> = rows.iter().collect();
    ordered.sort_by(|left, right| left.path.cmp(&right.path));
    let mut out = String::new();
    for row in ordered {
        let kind = match row.kind {
            NodeKind::Dir => "dir",
            NodeKind::File | NodeKind::Group => "file",
        };
        let path = serde_json::to_string(&row.path).unwrap_or_else(|_| "\"\"".to_string());
        let _ = writeln!(out, "{kind}\t{}\t{path}", row.size);
    }
    out
}

fn anchor_status_name(status: CatalogAnchorStatus) -> &'static str {
    match status {
        CatalogAnchorStatus::Fresh => "fresh",
        CatalogAnchorStatus::Ahead => "ahead",
        CatalogAnchorStatus::Rollback => "rollback",
        CatalogAnchorStatus::Modified => "modified",
    }
}

fn gather_anchor(
    vault_dir: &Path,
    entries: &[crate::vault::SnapshotEntry],
) -> Result<CustodyAnchor> {
    let max_seq = entries.iter().map(|entry| entry.seq).max().unwrap_or(0);
    let snapshots = u64::try_from(entries.len()).unwrap_or(u64::MAX);
    let Some(anchor) = catalog_anchor::load_catalog_anchor(vault_dir)? else {
        return Ok(CustodyAnchor {
            present: false,
            ok: false,
            status: "absent".to_string(),
            signature_valid: false,
            signer: None,
            catalog_digest: None,
            anchor_digest: None,
            anchor_created_ms: None,
            snapshots,
            max_seq,
            errors: Vec::new(),
        });
    };
    let verification = catalog_anchor::verify_catalog_anchor(vault_dir, &anchor)?;
    Ok(CustodyAnchor {
        present: true,
        ok: verification.ok,
        status: anchor_status_name(verification.status).to_string(),
        signature_valid: verification.signature_valid,
        signer: verification.signer,
        catalog_digest: Some(verification.catalog_digest),
        anchor_digest: Some(verification.anchor_digest),
        anchor_created_ms: Some(verification.anchor_created_ms),
        snapshots: verification.snapshots,
        max_seq: verification.max_seq,
        errors: verification.errors,
    })
}

fn gather_storage_anchor(path: &Path, snapshot_root: &str) -> Result<CustodyStorageAnchor> {
    let bytes = fs::read(path)?;
    let proof = disclosure::parse_storage_anchor(&bytes)?;
    let verification =
        disclosure::verify_storage_anchor(&proof, Some(snapshot_root), None, None).map_err(
            |error| {
                VaultError::InvalidInput(format!(
                    "storage anchor does not verify against snapshot manifest root {snapshot_root}: {error}"
                ))
            },
        )?;
    if verification.root != snapshot_root || verification.digest != snapshot_root {
        return Err(VaultError::InvalidInput(format!(
            "storage anchor root {} does not match snapshot manifest root {snapshot_root}",
            verification.root
        )));
    }
    Ok(CustodyStorageAnchor {
        proof_file: path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned()),
        proof_blake3: blake3_hex(&bytes),
        root: verification.root,
        digest: verification.digest,
        status: verification.status,
        ok: verification.ok,
        block_height: verification.block_height,
        block_time: verification.block_time,
        merkle_root: verification.merkle_root,
    })
}

/// Canonical unsigned payload bytes: the report with `report_blake3`,
/// `signature` and `signer` cleared and serialized compactly.
///
/// # Errors
///
/// Returns an error when the document cannot be serialized.
pub fn unsigned_payload(report: &CustodyReport) -> Result<Vec<u8>> {
    let mut unsigned = report.clone();
    unsigned.report_blake3 = None;
    unsigned.signature = None;
    unsigned.signer = None;
    serde_json::to_vec(&unsigned)
        .map_err(|error| VaultError::Corrupt(format!("serialize custody report: {error}")))
}

/// Build a custody report for snapshot `seq`.
///
/// # Errors
///
/// Returns an error for an unknown snapshot, an unreadable listing or
/// policy, an invalid storage-anchor proof, or serialization failure.
#[allow(clippy::too_many_lines)]
pub fn build_report(
    vault: &mut Vault,
    seq: u64,
    options: &CustodyOptions,
    now_ms: u64,
) -> Result<CustodyReport> {
    let vault_dir = vault.dir().to_path_buf();
    let entry = vault
        .snapshots()
        .iter()
        .find(|entry| entry.seq == seq)
        .cloned()
        .ok_or(VaultError::SnapshotNotFound(seq))?;
    let listing = vault.restore_listing(seq)?;
    let canonical = canonical_listing(&listing.rows);
    let mut files = 0_usize;
    let mut directories = 0_usize;
    let mut bytes = 0_u64;
    for row in &listing.rows {
        match row.kind {
            NodeKind::Dir => directories += 1,
            NodeKind::File | NodeKind::Group => {
                files += 1;
                bytes = bytes.saturating_add(row.size);
            }
        }
    }
    let holds_list = anomaly::list_holds(&vault_dir)?;
    let snapshot_held = holds_list.contains(&seq);
    let resolved = policy::resolve_policy(&vault_dir)?;
    let worm_report = worm::audit_vault(
        &vault_dir,
        &resolved.policy.worm,
        &resolved.policy.placement.providers,
        now_ms,
    )?;
    let anchor = gather_anchor(&vault_dir, vault.snapshots())?;
    let storage_anchor = options
        .storage_anchor
        .as_deref()
        .map(|path| gather_storage_anchor(path, &entry.root))
        .transpose()?;
    let witness_receipts = witness::load_receipts(&vault_dir)?.receipts.len();
    let snapshot = CustodySnapshot {
        seq: entry.seq,
        root: entry.root,
        created_ms: entry.created_ms,
        created_utc: iso8601_utc(entry.created_ms),
        tag: entry.tag,
        source: entry.source,
        logical_bytes: entry.logical_bytes,
        regular_files: entry.regular_files,
        signed: entry.signature.is_some(),
    };
    let mut report = CustodyReport {
        version: CUSTODY_REPORT_VERSION,
        kind: CUSTODY_KIND.to_string(),
        generated_ms: now_ms,
        case_id: options
            .case_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string),
        note: options
            .note
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string),
        snapshot,
        entries: CustodyEntries {
            entries: listing.rows.len(),
            files,
            directories,
            bytes,
            listing_blake3: blake3_hex(canonical.as_bytes()),
        },
        holds: CustodyHolds {
            legal_holds: holds_list,
            snapshot_held,
        },
        worm: CustodyWorm {
            mode: worm_report.mode_name,
            active: resolved.policy.worm.active(),
            retention_days: worm_report.retention_days,
            local_append_only: worm_report.local_append_only,
            eligible_providers: worm_report.eligible_providers.len(),
            active_locks: worm_report.active_locks,
            audit_entries: worm_report.audit_entries,
            audit_chain_valid: worm_report.audit_chain_valid,
            audit_head_hash: worm_report.audit_head_hash,
        },
        anchor,
        witness_receipts,
        storage_anchor,
        report_blake3: None,
        signature: None,
        signer: None,
    };
    let payload = unsigned_payload(&report)?;
    report.report_blake3 = Some(blake3_hex(&payload));
    Ok(report)
}

/// Sign `report` with `identity` and pin the signer in
/// `keys/signers.json`.
///
/// # Errors
///
/// Returns an error when serialization, signing, or signer registration
/// fails.
pub fn sign_report(
    vault_dir: &Path,
    report: &mut CustodyReport,
    identity: &SigningIdentity,
) -> Result<()> {
    let payload = unsigned_payload(report)?;
    report.report_blake3 = Some(blake3_hex(&payload));
    let bundle = sign_manifest(identity, &payload)?;
    register_signer(vault_dir, &identity.signer_key())?;
    report.signature = Some(hex_encode(&bundle.to_limsig()));
    report.signer = Some(identity.signer_key().public_key_hex());
    Ok(())
}

/// Verify a custody report: schema kind/version, payload digest,
/// `.limsig` signature against the vault's pinned signers, and that the
/// snapshot seq/root still match the live vault catalog.
///
/// # Errors
///
/// Returns an error when the report cannot be serialized or the vault
/// catalog/signer list cannot be read.
#[allow(clippy::too_many_lines)]
pub fn verify_report(vault_dir: &Path, report: &CustodyReport) -> Result<CustodyVerification> {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let version_ok = report.version == CUSTODY_REPORT_VERSION && report.kind == CUSTODY_KIND;
    if !version_ok {
        errors.push(format!(
            "unsupported custody report version/kind {}/{} (expected {CUSTODY_REPORT_VERSION}/{CUSTODY_KIND})",
            report.version, report.kind
        ));
    }
    let payload = unsigned_payload(report)?;
    let digest = blake3_hex(&payload);
    let digest_valid = report.report_blake3.as_deref() == Some(digest.as_str());
    if !digest_valid {
        errors.push(format!(
            "report digest mismatch: document says {}, payload hashes to {digest}",
            report.report_blake3.as_deref().unwrap_or("none")
        ));
    }
    let mut signature_valid = false;
    let mut signer = None;
    match &report.signature {
        None => errors.push("report is unsigned".to_string()),
        Some(hex) => {
            let trusted = trusted_signers(vault_dir)?;
            match hex_decode(hex)
                .map_err(|error| VaultError::Corrupt(format!("custody signature: {error}")))
                .and_then(|bytes| verify_manifest_signature(&payload, &bytes, &trusted))
            {
                Ok(key) => {
                    let key_hex = key.public_key_hex();
                    if report
                        .signer
                        .as_deref()
                        .is_some_and(|stored| stored != key_hex)
                    {
                        errors.push(format!(
                            "report signer field {} does not match signing key {key_hex}",
                            report.signer.as_deref().unwrap_or("none")
                        ));
                    } else {
                        signature_valid = true;
                        signer = Some(key_hex);
                    }
                }
                Err(error) => errors.push(format!("report signature: {error}")),
            }
        }
    }
    let head = catalog_anchor::read_catalog_head(vault_dir)?;
    let snapshot_present = head
        .snapshots
        .iter()
        .find(|entry| entry.seq == report.snapshot.seq);
    let snapshot_root_matches =
        snapshot_present.is_some_and(|entry| entry.root == report.snapshot.root);
    if snapshot_present.is_none() {
        errors.push(format!(
            "snapshot #{} is not present in the live vault catalog",
            report.snapshot.seq
        ));
    } else if !snapshot_root_matches {
        errors.push(format!(
            "snapshot #{} manifest root no longer matches the report",
            report.snapshot.seq
        ));
    }
    if let Ok(holds) = anomaly::list_holds(vault_dir) {
        if !holds.contains(&report.snapshot.seq) {
            warnings.push(format!(
                "snapshot #{} is not currently under a legal hold",
                report.snapshot.seq
            ));
        }
    }
    let ok = errors.is_empty()
        && version_ok
        && digest_valid
        && signature_valid
        && snapshot_present.is_some()
        && snapshot_root_matches;
    Ok(CustodyVerification {
        ok,
        version_ok,
        digest_valid,
        signature_valid,
        snapshot_present: snapshot_present.is_some(),
        snapshot_root_matches,
        signer,
        warnings,
        errors,
    })
}

/// Build a selective-disclosure proof for `path` in snapshot `seq`,
/// optionally carrying case bindings. The returned JSON value is a
/// valid `limnium prove-verify` proof document (extra `kind`/case
/// fields are ignored by the standard verifier).
///
/// # Errors
///
/// Returns an error for an unknown snapshot/path, malformed predicate,
/// or a case report bound to a different snapshot root.
pub fn build_proof(
    vault: &Vault,
    seq: u64,
    path: &str,
    predicates: &[String],
    content_hash: Option<&str>,
    binding: Option<&CustodyProofBinding>,
) -> Result<serde_json::Value> {
    let report = disclosure::prove_snapshot(vault, seq, path, predicates, content_hash)?;
    if let Some(binding) = binding {
        if let Some(root) = &binding.report_root {
            if root != &report.document.root {
                return Err(VaultError::InvalidInput(format!(
                    "case report snapshot root {root} does not match proof root {}",
                    report.document.root
                )));
            }
        }
        if let Some(bound_seq) = binding.report_seq {
            if bound_seq != seq {
                return Err(VaultError::InvalidInput(format!(
                    "case report is for snapshot #{bound_seq}, proof is for snapshot #{seq}"
                )));
            }
        }
    }
    let mut value = serde_json::to_value(&report.document)?;
    if let Some(object) = value.as_object_mut() {
        object.insert(
            "kind".to_string(),
            serde_json::Value::String(CUSTODY_PROOF_KIND.to_string()),
        );
        if let Some(binding) = binding {
            if let Some(case_id) = &binding.case_id {
                object.insert(
                    "case_id".to_string(),
                    serde_json::Value::String(case_id.clone()),
                );
            }
            if let Some(report_blake3) = &binding.report_blake3 {
                object.insert(
                    "case_report_blake3".to_string(),
                    serde_json::Value::String(report_blake3.clone()),
                );
            }
        }
    }
    Ok(value)
}

/// Human-readable Markdown rendering of a custody report.
#[must_use]
pub fn render_markdown(report: &CustodyReport) -> String {
    let title = report.case_id.as_deref().map_or_else(
        || format!("Snapshot #{}", report.snapshot.seq),
        str::to_string,
    );
    let mut out = String::new();
    let _ = writeln!(out, "# Chain-of-custody report — {title}");
    let _ = writeln!(out);
    let _ = writeln!(out, "- Generated: {}", iso8601_utc(report.generated_ms));
    let _ = writeln!(out, "- Snapshot: #{}", report.snapshot.seq);
    let _ = writeln!(out, "- Manifest root: `{}`", report.snapshot.root);
    let _ = writeln!(out, "- Snapshot created: {}", report.snapshot.created_utc);
    let _ = writeln!(out, "- Source: `{}`", report.snapshot.source);
    let _ = writeln!(out, "- Tag: `{}`", report.snapshot.tag);
    let _ = writeln!(
        out,
        "- Entries: {} ({} files, {} directories, {} bytes)",
        report.entries.entries,
        report.entries.files,
        report.entries.directories,
        report.entries.bytes
    );
    let _ = writeln!(
        out,
        "- Listing digest (BLAKE3): `{}`",
        report.entries.listing_blake3
    );
    let _ = writeln!(
        out,
        "- Legal hold: {}",
        if report.holds.snapshot_held {
            "held"
        } else {
            "not held"
        }
    );
    let _ = writeln!(
        out,
        "- WORM: mode {} · {} active lock(s) · audit chain {}",
        report.worm.mode,
        report.worm.active_locks,
        if report.worm.audit_chain_valid {
            "valid"
        } else {
            "not valid"
        }
    );
    let _ = writeln!(
        out,
        "- Catalog anchor: {} ({})",
        if report.anchor.present {
            if report.anchor.ok {
                "ok"
            } else {
                "failed"
            }
        } else {
            "absent"
        },
        report.anchor.status
    );
    let _ = writeln!(out, "- Witness receipts: {}", report.witness_receipts);
    if let Some(anchor) = &report.storage_anchor {
        let _ = writeln!(
            out,
            "- Storage anchor: {} ({})",
            anchor.status,
            if anchor.ok { "ok" } else { "failed" }
        );
    }
    if let Some(note) = &report.note {
        let _ = writeln!(out);
        let _ = writeln!(out, "> {note}");
    }
    if let Some(report_blake3) = &report.report_blake3 {
        let _ = writeln!(out);
        let _ = writeln!(out, "- Report digest (BLAKE3): `{report_blake3}`");
    }
    if let Some(signature) = &report.signature {
        let _ = writeln!(out, "- Signature: `{}`", compact(signature));
        if let Some(signer) = &report.signer {
            let _ = writeln!(out, "- Signer: `{signer}`");
        }
    } else {
        let _ = writeln!(out, "- Signature: unsigned");
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Verify with `limnium custody verify <report.json>` or a `limnium prove-verify` on a custody proof."
    );
    out
}

fn compact(text: &str) -> String {
    if text.len() <= 24 {
        text.to_string()
    } else {
        format!("{}…", &text[..24])
    }
}

/// Helper for untrusted JSON parsing of a report with a helpful error.
///
/// # Errors
///
/// Returns an error when the JSON is malformed.
pub fn parse_report(bytes: &[u8]) -> Result<CustodyReport> {
    serde_json::from_slice(bytes)
        .map_err(|error| VaultError::Corrupt(format!("custody report JSON: {error}")))
}

/// BLAKE3 digest of the report's unsigned payload (convenience for
/// callers that do not want to clone the document).
///
/// # Errors
///
/// Returns an error when serialization fails.
pub fn report_digest(report: &CustodyReport) -> Result<String> {
    Ok(vaultkeys::blake3_hex(&unsigned_payload(report)?))
}
