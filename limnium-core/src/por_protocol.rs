//! Engine-backed Proof-of-Retrievability over LMSK v2 frame commitments
//! (#201, `limnifs_core::por`).
//!
//! A challenge names a fresh 32-byte seed and, per LMSK v2 drop, the
//! frame indices derived from `(seed, drop_id, frame_count, n)`. The
//! holder (`respond`) decodes exactly the challenged frames; the verifier
//! (`verify`) checks each returned plaintext against the container
//! footer's `BLAKE3(frame_plaintext)` commitment without decoding a frame.
//! All cryptography and wire types come from the engine: this module only
//! selects vault drops, loads their local slab copies and wraps the
//! engine documents for the CLI and the daemon maintenance window.
//!
//! Scope limits (mirrored from the engine):
//! - LMSK v2 only: monolithic drops, LMSK v1 containers and sealed (AEAD)
//!   drops are skipped by `challenge` and rejected by `respond`/`verify`.
//! - Local `file:` slab copies only: the engine `SlabStore` reads mmap'd
//!   local slabs. Remote-only drops are reported as skipped (explicit
//!   `--drops` naming a remote-only drop is refused).
//! - A pass proves possession at challenge time; it is a spot check, not
//!   a retention proof. There is no provider request and no retrieval
//!   cost (`local_only: true`, `provider_requests: 0`).

use std::collections::{BTreeMap, BTreeSet};

use limnifs_core::por::{self, ChallengeSet, FrameResponse, PorSeed, PorVerdict, POR_SEED_LEN};
use limnifs_core::verify as engine_verify;
use limnifs_format::DropId;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::por::hex;
use crate::vault::Vault;

/// Version of Limnium's `PoR` response document (`limnifs-por-response-v1`).
pub const POR_RESPONSE_VERSION: u8 = 1;
/// Default challenged frames per drop (`por challenge --frames`).
pub const DEFAULT_FRAMES_PER_DROP: usize = 8;

/// Result of building a challenge over vault drops.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PorChallengeOutcome {
    /// The engine challenge document (version, seed, per-drop indices).
    pub challenge: ChallengeSet,
    /// Drops in the selection scope (snapshot universe or explicit ids).
    pub scope_drops: usize,
    /// Drops in the challenge document (LMSK v2, local, challengeable).
    pub challengeable_drops: usize,
    /// Drops skipped because they are not LMSK v2 or not local.
    pub skipped_drops: usize,
    /// Total frame indices challenged across all drops.
    pub frames_challenged: usize,
    /// `PoR` reads only local `file:` slab copies (zero provider requests).
    pub local_only: bool,
}

/// One drop's response frames in [`PorResponseSet`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PorDropResponse {
    /// Challenged drop id (64 lowercase hex).
    pub drop_id: String,
    /// Engine frame responses (index + full plaintext).
    pub frames: Vec<FrameResponse>,
}

/// Limnium's `PoR` response document: the challenge seed plus each
/// challenged drop's frames (engine `FrameResponse` JSON encoding).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PorResponseSet {
    pub version: u8,
    /// Seed the responses answer (64 lowercase hex); must match the
    /// challenge document.
    pub seed: String,
    pub drops: Vec<PorDropResponse>,
}

/// One drop's verification verdict (engine `PorVerdict` fields flattened).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PorVerifyDrop {
    /// Drop id (64 lowercase hex).
    pub drop_id: String,
    /// True when every challenged frame verified.
    pub ok: bool,
    /// Engine verdict: verified count, failed indices, plaintext bytes.
    #[serde(flatten)]
    pub verdict: PorVerdict,
}

/// Result of verifying a `PoR` response against its challenge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PorVerifyReport {
    /// True when every challenged frame of every drop verified.
    pub ok: bool,
    /// Challenge seed (64 lowercase hex) — replayable for a finding.
    pub seed: String,
    pub drops: Vec<PorVerifyDrop>,
    pub frames_verified: usize,
    pub failed_frames: usize,
    pub plaintext_bytes: u64,
    /// Verification read only local vault slabs (no network cost).
    pub local_only: bool,
    /// Provider requests issued (always 0 for local `PoR`).
    pub provider_requests: u64,
}

/// Combined outcome of an in-process sampled challenge/respond/verify
/// pass (used by the daemon maintenance window).
#[derive(Clone, Debug)]
pub struct PorSampledOutcome {
    pub challenge: PorChallengeOutcome,
    pub report: PorVerifyReport,
    /// Drop ids actually challenged (coverage-ledger input).
    pub drops: Vec<DropId>,
}

/// Parse a drop id from 64 hex characters (optional `0x` prefix) or the
/// multihash text form `b3:<base32>`.
///
/// # Errors
///
/// [`VaultError::InvalidInput`] for a malformed id.
pub fn parse_drop_id(text: &str) -> Result<DropId> {
    let trimmed = text.trim();
    if let Some(id) = DropId::parse_text(trimmed) {
        return Ok(id);
    }
    let raw = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if raw.len() != 64 {
        return Err(VaultError::InvalidInput(format!(
            "invalid drop id `{text}` (expected 64 hex characters or b3:<base32>)"
        )));
    }
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        let pair = raw
            .get(index * 2..index * 2 + 2)
            .ok_or_else(|| VaultError::InvalidInput(format!("invalid drop id `{text}`")))?;
        *byte = u8::from_str_radix(pair, 16)
            .map_err(|_| VaultError::InvalidInput(format!("invalid drop id `{text}`")))?;
    }
    Ok(DropId::from_bytes(bytes))
}

/// Parse a 32-byte `PoR` seed from 64 hex characters (optional `0x`).
///
/// # Errors
///
/// [`VaultError::InvalidInput`] for a malformed seed.
pub fn parse_seed(text: &str) -> Result<PorSeed> {
    let raw = text.trim().strip_prefix("0x").unwrap_or(text.trim());
    if raw.len() != POR_SEED_LEN * 2 {
        return Err(VaultError::InvalidInput(format!(
            "invalid PoR seed `{text}` (expected {} hex characters)",
            POR_SEED_LEN * 2
        )));
    }
    let mut seed = [0u8; POR_SEED_LEN];
    for (index, byte) in seed.iter_mut().enumerate() {
        let pair = raw
            .get(index * 2..index * 2 + 2)
            .ok_or_else(|| VaultError::InvalidInput(format!("invalid PoR seed `{text}`")))?;
        *byte = u8::from_str_radix(pair, 16)
            .map_err(|_| VaultError::InvalidInput(format!("invalid PoR seed `{text}`")))?;
    }
    Ok(seed)
}

/// A fresh unpredictable 32-byte challenge seed from the OS CSPRNG.
///
/// # Errors
///
/// [`VaultError::Corrupt`] when the OS random source fails.
pub fn random_seed() -> Result<PorSeed> {
    let mut seed = [0u8; POR_SEED_LEN];
    getrandom::getrandom(&mut seed)
        .map_err(|error| VaultError::Corrupt(format!("PoR seed CSPRNG failed: {error}")))?;
    Ok(seed)
}

/// Deterministic seed for a maintenance cycle (`SplitMix64` fill). The
/// seed is recorded in the report so a finding can be replayed; the
/// daemon calls `random_seed()` for an interactive challenge.
#[must_use]
pub fn seed_from_cycle(cycle: u64) -> PorSeed {
    let mut state = cycle.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut seed = [0u8; POR_SEED_LEN];
    for chunk in seed.chunks_mut(8) {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        chunk.copy_from_slice(&state.to_le_bytes());
    }
    seed
}

/// A 64-bit sampling seed derived from the first 8 bytes of `seed`.
#[must_use]
pub fn sampling_seed(seed: &PorSeed) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&seed[..8]);
    u64::from_le_bytes(raw)
}

/// Build an engine `ChallengeSet` over vault drops.
///
/// `drops: Some(ids)` challenges exactly those drops (deduplicated,
/// sorted); `drops: None` uses snapshot `seq`'s drop universe (default
/// latest) and optional deterministic `sample` `(seed, count)`.
/// `frames_per_drop` must be at least 1. Drops that are not LMSK v2 or
/// have no local slab copy are reported in `skipped_drops`.
///
/// # Errors
///
/// [`VaultError::InvalidInput`] for empty scope/zero frames/invalid
/// combinations, [`VaultError::Corrupt`] for a malformed container
/// footer, and engine errors for a missing local slab.
pub fn challenge(
    vault: &Vault,
    seq: Option<u64>,
    drops: Option<&[DropId]>,
    sample: Option<(u64, usize)>,
    seed: &PorSeed,
    frames_per_drop: usize,
) -> Result<PorChallengeOutcome> {
    if frames_per_drop == 0 {
        return Err(VaultError::InvalidInput(
            "frames per drop must be at least 1".to_string(),
        ));
    }
    if drops.is_some() && sample.is_some() {
        return Err(VaultError::InvalidInput(
            "choose either explicit --drops or --sample, not both".to_string(),
        ));
    }
    let explicit = drops.is_some();
    let mut scope: Vec<DropId> = if let Some(ids) = drops {
        if ids.is_empty() {
            return Err(VaultError::InvalidInput(
                "at least one drop id is required".to_string(),
            ));
        }
        let mut ids = ids.to_vec();
        ids.sort_unstable();
        ids.dedup();
        for id in &ids {
            if !vault.has_drop(id) {
                return Err(VaultError::InvalidInput(format!(
                    "drop {} is not registered in this vault",
                    id.to_text()
                )));
            }
        }
        ids
    } else {
        let universe = vault.snapshot_drop_ids(seq)?;
        if universe.is_empty() {
            return Err(VaultError::InvalidInput(
                "vault has no snapshot drops to challenge (take a snapshot first)".to_string(),
            ));
        }
        match sample {
            Some((sample_seed, count)) => {
                if count == 0 {
                    return Err(VaultError::InvalidInput(
                        "sample count must be at least 1".to_string(),
                    ));
                }
                let selected = engine_verify::sample_plan(sample_seed, universe.len(), count);
                selected.into_iter().map(|index| universe[index]).collect()
            }
            None => universe,
        }
    };
    scope.sort_unstable();
    scope.dedup();
    let (store, local_drops) = vault.local_slab_store_for_drops(&scope)?;
    if explicit && local_drops.len() != scope.len() {
        let missing: Vec<String> = scope
            .iter()
            .filter(|id| !local_drops.contains(id))
            .map(|id| id.to_text())
            .collect();
        return Err(VaultError::InvalidInput(format!(
            "drop(s) have no local slab copy (remote-only slabs are not challengeable): {}",
            missing.join(", ")
        )));
    }
    let mut challengeable = Vec::new();
    for drop_id in &local_drops {
        if por::frame_layout(&store, drop_id.as_bytes())?.is_some() {
            challengeable.push(*drop_id);
        }
    }
    challengeable.sort_unstable();
    let challenge = por::challenge_set(&store, &challengeable, seed, frames_per_drop)?;
    let frames_challenged = challenge.drops.iter().map(|drop| drop.indices.len()).sum();
    Ok(PorChallengeOutcome {
        scope_drops: scope.len(),
        challengeable_drops: challenge.drops.len(),
        skipped_drops: scope.len().saturating_sub(challenge.drops.len()),
        frames_challenged,
        challenge,
        local_only: true,
    })
}

/// Holder side: answer every challenged drop with the requested frame
/// plaintexts (engine `por::respond`, one frame decode per index).
///
/// # Errors
///
/// Propagates [`ChallengeSet::validate`] errors and engine
/// `respond` errors (absent drop, non-v2 container, out-of-range index,
/// frame commitment mismatch).
pub fn respond(vault: &Vault, challenge: &ChallengeSet) -> Result<PorResponseSet> {
    challenge.validate()?;
    let ids: Vec<DropId> = challenge.drops.iter().map(|drop| drop.drop_id).collect();
    let (store, _local) = vault.local_slab_store_for_drops(&ids)?;
    let mut drops = Vec::with_capacity(challenge.drops.len());
    for challenged in &challenge.drops {
        let frames = por::respond(&store, challenged.drop_id.as_bytes(), &challenged.indices)?;
        drops.push(PorDropResponse {
            drop_id: hex(challenged.drop_id.as_bytes()),
            frames,
        });
    }
    Ok(PorResponseSet {
        version: POR_RESPONSE_VERSION,
        seed: hex(&challenge.seed),
        drops,
    })
}

/// Verifier side: check a response document against a challenge using
/// only the LMSK v2 footer commitments and BLAKE3 over the returned
/// plaintexts (engine `por::verify_response`, zero frame decodes).
///
/// # Errors
///
/// [`VaultError::InvalidInput`] for a version/seed/drop-set mismatch;
/// engine errors for a structural response mismatch or a non-v2 drop.
pub fn verify(
    vault: &Vault,
    challenge: &ChallengeSet,
    response: &PorResponseSet,
) -> Result<PorVerifyReport> {
    challenge.validate()?;
    if response.version != POR_RESPONSE_VERSION {
        return Err(VaultError::InvalidInput(format!(
            "unsupported PoR response version {} (expected {POR_RESPONSE_VERSION})",
            response.version
        )));
    }
    let seed_hex = hex(&challenge.seed);
    if response.seed != seed_hex {
        return Err(VaultError::InvalidInput(
            "PoR response seed does not match the challenge seed".to_string(),
        ));
    }
    let mut by_drop: BTreeMap<&str, &PorDropResponse> = BTreeMap::new();
    for drop in &response.drops {
        if by_drop.insert(drop.drop_id.as_str(), drop).is_some() {
            return Err(VaultError::InvalidInput(format!(
                "PoR response repeats drop {}",
                drop.drop_id
            )));
        }
    }
    let ids: Vec<DropId> = challenge.drops.iter().map(|drop| drop.drop_id).collect();
    let (store, _local) = vault.local_slab_store_for_drops(&ids)?;
    let mut drops = Vec::with_capacity(challenge.drops.len());
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut frames_verified = 0usize;
    let mut failed_frames = 0usize;
    let mut plaintext_bytes = 0u64;
    for challenged in &challenge.drops {
        let drop_hex = hex(challenged.drop_id.as_bytes());
        if !seen.insert(drop_hex.clone()) {
            return Err(VaultError::InvalidInput(format!(
                "PoR challenge repeats drop {drop_hex}"
            )));
        }
        let Some(answer) = by_drop.get(drop_hex.as_str()) else {
            return Err(VaultError::InvalidInput(format!(
                "PoR response omits challenged drop {drop_hex}"
            )));
        };
        let verdict = por::verify_response(
            &store,
            challenged.drop_id.as_bytes(),
            &challenged.indices,
            &answer.frames,
        )?;
        let ok = verdict.is_ok();
        frames_verified += verdict.verified;
        failed_frames += verdict.failed_frames.len();
        plaintext_bytes += verdict.plaintext_bytes;
        drops.push(PorVerifyDrop {
            drop_id: drop_hex,
            ok,
            verdict,
        });
    }
    if seen.len() != by_drop.len() {
        let extra = by_drop
            .keys()
            .find(|id| !seen.contains(**id))
            .copied()
            .unwrap_or("?");
        return Err(VaultError::InvalidInput(format!(
            "PoR response includes unchallenged drop {extra}"
        )));
    }
    Ok(PorVerifyReport {
        ok: failed_frames == 0 && drops.iter().all(|drop| drop.ok),
        seed: seed_hex,
        drops,
        frames_verified,
        failed_frames,
        plaintext_bytes,
        local_only: true,
        provider_requests: 0,
    })
}

/// Run a deterministic sampled challenge → respond → verify pass
/// entirely in-process (daemon maintenance window). The sample is
/// drawn from the latest snapshot's (or `seq`'s) drop universe using
/// `seed`; non-LMSK-v2 and remote-only drops are skipped.
///
/// # Errors
///
/// Propagates [`challenge`], [`respond`] and [`verify`] errors.
pub fn sampled(
    vault: &Vault,
    seq: Option<u64>,
    seed: &PorSeed,
    sample_drops: usize,
    frames_per_drop: usize,
) -> Result<PorSampledOutcome> {
    let challenge_outcome = challenge(
        vault,
        seq,
        None,
        Some((sampling_seed(seed), sample_drops)),
        seed,
        frames_per_drop,
    )?;
    let response = respond(vault, &challenge_outcome.challenge)?;
    let report = verify(vault, &challenge_outcome.challenge, &response)?;
    let drops = challenge_outcome
        .challenge
        .drops
        .iter()
        .map(|drop| drop.drop_id)
        .collect();
    Ok(PorSampledOutcome {
        challenge: challenge_outcome,
        report,
        drops,
    })
}

/// Serialize a challenge document (engine `por-v1.schema.json`
/// `ChallengeSet`) to pretty JSON.
///
/// # Errors
///
/// Propagates serialization errors.
pub fn challenge_json(challenge: &ChallengeSet) -> Result<String> {
    serde_json::to_string_pretty(challenge).map_err(VaultError::from)
}

/// Parse a challenge document, failing closed on an unknown version.
///
/// # Errors
///
/// [`VaultError::Json`] for malformed JSON and
/// [`VaultError::Core`] for an unsupported version.
pub fn parse_challenge_json(bytes: &[u8]) -> Result<ChallengeSet> {
    let challenge: ChallengeSet = serde_json::from_slice(bytes)?;
    challenge.validate()?;
    Ok(challenge)
}

/// Serialize a response document to pretty JSON.
///
/// # Errors
///
/// Propagates serialization errors.
pub fn response_json(response: &PorResponseSet) -> Result<String> {
    serde_json::to_string_pretty(response).map_err(VaultError::from)
}

/// Parse a response document.
///
/// # Errors
///
/// [`VaultError::Json`] for malformed JSON.
pub fn parse_response_json(bytes: &[u8]) -> Result<PorResponseSet> {
    Ok(serde_json::from_slice(bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_round_trips_and_cycle_seeds_are_distinct() {
        let text = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let seed = parse_seed(text).expect("seed");
        assert_eq!(hex(&seed), text);
        assert!(parse_seed("abcd").is_err());
        assert!(parse_seed(&"zz".repeat(32)).is_err());
        assert_ne!(seed_from_cycle(1), seed_from_cycle(2));
        assert_eq!(seed_from_cycle(7), seed_from_cycle(7));
    }

    #[test]
    fn drop_ids_parse_from_hex_and_b3_text() {
        let bytes = [0xABu8; 32];
        let id = DropId::from_bytes(bytes);
        assert_eq!(parse_drop_id(&hex(&bytes)).expect("hex"), id);
        assert_eq!(
            parse_drop_id(&hex(&bytes).to_uppercase()).expect("upper"),
            id
        );
        assert_eq!(parse_drop_id(&id.to_text()).expect("b3"), id);
        assert!(parse_drop_id("not-a-drop").is_err());
    }
}
