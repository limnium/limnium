//! Multi-provider redundancy policy, fault-domain-aware placement,
//! 3-2-1 compliance audit, restore planning, and parity regeneration
//! (#21).
//!
//! A vault's redundancy policy lives in `<vault>/redundancy.json`:
//! the modelled provider set (name, failure domain, media class,
//! local flag, Object Lock capability), the topology, the object-lock
//! setting for snapshot manifests, and the modelled placement
//! inventory (which provider holds each slab replica or Reed-Solomon
//! shard).
//!
//! This module is deliberately provider-SDK free: providers are
//! abstract records. The provider layer (#2 tiered locator, #20
//! providers) materialises the plan by uploading slab files and `.ec`
//! shards and reporting back the actual inventory; the planner,
//! audit, and restore plan here are pure functions over that model.
//!
//! **Object-lock immutability.** Set `object_lock.mode` to
//! `governance` or `compliance` (with `retention_days`): snapshot
//! manifests on providers flagged `object_lock` must be uploaded with
//! the provider's bucket Object Lock (S3 Object Lock / B2 Object
//! Lock) so history cannot be deleted or rewritten by ransomware. The
//! flag is policy metadata consumed by the provider layer — no cloud
//! SDK is required here.
//!
//! **Parity regeneration** has two documented paths:
//!
//! - *parity-from-data*: a lost or damaged `.ec` sidecar is re-encoded
//!   from the healthy data slab (`SlabParitySet::encode`).
//! - *parity-from-parity*: a lost slab (or shard set) is rebuilt from
//!   any `>= k` surviving shards — data or parity — via
//!   [`reconstruct_slab_from_shards`], without re-reading the lost
//!   data slabs; the parity bundle is then re-encoded from the
//!   reconstructed bytes. The provider layer distributes the `k + m`
//!   shards according to the planner, so losing one provider still
//!   leaves at least `k` shards for reconstruction.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use limnifs_core::ec_repair::{repair_shards, DegradedSlab, SlabParitySet};
use limnifs_format::SlabId;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};

/// Redundancy policy file under the vault directory.
pub const REDUNDANCY_FILE: &str = "redundancy.json";

const CONFIG_VERSION: u32 = 1;

/// One modelled provider. Nothing here touches a network: the
/// provider layer (#2/#20) maps these names to real transports.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Provider {
    /// Unique provider name (e.g. `local`, `b2`, `r2`, `s3-deep`).
    pub name: String,
    /// Failure domain that fails as a unit: a provider account,
    /// region, or the local machine (`local`).
    pub failure_domain: String,
    /// Media / storage class: `local`, `object`, `cold-archive`, ...
    pub media: String,
    /// Local/on-prem copy (counts toward the 3-2-1 "local" rule).
    #[serde(default)]
    pub local: bool,
    /// Provider supports S3/B2-compatible Object Lock for snapshot
    /// manifests (immutability flag; consumed by the provider layer).
    #[serde(default)]
    pub object_lock: bool,
}

impl Provider {
    /// True when the provider is a local copy: explicit `local` flag
    /// or media class `local`.
    #[must_use]
    pub fn is_local(&self) -> bool {
        self.local || self.media.eq_ignore_ascii_case("local")
    }
}

/// Redundancy topology.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Topology {
    /// N full replicas, each in a distinct failure domain.
    Mirror { replicas: usize },
    /// `k` data shards + `m` Reed-Solomon parity shards per slab, with
    /// parity placed in a failure domain distinct from the data
    /// shards and no failure domain holding more than `m` shards.
    StripeParity { k: u8, m: u8 },
    /// A hot replica plus a cold-archive replica per slab.
    Tiered { hot: String, cold: String },
    /// Every slab has >= 3 copies on >= 2 media classes, including a
    /// local copy and an offsite copy, across >= 2 failure domains.
    ThreeTwoOne,
}

impl Topology {
    /// Short stable name for reports.
    #[must_use]
    pub fn kind_name(&self) -> &'static str {
        match self {
            Topology::Mirror { .. } => "mirror",
            Topology::StripeParity { .. } => "stripe-parity",
            Topology::Tiered { .. } => "tiered",
            Topology::ThreeTwoOne => "three-two-one",
        }
    }
}

/// Object-lock mode for snapshot manifests.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ObjectLockMode {
    /// No lock requested.
    #[default]
    None,
    /// Governance mode: privileged principals may bypass the lock.
    Governance,
    /// Compliance mode: nobody may delete the locked manifest before
    /// the retention window expires.
    Compliance,
}

impl ObjectLockMode {
    /// Parse `none` | `governance` | `compliance`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] on an unknown mode name.
    pub fn parse(text: &str) -> Result<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "none" | "" => Ok(Self::None),
            "governance" => Ok(Self::Governance),
            "compliance" => Ok(Self::Compliance),
            other => Err(VaultError::Corrupt(format!(
                "unknown object-lock mode `{other}` (none | governance | compliance)"
            ))),
        }
    }
}

/// Object-lock immutability setting for snapshot manifests.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObjectLockPolicy {
    #[serde(default)]
    pub mode: ObjectLockMode,
    /// Retention window applied to locked snapshot manifests, in days.
    #[serde(default)]
    pub retention_days: u32,
}

/// One placement of a slab on a provider.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Placement {
    /// Provider name (must exist in [`RedundancyConfig::providers`]).
    pub provider: String,
    /// Reed-Solomon shard index for `stripe-parity` placements:
    /// `0..k` data shards, `k..k+m` parity shards. `None` = a full
    /// slab replica (mirror / tiered / 3-2-1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shard: Option<u16>,
}

/// The modelled providers holding one slab.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlabPlacement {
    /// Slab key: lowercase hex of the 40-byte `SlabId`.
    pub slab: String,
    pub placements: Vec<Placement>,
}

/// The persisted policy (`<vault>/redundancy.json`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RedundancyConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    pub providers: Vec<Provider>,
    pub topology: Topology,
    #[serde(default)]
    pub object_lock: ObjectLockPolicy,
    /// Modelled placement inventory. `limnium redundancy set` fills
    /// this from the planner for the vault's current slabs; the
    /// provider layer (#2/#20) keeps it in sync with real uploads.
    #[serde(default)]
    pub placements: Vec<SlabPlacement>,
}

fn default_version() -> u32 {
    CONFIG_VERSION
}

/// Lowercase hex of a slab's 40-byte id — the stable placement key.
#[must_use]
pub fn slab_key(id: &SlabId) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = id.to_bytes();
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Path of the redundancy policy file.
#[must_use]
pub fn config_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(REDUNDANCY_FILE)
}

/// Load the redundancy policy, or `None` when none is configured.
///
/// # Errors
///
/// Propagates I/O and JSON errors from the policy file.
pub fn load_config(vault_dir: &Path) -> Result<Option<RedundancyConfig>> {
    let path = config_path(vault_dir);
    if !path.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(&path)?;
    Ok(Some(serde_json::from_str(&text)?))
}

/// Persist the redundancy policy atomically (temp + rename).
///
/// # Errors
///
/// Propagates I/O and JSON errors.
pub fn save_config(vault_dir: &Path, config: &RedundancyConfig) -> Result<()> {
    let path = config_path(vault_dir);
    let tmp = path.with_extension("tmp");
    let text = serde_json::to_string_pretty(config)?;
    fs::write(&tmp, text)?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

/// Parse a CLI topology name plus its parameters into a [`Topology`].
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] on an unknown name or invalid
/// parameters.
pub fn parse_topology(
    name: &str,
    replicas: Option<usize>,
    k: Option<u8>,
    m: Option<u8>,
    hot: Option<&str>,
    cold: Option<&str>,
) -> Result<Topology> {
    let normalized = name.trim().to_ascii_lowercase();
    let topology = match normalized.as_str() {
        "mirror" => Topology::Mirror {
            replicas: replicas.unwrap_or(3),
        },
        "stripe+parity" | "stripe-parity" | "stripe_parity" | "stripe" => Topology::StripeParity {
            k: k.unwrap_or(4),
            m: m.unwrap_or(2),
        },
        "tiered" => Topology::Tiered {
            hot: hot
                .filter(|s| !s.is_empty())
                .ok_or_else(|| VaultError::Corrupt("tiered: --hot PROVIDER is required".into()))?
                .to_string(),
            cold: cold
                .filter(|s| !s.is_empty())
                .ok_or_else(|| VaultError::Corrupt("tiered: --cold PROVIDER is required".into()))?
                .to_string(),
        },
        "3-2-1" | "three-two-one" | "three_two_one" | "321" => Topology::ThreeTwoOne,
        other => {
            return Err(VaultError::Corrupt(format!(
                "unknown topology `{other}` (mirror | stripe-parity | tiered | three-two-one)"
            )));
        }
    };
    validate_topology(&topology)?;
    Ok(topology)
}

/// Validate topology parameters.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] on out-of-range parameters.
pub fn validate_topology(topology: &Topology) -> Result<()> {
    match topology {
        Topology::Mirror { replicas } => {
            if *replicas == 0 {
                return Err(VaultError::Corrupt(
                    "mirror: replicas must be >= 1".to_string(),
                ));
            }
        }
        Topology::StripeParity { k, m } => {
            if *k == 0 || *m == 0 || usize::from(*k) + usize::from(*m) > 255 {
                return Err(VaultError::Corrupt(format!(
                    "stripe-parity: invalid k={k}, m={m} (need k>=1, m>=1, k+m<=255)"
                )));
            }
        }
        Topology::Tiered { hot, cold } => {
            if hot == cold {
                return Err(VaultError::Corrupt(
                    "tiered: hot and cold providers must be distinct".to_string(),
                ));
            }
        }
        Topology::ThreeTwoOne => {}
    }
    Ok(())
}

/// Parse a provider spec `name:domain:media[:local][:object-lock]`.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] on a malformed spec.
pub fn parse_provider_spec(spec: &str) -> Result<Provider> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() < 3 || parts[..3].iter().any(|p| p.is_empty()) {
        return Err(VaultError::Corrupt(format!(
            "invalid provider spec `{spec}` (expected name:domain:media[:local][:object-lock])"
        )));
    }
    let mut provider = Provider {
        name: parts[0].to_string(),
        failure_domain: parts[1].to_string(),
        media: parts[2].to_string(),
        local: parts[2].eq_ignore_ascii_case("local"),
        object_lock: false,
    };
    for flag in &parts[3..] {
        match *flag {
            "local" => provider.local = true,
            "object-lock" => provider.object_lock = true,
            other => {
                return Err(VaultError::Corrupt(format!(
                    "unknown provider flag `{other}` in `{spec}` (local | object-lock)"
                )));
            }
        }
    }
    Ok(provider)
}

fn validate_providers(providers: &[Provider]) -> Result<()> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for p in providers {
        if p.name.is_empty() || p.failure_domain.is_empty() || p.media.is_empty() {
            return Err(VaultError::Corrupt(format!(
                "provider `{}` has an empty name, failure domain, or media",
                p.name
            )));
        }
        if !seen.insert(p.name.as_str()) {
            return Err(VaultError::Corrupt(format!(
                "duplicate provider name `{}`",
                p.name
            )));
        }
    }
    Ok(())
}

/// Compute a deterministic placement plan for `slabs` under `topology`
/// over `providers`.
///
/// The plan is fault-domain aware:
/// - mirror: `replicas` providers in distinct failure domains;
/// - stripe+parity: data shards and parity shards in disjoint failure
///   domains, and no failure domain holds more than `m` shards, so
///   losing any one provider leaves at least `k` shards;
/// - tiered: one replica on `hot`, one on `cold`;
/// - 3-2-1: three providers satisfying the 3-2-1 automaton.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] when the provider set cannot satisfy
/// the topology.
pub fn plan_placements(
    providers: &[Provider],
    topology: &Topology,
    slabs: &[String],
) -> Result<Vec<SlabPlacement>> {
    validate_providers(providers)?;
    validate_topology(topology)?;
    let template = match topology {
        Topology::Mirror { replicas } => mirror_template(providers, *replicas)?,
        Topology::StripeParity { k, m } => stripe_parity_template(providers, *k, *m)?,
        Topology::Tiered { hot, cold } => tiered_template(providers, hot, cold)?,
        Topology::ThreeTwoOne => three_two_one_template(providers)?,
    };
    let mut keys: Vec<String> = slabs.to_vec();
    keys.sort_unstable();
    keys.dedup();
    Ok(keys
        .into_iter()
        .map(|slab| SlabPlacement {
            slab,
            placements: template.clone(),
        })
        .collect())
}

fn sorted_providers(providers: &[Provider]) -> Vec<&Provider> {
    let mut sorted: Vec<&Provider> = providers.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    sorted
}

fn mirror_template(providers: &[Provider], replicas: usize) -> Result<Vec<Placement>> {
    let mut chosen = Vec::with_capacity(replicas);
    let mut domains: BTreeSet<String> = BTreeSet::new();
    for p in sorted_providers(providers) {
        if domains.insert(p.failure_domain.clone()) {
            chosen.push(Placement {
                provider: p.name.clone(),
                shard: None,
            });
            if chosen.len() == replicas {
                break;
            }
        }
    }
    if chosen.len() < replicas {
        let available = providers
            .iter()
            .map(|p| p.failure_domain.as_str())
            .collect::<BTreeSet<_>>()
            .len();
        return Err(VaultError::Corrupt(format!(
            "mirror: need {replicas} distinct failure domains, have {available}"
        )));
    }
    Ok(chosen)
}

fn stripe_parity_template(providers: &[Provider], k: u8, m: u8) -> Result<Vec<Placement>> {
    let ku = usize::from(k);
    let mu = usize::from(m);
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for p in sorted_providers(providers) {
        groups
            .entry(p.failure_domain.clone())
            .or_default()
            .push(p.name.clone());
    }
    let domains: Vec<String> = groups.keys().cloned().collect();
    let data_domains_needed = ku.div_ceil(mu);
    if domains.len() < data_domains_needed + 1 {
        return Err(VaultError::Corrupt(format!(
            "stripe-parity: k={k}, m={m} needs at least {} failure domains \
             (ceil(k/m) data + 1 parity), have {}",
            data_domains_needed + 1,
            domains.len()
        )));
    }
    let data_domain_count = ku.min(domains.len() - 1);
    let mut placements = Vec::with_capacity(ku + mu);
    for i in 0..ku {
        let domain = &domains[i % data_domain_count];
        let hosts = &groups[domain];
        let provider = hosts[(i / data_domain_count) % hosts.len()].clone();
        placements.push(Placement {
            provider,
            shard: Some(u16::try_from(i).expect("k <= 255")),
        });
    }
    let parity_domains = &domains[data_domain_count..];
    for j in 0..mu {
        let domain = &parity_domains[j % parity_domains.len()];
        let hosts = &groups[domain];
        let provider = hosts[(j / parity_domains.len()) % hosts.len()].clone();
        placements.push(Placement {
            provider,
            shard: Some(u16::try_from(ku + j).expect("k + m <= 255")),
        });
    }
    Ok(placements)
}

fn tiered_template(providers: &[Provider], hot: &str, cold: &str) -> Result<Vec<Placement>> {
    if !providers.iter().any(|p| p.name == hot) {
        return Err(VaultError::Corrupt(format!(
            "tiered: hot provider `{hot}` is not defined"
        )));
    }
    if !providers.iter().any(|p| p.name == cold) {
        return Err(VaultError::Corrupt(format!(
            "tiered: cold provider `{cold}` is not defined"
        )));
    }
    Ok(vec![
        Placement {
            provider: hot.to_string(),
            shard: None,
        },
        Placement {
            provider: cold.to_string(),
            shard: None,
        },
    ])
}

fn three_two_one_subset_ok(subset: &[&Provider]) -> bool {
    let media: BTreeSet<&str> = subset.iter().map(|p| p.media.as_str()).collect();
    let domains: BTreeSet<&str> = subset.iter().map(|p| p.failure_domain.as_str()).collect();
    let local = subset.iter().filter(|p| p.is_local()).count();
    media.len() >= 2 && domains.len() >= 2 && local >= 1 && local < subset.len()
}

fn three_two_one_template(providers: &[Provider]) -> Result<Vec<Placement>> {
    let sorted = sorted_providers(providers);
    for i in 0..sorted.len() {
        for j in (i + 1)..sorted.len() {
            for k in (j + 1)..sorted.len() {
                let subset = [sorted[i], sorted[j], sorted[k]];
                if three_two_one_subset_ok(&subset) {
                    return Ok(subset
                        .iter()
                        .map(|p| Placement {
                            provider: p.name.clone(),
                            shard: None,
                        })
                        .collect());
                }
            }
        }
    }
    Err(VaultError::Corrupt(format!(
        "3-2-1: no 3 providers cover 2 media classes, a local + offsite copy, \
         and 2 failure domains (have {} provider(s))",
        providers.len()
    )))
}

/// A non-compliant slab with the reasons it failed the policy.
#[derive(Clone, Debug, Serialize)]
pub struct NonCompliantSlab {
    pub slab: String,
    pub reasons: Vec<String>,
}

/// Outcome of `limnium redundancy audit`.
#[derive(Clone, Debug, Serialize)]
pub struct RedundancyAuditReport {
    pub topology: String,
    pub providers: usize,
    pub slabs: usize,
    pub compliant: usize,
    pub non_compliant: Vec<NonCompliantSlab>,
    pub object_lock: ObjectLockPolicy,
}

/// Audit a live slab set against the configured topology.
#[must_use]
pub fn audit(config: &RedundancyConfig, slab_keys: &[String]) -> RedundancyAuditReport {
    let placements: BTreeMap<&str, &SlabPlacement> = config
        .placements
        .iter()
        .map(|p| (p.slab.as_str(), p))
        .collect();
    let mut keys: Vec<String> = slab_keys.to_vec();
    keys.sort_unstable();
    keys.dedup();
    let mut non_compliant = Vec::new();
    for slab in &keys {
        let mut reasons = match placements.get(slab.as_str()) {
            None => vec!["no placement recorded".to_string()],
            Some(p) => slab_reasons(&config.topology, p, &config.providers),
        };
        reasons.sort();
        reasons.dedup();
        if !reasons.is_empty() {
            non_compliant.push(NonCompliantSlab {
                slab: slab.clone(),
                reasons,
            });
        }
    }
    RedundancyAuditReport {
        topology: config.topology.kind_name().to_string(),
        providers: config.providers.len(),
        slabs: keys.len(),
        compliant: keys.len() - non_compliant.len(),
        non_compliant,
        object_lock: config.object_lock.clone(),
    }
}

fn slab_reasons(
    topology: &Topology,
    placement: &SlabPlacement,
    providers: &[Provider],
) -> Vec<String> {
    match topology {
        Topology::Mirror { replicas } => mirror_reasons(*replicas, placement, providers),
        Topology::StripeParity { k, m } => stripe_parity_reasons(*k, *m, placement, providers),
        Topology::Tiered { hot, cold } => tiered_reasons(hot, cold, placement, providers),
        Topology::ThreeTwoOne => three_two_one_reasons(placement, providers),
    }
}

fn replica_providers<'a>(
    placement: &SlabPlacement,
    providers: &'a [Provider],
    reasons: &mut Vec<String>,
) -> Vec<&'a Provider> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut out = Vec::new();
    for p in &placement.placements {
        if p.shard.is_some() {
            reasons.push(format!(
                "shard placement on `{}` is not a full replica",
                p.provider
            ));
            continue;
        }
        let Some(provider) = providers.iter().find(|x| x.name == p.provider) else {
            reasons.push(format!("unknown provider `{}`", p.provider));
            continue;
        };
        if seen.insert(provider.name.as_str()) {
            out.push(provider);
        }
    }
    out
}

fn mirror_reasons(
    replicas: usize,
    placement: &SlabPlacement,
    providers: &[Provider],
) -> Vec<String> {
    let mut reasons = Vec::new();
    let found = replica_providers(placement, providers, &mut reasons);
    if found.len() < replicas {
        reasons.push(format!(
            "has {} replica(s), mirror requires {replicas}",
            found.len()
        ));
    }
    let domains: BTreeSet<&str> = found.iter().map(|p| p.failure_domain.as_str()).collect();
    if domains.len() < replicas {
        reasons.push(format!(
            "replicas span {} failure domain(s), mirror requires {replicas}",
            domains.len()
        ));
    }
    reasons
}

fn stripe_parity_reasons(
    k: u8,
    m: u8,
    placement: &SlabPlacement,
    providers: &[Provider],
) -> Vec<String> {
    let mut reasons = Vec::new();
    let ku = usize::from(k);
    let mu = usize::from(m);
    let total = ku + mu;
    let mut by_shard: BTreeMap<usize, Vec<&Provider>> = BTreeMap::new();
    for p in &placement.placements {
        let Some(provider) = providers.iter().find(|x| x.name == p.provider) else {
            reasons.push(format!("unknown provider `{}`", p.provider));
            continue;
        };
        let Some(shard) = p.shard else {
            reasons.push(format!("placement on `{}` has no shard index", p.provider));
            continue;
        };
        let idx = usize::from(shard);
        if idx >= total {
            reasons.push(format!(
                "shard {idx} is out of range for k={k}, m={m} (0..{total})"
            ));
            continue;
        }
        by_shard.entry(idx).or_default().push(provider);
    }
    let missing: Vec<String> = (0..total)
        .filter(|i| !by_shard.contains_key(i))
        .map(|i| i.to_string())
        .collect();
    if !missing.is_empty() {
        reasons.push(format!("missing shard(s) {}", missing.join(",")));
    }
    let data_domains: BTreeSet<&str> = by_shard
        .iter()
        .filter(|(i, _)| **i < ku)
        .flat_map(|(_, ps)| ps.iter().map(|p| p.failure_domain.as_str()))
        .collect();
    let parity_domains: BTreeSet<&str> = by_shard
        .iter()
        .filter(|(i, _)| **i >= ku)
        .flat_map(|(_, ps)| ps.iter().map(|p| p.failure_domain.as_str()))
        .collect();
    let shared: Vec<&str> = data_domains
        .intersection(&parity_domains)
        .copied()
        .collect();
    if !shared.is_empty() {
        reasons.push(format!(
            "parity shares failure domain(s) {} with data",
            shared.join(",")
        ));
    }
    let mut domain_shards: BTreeMap<&str, BTreeSet<usize>> = BTreeMap::new();
    for (idx, ps) in &by_shard {
        for p in ps {
            domain_shards
                .entry(p.failure_domain.as_str())
                .or_default()
                .insert(*idx);
        }
    }
    for (domain, shards) in &domain_shards {
        if shards.len() > mu {
            reasons.push(format!(
                "failure domain `{domain}` holds {} shard(s), more than m={m}",
                shards.len()
            ));
        }
    }
    reasons
}

fn tiered_reasons(
    hot: &str,
    cold: &str,
    placement: &SlabPlacement,
    providers: &[Provider],
) -> Vec<String> {
    let mut reasons = Vec::new();
    for name in [hot, cold] {
        if !providers.iter().any(|p| p.name == name) {
            reasons.push(format!("tiered provider `{name}` is not defined"));
        }
    }
    let has = |name: &str| {
        placement
            .placements
            .iter()
            .any(|p| p.shard.is_none() && p.provider == name)
    };
    if !has(hot) {
        reasons.push(format!("missing hot replica on `{hot}`"));
    }
    if !has(cold) {
        reasons.push(format!("missing cold archive replica on `{cold}`"));
    }
    for p in &placement.placements {
        if p.shard.is_some() {
            reasons.push(format!(
                "shard placement on `{}` is not a full replica",
                p.provider
            ));
        } else if !providers.iter().any(|x| x.name == p.provider) {
            reasons.push(format!("unknown provider `{}`", p.provider));
        }
    }
    reasons
}

fn three_two_one_reasons(placement: &SlabPlacement, providers: &[Provider]) -> Vec<String> {
    let mut reasons = Vec::new();
    let found = replica_providers(placement, providers, &mut reasons);
    let copies = found.len();
    let media: BTreeSet<&str> = found.iter().map(|p| p.media.as_str()).collect();
    let domains: BTreeSet<&str> = found.iter().map(|p| p.failure_domain.as_str()).collect();
    let local = found.iter().any(|p| p.is_local());
    let offsite = found.iter().any(|p| !p.is_local());
    if copies < 3 {
        reasons.push(format!("has {copies} copies, 3-2-1 requires at least 3"));
    }
    if media.len() < 2 {
        reasons.push(format!(
            "copies span {} media class(es), 3-2-1 requires at least 2",
            media.len()
        ));
    }
    if !local {
        reasons.push("no local copy".to_string());
    }
    if !offsite {
        reasons.push("no offsite (non-local) copy".to_string());
    }
    if domains.len() < 2 {
        reasons.push(format!(
            "copies span {} failure domain(s), 3-2-1 requires at least 2",
            domains.len()
        ));
    }
    reasons
}

/// What restoring one slab requires after a provider loss.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum RestoreAction {
    /// Read the slab directly from a live replica provider.
    Replica { provider: String },
    /// Reconstruct the slab from `>= k` surviving Reed-Solomon shards.
    Reconstruct {
        available_shards: Vec<u16>,
        missing_shards: Vec<u16>,
    },
    /// Not enough surviving copies or shards.
    Unrecoverable {
        available_shards: Vec<u16>,
        needed: usize,
    },
}

/// Restore action for one slab.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct SlabRestorePlan {
    pub slab: String,
    #[serde(flatten)]
    pub action: RestoreAction,
}

/// Restore plan under one or more failed providers.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RestorePlan {
    pub failed_providers: Vec<String>,
    pub restorable: usize,
    pub unrecoverable: Vec<String>,
    pub slabs: Vec<SlabRestorePlan>,
}

/// Compute the restore plan for `slab_keys` when `failed_providers`
/// are unavailable. Pure function over the modelled placement layout.
#[must_use]
pub fn restore_plan(
    config: &RedundancyConfig,
    slab_keys: &[String],
    failed_providers: &[String],
) -> RestorePlan {
    let failed: BTreeSet<&str> = failed_providers.iter().map(String::as_str).collect();
    let placements: BTreeMap<&str, &SlabPlacement> = config
        .placements
        .iter()
        .map(|p| (p.slab.as_str(), p))
        .collect();
    let mut keys: Vec<String> = slab_keys.to_vec();
    keys.sort_unstable();
    keys.dedup();
    let mut slabs = Vec::with_capacity(keys.len());
    let mut unrecoverable = Vec::new();
    for slab in &keys {
        let action = match placements.get(slab.as_str()) {
            None => RestoreAction::Unrecoverable {
                available_shards: Vec::new(),
                needed: 1,
            },
            Some(p) => slab_restore_action(&config.topology, p, &config.providers, &failed),
        };
        let is_unrecoverable = matches!(action, RestoreAction::Unrecoverable { .. });
        if is_unrecoverable {
            unrecoverable.push(slab.clone());
        }
        slabs.push(SlabRestorePlan {
            slab: slab.clone(),
            action,
        });
    }
    let mut failed_sorted: Vec<String> = failed_providers.to_vec();
    failed_sorted.sort_unstable();
    failed_sorted.dedup();
    RestorePlan {
        failed_providers: failed_sorted,
        restorable: slabs.len() - unrecoverable.len(),
        unrecoverable,
        slabs,
    }
}

fn slab_restore_action(
    topology: &Topology,
    placement: &SlabPlacement,
    providers: &[Provider],
    failed: &BTreeSet<&str>,
) -> RestoreAction {
    let alive =
        |name: &str| -> bool { !failed.contains(name) && providers.iter().any(|p| p.name == name) };
    if let Topology::StripeParity { k, m } = topology {
        let ku = usize::from(*k);
        let total = ku + usize::from(*m);
        let mut available: BTreeSet<u16> = BTreeSet::new();
        for p in &placement.placements {
            if !alive(&p.provider) {
                continue;
            }
            let Some(shard) = p.shard else {
                continue;
            };
            if usize::from(shard) < total {
                available.insert(shard);
            }
        }
        if available.len() >= ku {
            let available_shards: Vec<u16> = available.iter().copied().collect();
            let missing_shards: Vec<u16> = (0..u16::try_from(total).expect("k+m <= 255"))
                .filter(|i| !available.contains(i))
                .collect();
            return RestoreAction::Reconstruct {
                available_shards,
                missing_shards,
            };
        }
        return RestoreAction::Unrecoverable {
            available_shards: available.into_iter().collect(),
            needed: ku,
        };
    }
    let mut replicas: Vec<&Placement> = placement
        .placements
        .iter()
        .filter(|p| p.shard.is_none())
        .collect();
    replicas.sort_by(|a, b| a.provider.cmp(&b.provider));
    if let Some(p) = replicas.into_iter().find(|p| alive(&p.provider)) {
        return RestoreAction::Replica {
            provider: p.provider.clone(),
        };
    }
    RestoreAction::Unrecoverable {
        available_shards: Vec::new(),
        needed: 1,
    }
}

/// Split slab bytes into the engine's `k` zero-padded data shards
/// (`shard_len = ceil(len / k).max(1)`), matching
/// `SlabParitySet::encode`.
#[must_use]
pub fn split_slab_shards(slab_bytes: &[u8], k: u8) -> (usize, Vec<Vec<u8>>) {
    let ku = usize::from(k).max(1);
    let shard_len = slab_bytes.len().div_ceil(ku).max(1);
    let mut shards = Vec::with_capacity(ku);
    for i in 0..ku {
        let start = (i * shard_len).min(slab_bytes.len());
        let end = ((i + 1) * shard_len).min(slab_bytes.len());
        let mut shard = vec![0u8; shard_len];
        shard[..end - start].copy_from_slice(&slab_bytes[start..end]);
        shards.push(shard);
    }
    (shard_len, shards)
}

/// All `k + m` shards of a slab (data shards `0..k`, then parity
/// shards `k..k+m`) from healthy slab bytes and its `.ec` parity set.
#[must_use]
pub fn all_slab_shards(slab_bytes: &[u8], parity: &SlabParitySet) -> BTreeMap<u16, Vec<u8>> {
    let (_, data) = split_slab_shards(slab_bytes, parity.k);
    let mut out = BTreeMap::new();
    for (i, shard) in data.into_iter().enumerate() {
        out.insert(u16::try_from(i).expect("shard index fits u16"), shard);
    }
    for (j, shard) in parity.parity_shards.iter().enumerate() {
        let idx = u16::try_from(usize::from(parity.k) + j).expect("shard index fits u16");
        out.insert(idx, shard.clone());
    }
    out
}

/// Reconstruct canonical slab bytes from any `>= k` surviving shards
/// (`0..k` data, `k..k+m` parity) — the parity-from-parity regeneration
/// path. Never reads the lost data slabs.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] when fewer than `k` shards survive,
/// shard indices are out of range, shard lengths disagree, or
/// Reed-Solomon decoding fails.
pub fn reconstruct_slab_from_shards(
    shards: &BTreeMap<u16, Vec<u8>>,
    k: u8,
    m: u8,
    orig_len: u64,
) -> Result<Vec<u8>> {
    let ku = usize::from(k);
    let mu = usize::from(m);
    if ku == 0 || mu == 0 || ku + mu > 255 {
        return Err(VaultError::Corrupt(format!(
            "invalid RS parameters k={k}, m={m}"
        )));
    }
    if shards.len() < ku {
        return Err(VaultError::Corrupt(format!(
            "parity reconstruction needs at least k={ku} surviving shards, have {}",
            shards.len()
        )));
    }
    let mut shard_len: Option<usize> = None;
    for (idx, bytes) in shards {
        if usize::from(*idx) >= ku + mu {
            return Err(VaultError::Corrupt(format!(
                "shard index {idx} out of range for k={k}, m={m}"
            )));
        }
        match shard_len {
            None => shard_len = Some(bytes.len()),
            Some(len) if len != bytes.len() => {
                return Err(VaultError::Corrupt(
                    "surviving shards disagree on length".to_string(),
                ));
            }
            _ => {}
        }
    }
    let mut data_shards: Vec<Option<&[u8]>> = vec![None; ku];
    let mut parity_shards: Vec<Option<&[u8]>> = vec![None; mu];
    for (idx, bytes) in shards {
        let i = usize::from(*idx);
        if i < ku {
            data_shards[i] = Some(bytes.as_slice());
        } else {
            parity_shards[i - ku] = Some(bytes.as_slice());
        }
    }
    let degraded = DegradedSlab {
        data_shards,
        parity_shards,
        k: ku,
        m: mu,
    };
    let repaired = repair_shards(&degraded)
        .map_err(|e| VaultError::Corrupt(format!("parity reconstruction failed: {e}")))?;
    let mut out = Vec::new();
    for shard in &repaired.data_shards {
        out.extend_from_slice(shard);
    }
    let target = usize::try_from(orig_len).unwrap_or(usize::MAX);
    if out.len() < target {
        return Err(VaultError::Corrupt(format!(
            "reconstructed slab is {} bytes, expected {target}",
            out.len()
        )));
    }
    out.truncate(target);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use limnifs_core::ec_repair::repair_slab_bytes;

    fn slab_id(n: u64) -> SlabId {
        let mut hash = [0u8; 32];
        hash[..8].copy_from_slice(&n.to_le_bytes());
        hash[8] = 0x5A;
        SlabId::new(n, hash)
    }

    fn key(n: u64) -> String {
        slab_key(&slab_id(n))
    }

    fn provider(name: &str, domain: &str, media: &str, local: bool) -> Provider {
        Provider {
            name: name.to_string(),
            failure_domain: domain.to_string(),
            media: media.to_string(),
            local,
            object_lock: false,
        }
    }

    fn replica(name: &str) -> Placement {
        Placement {
            provider: name.to_string(),
            shard: None,
        }
    }

    fn sample_bytes(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| ((i * 31 + usize::from(seed) * 7 + 3) % 251) as u8)
            .collect()
    }

    #[test]
    fn mirror_plan_spans_distinct_failure_domains() {
        let providers = vec![
            provider("local", "local", "nvme", true),
            provider("b2-a", "b2", "object", false),
            provider("b2-b", "b2", "object", false),
            provider("r2", "r2", "object", false),
        ];
        let topology = Topology::Mirror { replicas: 3 };
        let keys = vec![key(1), key(2)];
        let plan = plan_placements(&providers, &topology, &keys).expect("plan");
        assert_eq!(plan.len(), 2);
        let mut names: Vec<&str> = plan[0]
            .placements
            .iter()
            .map(|p| p.provider.as_str())
            .collect();
        names.sort_unstable();
        assert_eq!(names, vec!["b2-a", "local", "r2"]);

        let config = RedundancyConfig {
            version: 1,
            providers: providers.clone(),
            topology: topology.clone(),
            object_lock: ObjectLockPolicy::default(),
            placements: plan,
        };
        let report = audit(&config, &keys);
        assert_eq!(report.compliant, 2, "{report:?}");
        assert!(
            report.non_compliant.is_empty(),
            "{:?}",
            report.non_compliant
        );

        // Too few distinct domains -> planner refuses.
        let few = vec![
            provider("a", "d1", "object", false),
            provider("b", "d1", "object", false),
        ];
        assert!(plan_placements(&few, &topology, &keys).is_err());
    }

    #[test]
    fn three_two_one_audit_flags_every_non_compliant_slab() {
        let providers = vec![
            provider("local", "local", "nvme", true),
            provider("b2", "b2-acct", "object", false),
            provider("r2", "r2-acct", "object", false),
        ];
        let good = vec![replica("local"), replica("b2"), replica("r2")];
        let missing_local = vec![replica("b2"), replica("r2")];
        let two_copies = vec![replica("local"), replica("b2")];
        let duplicate_provider = vec![replica("local"), replica("local"), replica("b2")];
        let keys = vec![key(1), key(2), key(3), key(4), key(5)];
        let config = RedundancyConfig {
            version: 1,
            providers,
            topology: Topology::ThreeTwoOne,
            object_lock: ObjectLockPolicy::default(),
            placements: vec![
                SlabPlacement {
                    slab: key(1),
                    placements: good,
                },
                SlabPlacement {
                    slab: key(2),
                    placements: missing_local,
                },
                SlabPlacement {
                    slab: key(3),
                    placements: two_copies,
                },
                SlabPlacement {
                    slab: key(4),
                    placements: duplicate_provider,
                },
                // slab(5) has no placement at all.
            ],
        };
        let report = audit(&config, &keys);
        assert_eq!(report.slabs, 5);
        assert_eq!(report.compliant, 1, "{report:?}");
        assert_eq!(report.non_compliant.len(), 4, "{report:?}");
        let flagged: Vec<&str> = report
            .non_compliant
            .iter()
            .map(|s| s.slab.as_str())
            .collect();
        for k in [key(2), key(3), key(4), key(5)] {
            assert!(flagged.contains(&k.as_str()), "missing {k}: {flagged:?}");
        }
        let missing_local_report = report
            .non_compliant
            .iter()
            .find(|s| s.slab == key(2))
            .expect("slab 2");
        assert!(missing_local_report
            .reasons
            .iter()
            .any(|r| r.contains("no local copy")));
    }

    #[test]
    fn three_two_one_planner_requires_local_and_two_media() {
        let providers = vec![
            provider("local", "local", "nvme", true),
            provider("b2", "b2-acct", "object", false),
            provider("r2", "r2-acct", "object", false),
        ];
        let plan =
            plan_placements(&providers, &Topology::ThreeTwoOne, &[key(9)]).expect("plan 321");
        assert_eq!(plan[0].placements.len(), 3);

        let same_media = vec![
            provider("local", "local", "object", true),
            provider("b2", "b2-acct", "object", false),
            provider("r2", "r2-acct", "object", false),
        ];
        assert!(plan_placements(&same_media, &Topology::ThreeTwoOne, &[key(9)]).is_err());
    }

    #[test]
    fn stripe_parity_plan_survives_any_provider_loss() {
        let providers = vec![
            provider("a", "domain-a", "object", false),
            provider("b", "domain-b", "object", false),
            provider("c", "domain-c", "object", false),
        ];
        let topology = Topology::StripeParity { k: 4, m: 2 };
        let keys = vec![key(1), key(2), key(3)];
        let plan = plan_placements(&providers, &topology, &keys).expect("plan");
        let config = RedundancyConfig {
            version: 1,
            providers: providers.clone(),
            topology,
            object_lock: ObjectLockPolicy::default(),
            placements: plan,
        };
        let report = audit(&config, &keys);
        assert!(
            report.non_compliant.is_empty(),
            "{:?}",
            report.non_compliant
        );

        for p in &providers {
            let restore = restore_plan(&config, &keys, std::slice::from_ref(&p.name));
            assert_eq!(
                restore.unrecoverable.len(),
                0,
                "provider {} loss broke restore: {:?}",
                p.name,
                restore.unrecoverable
            );
            assert_eq!(restore.restorable, keys.len());
            for slab in &restore.slabs {
                match &slab.action {
                    RestoreAction::Reconstruct {
                        available_shards,
                        missing_shards,
                    } => {
                        assert!(available_shards.len() >= 4, "{available_shards:?}");
                        assert!(!missing_shards.is_empty(), "{missing_shards:?}");
                    }
                    other => panic!("expected reconstruct for stripe-parity, got {other:?}"),
                }
            }
        }

        // Losing all providers is unrecoverable.
        let all_failed: Vec<String> = providers.iter().map(|p| p.name.clone()).collect();
        let dead = restore_plan(&config, &keys, &all_failed);
        assert_eq!(dead.unrecoverable.len(), keys.len());
        assert_eq!(dead.restorable, 0);
    }

    #[test]
    fn stripe_parity_audit_rejects_parity_in_data_domain() {
        let providers = vec![
            provider("a", "domain-a", "object", false),
            provider("b", "domain-b", "object", false),
        ];
        let mut placements = Vec::new();
        for shard in 0..4u16 {
            placements.push(Placement {
                provider: "a".into(),
                shard: Some(shard),
            });
        }
        for shard in 4..6u16 {
            placements.push(Placement {
                provider: "a".into(),
                shard: Some(shard),
            });
        }
        let config = RedundancyConfig {
            version: 1,
            providers,
            topology: Topology::StripeParity { k: 4, m: 2 },
            object_lock: ObjectLockPolicy::default(),
            placements: vec![SlabPlacement {
                slab: key(1),
                placements,
            }],
        };
        let report = audit(&config, &[key(1)]);
        assert_eq!(report.compliant, 0);
        assert!(report.non_compliant[0]
            .reasons
            .iter()
            .any(|r| r.contains("shares failure domain")));
        assert!(report.non_compliant[0]
            .reasons
            .iter()
            .any(|r| r.contains("more than m")));
    }

    #[test]
    fn tiered_plan_and_audit() {
        let providers = vec![
            provider("local", "local", "nvme", true),
            provider("b2", "b2-acct", "object", false),
            provider("deep", "aws", "cold-archive", false),
        ];
        let topology = Topology::Tiered {
            hot: "b2".into(),
            cold: "deep".into(),
        };
        let keys = vec![key(1)];
        let plan = plan_placements(&providers, &topology, &keys).expect("tiered plan");
        let config = RedundancyConfig {
            version: 1,
            providers: providers.clone(),
            topology,
            object_lock: ObjectLockPolicy::default(),
            placements: plan,
        };
        let report = audit(&config, &keys);
        assert_eq!(report.compliant, 1, "{report:?}");
        // Killing either tier keeps the slab restorable from the other.
        for failed in ["b2", "deep"] {
            let restore = restore_plan(&config, &keys, &[failed.to_string()]);
            assert_eq!(restore.restorable, 1, "{restore:?}");
            assert!(matches!(
                restore.slabs[0].action,
                RestoreAction::Replica { .. }
            ));
        }
    }

    #[test]
    fn two_of_ten_parity_recovers_from_ten_percent_shard_loss() {
        // 10 total shards, 2 parity (k=8, m=2): losing any 10% of the
        // shards (1 of 10) is recovered byte-exactly.
        let slab = sample_bytes(64 * 1024 + 123, 9);
        let id = slab_id(42);
        let parity = SlabParitySet::encode(id, &slab, 8, 2).expect("encode");
        assert_eq!(parity.k + parity.m, 10);
        let all = all_slab_shards(&slab, &parity);

        for lost in 0..10u16 {
            let mut survivors = all.clone();
            survivors.remove(&lost);
            let rebuilt =
                reconstruct_slab_from_shards(&survivors, 8, 2, slab.len() as u64).expect("rebuild");
            assert_eq!(rebuilt, slab, "lost shard {lost}");
        }

        // Direct ec_repair path: corrupt 10% of the shards (one data
        // shard), repair_slab_bytes reconstructs it byte-exactly.
        let mut damaged = slab.clone();
        let shard_len = parity.shard_len;
        damaged[0] ^= 0xFF;
        assert_ne!(damaged[..shard_len], slab[..shard_len]);
        let outcome = repair_slab_bytes(Some(&damaged), &parity).expect("repair");
        assert_eq!(outcome.slab_bytes, slab);
        assert_eq!(outcome.reconstructed, vec![0]);
        assert!(outcome.reconstructed.len() <= usize::from(parity.m));
    }

    #[test]
    fn parity_regeneration_from_parity_restores_policy_without_data_slabs() {
        // k=2, m=2: the whole data slab file can be lost and the `.ec`
        // sidecar alone (two parity shards = k shards) reconstructs it.
        let slab = sample_bytes(48 * 1024 + 7, 3);
        let id = slab_id(7);
        let parity = SlabParitySet::encode(id, &slab, 2, 2).expect("encode");
        let all = all_slab_shards(&slab, &parity);
        let parity_only: BTreeMap<u16, Vec<u8>> = all
            .iter()
            .filter(|(idx, _)| **idx >= 2)
            .map(|(idx, bytes)| (*idx, bytes.clone()))
            .collect();
        assert_eq!(parity_only.len(), 2);
        let rebuilt =
            reconstruct_slab_from_shards(&parity_only, 2, 2, slab.len() as u64).expect("rebuild");
        assert_eq!(rebuilt, slab, "parity-from-parity without data shards");
        let reencoded = SlabParitySet::encode(id, &rebuilt, 2, 2).expect("re-encode");
        assert_eq!(reencoded, parity, "regenerated parity restores the set");

        // The engine's sidecar-driven repair path agrees: missing slab
        // file is rebuilt from the sidecar alone.
        let outcome = repair_slab_bytes(None, &parity).expect("repair from sidecar");
        assert_eq!(outcome.slab_bytes, slab);
        assert_eq!(outcome.reconstructed.len(), 2);

        // k=4, m=2: losing a provider that held 2 data shards is
        // reconstructed from the 4 surviving shards, and re-encoding
        // restores the exact parity bundle (policy restored).
        let slab4 = sample_bytes(40 * 1024, 5);
        let parity4 = SlabParitySet::encode(id, &slab4, 4, 2).expect("encode");
        let all4 = all_slab_shards(&slab4, &parity4);
        let survivors: BTreeMap<u16, Vec<u8>> = all4
            .iter()
            .filter(|(idx, _)| **idx >= 2)
            .map(|(idx, bytes)| (*idx, bytes.clone()))
            .collect();
        assert_eq!(survivors.len(), 4);
        let rebuilt4 =
            reconstruct_slab_from_shards(&survivors, 4, 2, slab4.len() as u64).expect("rebuild");
        assert_eq!(rebuilt4, slab4);
        assert_eq!(
            SlabParitySet::encode(id, &rebuilt4, 4, 2).expect("re-encode"),
            parity4
        );
    }

    #[test]
    fn provider_spec_and_topology_parsing() {
        let p = parse_provider_spec("b2:b2-acct:object:object-lock").expect("spec");
        assert_eq!(p.name, "b2");
        assert_eq!(p.failure_domain, "b2-acct");
        assert_eq!(p.media, "object");
        assert!(!p.local);
        assert!(p.object_lock);

        let local = parse_provider_spec("local:local:nvme:local").expect("local spec");
        assert!(local.is_local());
        assert!(parse_provider_spec("bad").is_err());
        assert!(parse_provider_spec("a:b:c:nope").is_err());

        let mirror = parse_topology("mirror", Some(2), None, None, None, None).expect("mirror");
        assert_eq!(mirror, Topology::Mirror { replicas: 2 });
        let sp =
            parse_topology("stripe+parity", None, Some(8), Some(2), None, None).expect("stripe");
        assert_eq!(sp, Topology::StripeParity { k: 8, m: 2 });
        let t321 = parse_topology("3-2-1", None, None, None, None, None).expect("321");
        assert_eq!(t321, Topology::ThreeTwoOne);
        assert!(parse_topology("tiered", None, None, None, None, None).is_err());
        assert!(parse_topology("nope", None, None, None, None, None).is_err());
        assert_eq!(
            ObjectLockMode::parse("compliance").expect("parse"),
            ObjectLockMode::Compliance
        );
        assert!(ObjectLockMode::parse("weird").is_err());
    }
}
