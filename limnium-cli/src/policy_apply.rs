//! Policy apply (#114): validate the declarative policy's guardrails and
//! map it onto the vault's existing configuration files.
//!
//! `policy.json` stays the authoritative document; applying it also
//! projects the policy onto the legacy readers (`daemon.json`,
//! `vault.toml`, `tier.json`, `cost.json`, `redundancy.json`) so every
//! existing command and the daemon's own schedule keep working. Every
//! write is atomic (temp + fsync + rename); a dry run computes the
//! complete plan without touching a single file.

use std::path::Path;

use serde::{Deserialize, Serialize};

use limnium_core::cost::{CostConfig, CONFIG_FILE as COST_CONFIG_FILE};
use limnium_core::notify::{AlertKind, NotificationConfig, WebhookConfig};
use limnium_core::policy::{
    redundancy_config_from_policy, GuardrailEvaluation, Policy, PolicyProjection, TierBytes,
    POLICY_FILE,
};
use limnium_core::redundancy::{RedundancyConfig, REDUNDANCY_FILE};
use limnium_core::tier::{TierConfig, TIER_CONFIG_FILE};
use limnium_core::vault_config::{VaultConfig, VAULT_CONFIG_FILE};
use limnium_core::{RateLimitConfig, RetentionPolicy, VaultError};

use crate::config::{CloudSyncSchedule, DaemonConfig, Source};

/// One mapped config file in an apply plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConfigChange {
    /// Config file name inside the vault directory.
    pub file: String,
    /// `write` when the mapped bytes differ from the file on disk,
    /// `unchanged` otherwise.
    pub action: String,
    /// Deterministic one-line summary of the mapped values.
    pub summary: String,
}

/// Result of applying (or dry-run applying) a policy.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicyApplyReport {
    /// True only when the plan was persisted.
    pub applied: bool,
    pub dry_run: bool,
    pub policy: Policy,
    /// Every mapped config file with its change action and summary.
    pub changes: Vec<PolicyConfigChange>,
    /// Files actually written (empty on a dry run).
    pub written_files: Vec<String>,
    pub warnings: Vec<String>,
    pub projection: PolicyProjection,
    pub guardrails: GuardrailEvaluation,
}

/// One mapped file target (name + exact bytes to write).
#[derive(Clone, Debug)]
pub struct PolicyTarget {
    pub file: String,
    pub bytes: Vec<u8>,
    pub summary: String,
    pub changed: bool,
}

/// The complete, validated apply plan.
#[derive(Clone, Debug)]
pub struct PolicyApplyPlan {
    pub policy: Policy,
    pub daemon: DaemonConfig,
    pub tier_config: TierConfig,
    pub vault_config: VaultConfig,
    pub cost_config: CostConfig,
    pub redundancy: Option<RedundancyConfig>,
    pub targets: Vec<PolicyTarget>,
    pub warnings: Vec<String>,
    pub projection: PolicyProjection,
}

impl PolicyApplyPlan {
    /// Turn the plan into a serializable report.
    #[must_use]
    pub fn report(&self, dry_run: bool) -> PolicyApplyReport {
        let changes: Vec<PolicyConfigChange> = self
            .targets
            .iter()
            .map(|target| PolicyConfigChange {
                file: target.file.clone(),
                action: if target.changed {
                    "write".to_string()
                } else {
                    "unchanged".to_string()
                },
                summary: target.summary.clone(),
            })
            .collect();
        let written_files = if dry_run {
            Vec::new()
        } else {
            self.targets
                .iter()
                .filter(|target| target.changed)
                .map(|target| target.file.clone())
                .collect()
        };
        PolicyApplyReport {
            applied: !dry_run,
            dry_run,
            policy: self.policy.clone(),
            changes,
            written_files,
            warnings: self.warnings.clone(),
            projection: self.projection.clone(),
            guardrails: self.projection.guardrails.clone(),
        }
    }
}

/// Validate the policy and build every mapped config target without
/// writing anything. `current` is the vault's present tier footprint
/// (for the guardrail cost projection).
///
/// # Errors
///
/// Returns [`VaultError::PolicyRefused`] on a guardrail breach,
/// [`VaultError::Corrupt`] on invalid policy/config content or an
/// unresolvable secret reference, and I/O errors from reading the
/// existing config files.
#[allow(clippy::too_many_lines)] // linear per-target mapping + summary table
pub fn prepare_policy_apply(
    vault_dir: &Path,
    policy: &Policy,
    existing_daemon: &DaemonConfig,
    current: &TierBytes,
    now_ms: u64,
) -> limnium_core::Result<PolicyApplyPlan> {
    let projection = policy.validate_for_apply(current, now_ms)?;
    let mut warnings = Vec::new();
    let daemon = map_daemon_config(policy, existing_daemon, vault_dir, &mut warnings)?;
    let tier_config = policy.tier_config();
    tier_config.validate()?;
    let vault_config = map_vault_config(vault_dir, policy)?;
    let cost_config = CostConfig {
        providers: policy.placement.price_overrides.clone(),
        tier_providers: policy.placement.tier_providers.clone(),
    };
    let redundancy = redundancy_config_from_policy(policy);
    if redundancy.is_none() && !policy.placement.providers.is_empty() {
        warnings.push(
            "placement.providers are configured without a topology; redundancy.json was not \
             rewritten"
                .to_string(),
        );
    }

    let mut targets = Vec::new();
    push_target(
        vault_dir,
        &mut targets,
        VAULT_CONFIG_FILE,
        vault_config.render().into_bytes(),
        format!(
            "tiers hot_days={} warm_days={}",
            vault_config.tiers.hot_days, vault_config.tiers.warm_days
        ),
    );
    push_target(
        vault_dir,
        &mut targets,
        TIER_CONFIG_FILE,
        serde_json::to_string_pretty(&tier_config)?.into_bytes(),
        format!(
            "hot_slabs={} cold_class={} warm_days={} cold_days={} max_retrieval_tier={}",
            tier_config
                .hot_slabs
                .map_or_else(|| "none".to_string(), |value| value.to_string()),
            tier_config.cold_class,
            tier_config.horizons.warm_days,
            tier_config.horizons.cold_days,
            tier_config
                .max_retrieval_tier
                .map_or_else(|| "none".to_string(), |tier| tier.as_str().to_string()),
        ),
    );
    push_target(
        vault_dir,
        &mut targets,
        COST_CONFIG_FILE,
        serde_json::to_string_pretty(&cost_config)?.into_bytes(),
        format!(
            "tier_providers={} price_overrides={}",
            cost_config.tier_providers.len(),
            cost_config.providers.len()
        ),
    );
    if let Some(config) = &redundancy {
        push_target(
            vault_dir,
            &mut targets,
            REDUNDANCY_FILE,
            serde_json::to_string_pretty(config)?.into_bytes(),
            format!(
                "providers={} object_lock={}",
                config.providers.len(),
                match config.object_lock.mode {
                    limnium_core::redundancy::ObjectLockMode::None => "none",
                    limnium_core::redundancy::ObjectLockMode::Governance => "governance",
                    limnium_core::redundancy::ObjectLockMode::Compliance => "compliance",
                }
            ),
        );
    }
    let cloud_summary = daemon.cloud_sync.as_ref().map_or_else(
        || "disabled".to_string(),
        |schedule| {
            format!(
                "enabled providers={} every_secs={}",
                schedule.providers.join(","),
                schedule
                    .every_secs
                    .map_or_else(|| "snapshot".to_string(), |secs| format!("{secs}s"))
            )
        },
    );
    push_target(
        vault_dir,
        &mut targets,
        crate::config::CONFIG_FILE,
        serde_json::to_string_pretty(&daemon)?.into_bytes(),
        format!(
            "sources={} rpo_secs={} power_policy={} retention={} cloud_sync={} limits={} notifications={}",
            daemon.sources.len(),
            daemon.rpo_secs,
            daemon.power_policy,
            daemon
                .retention
                .as_ref()
                .map_or_else(|| "none".to_string(), |policy| format!("{policy:?}")),
            cloud_summary,
            if daemon.limits.is_unlimited() {
                "unlimited"
            } else {
                "configured"
            },
            daemon.notifications.webhooks.len(),
        ),
    );
    push_target(
        vault_dir,
        &mut targets,
        POLICY_FILE,
        policy.to_json()?.into_bytes(),
        format!(
            "version={} name={}",
            policy.version,
            policy.name.as_deref().unwrap_or("unnamed")
        ),
    );

    Ok(PolicyApplyPlan {
        policy: policy.clone(),
        daemon,
        tier_config,
        vault_config,
        cost_config,
        redundancy,
        targets,
        warnings,
        projection,
    })
}

fn push_target(
    vault_dir: &Path,
    targets: &mut Vec<PolicyTarget>,
    file: &str,
    bytes: Vec<u8>,
    summary: String,
) {
    let path = vault_dir.join(file);
    let changed = match std::fs::read(&path) {
        Ok(existing) => existing != bytes,
        Err(_) => true,
    };
    targets.push(PolicyTarget {
        file: file.to_string(),
        bytes,
        summary,
        changed,
    });
}

/// Persist every changed target atomically. If a write fails, previously
/// replaced files are restored to their previous bytes (best effort) and
/// the error is returned.
///
/// # Errors
///
/// Propagates I/O errors from [`limnium_core::vault::atomic_write`].
pub fn persist_policy_apply(
    vault_dir: &Path,
    plan: &PolicyApplyPlan,
) -> limnium_core::Result<Vec<String>> {
    let mut written: Vec<(std::path::PathBuf, Option<Vec<u8>>, String)> = Vec::new();
    for target in plan.targets.iter().filter(|target| target.changed) {
        let path = vault_dir.join(&target.file);
        let previous = std::fs::read(&path).ok();
        if let Err(error) = limnium_core::vault::atomic_write(&path, &target.bytes) {
            for (old_path, old_bytes, _) in written.iter().rev() {
                if let Some(bytes) = old_bytes {
                    let _ = limnium_core::vault::atomic_write(old_path, bytes);
                }
            }
            return Err(error);
        }
        written.push((path, previous, target.file.clone()));
    }
    Ok(written.into_iter().map(|(_, _, file)| file).collect())
}

/// Map the policy onto `daemon.json` fields, preserving legacy values the
/// policy does not describe (existing sources when the policy lists none,
/// existing legal holds, existing webhook config when `alerting.webhook_ref`
/// is unset, and existing cloud-sync tuning knobs).
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] when a secret reference cannot be
/// resolved or produces an invalid webhook URL, or a mapped limit fails
/// validation.
pub fn map_daemon_config(
    policy: &Policy,
    existing: &DaemonConfig,
    vault_dir: &Path,
    warnings: &mut Vec<String>,
) -> limnium_core::Result<DaemonConfig> {
    let mut next = existing.clone();
    if policy.sources.is_empty() {
        if !existing.sources.is_empty() {
            warnings.push(
                "policy has no sources; keeping the existing daemon.json sources".to_string(),
            );
        }
    } else {
        next.sources = policy
            .sources
            .iter()
            .filter(|source| source.enabled)
            .map(|source| {
                // Preserve per-source exclusions (#157) and command
                // hooks (#196) across policy applications for sources
                // that survive unchanged; policy JSON stays data-only.
                let current = existing.sources.iter().find(|current| {
                    current.path == source.path
                        || match (
                            std::fs::canonicalize(&current.path),
                            std::fs::canonicalize(&source.path),
                        ) {
                            (Ok(a), Ok(b)) => a == b,
                            _ => false,
                        }
                });
                Source {
                    path: source.path.clone(),
                    tag: source.tag.clone(),
                    exclusions: current.map_or_else(Default::default, |s| s.exclusions.clone()),
                    hooks: current.map_or_else(Default::default, |s| s.hooks.clone()),
                    linux: source.linux.clone(),
                    windows: source.windows.clone(),
                }
            })
            .collect();
        let disabled = policy.sources.iter().filter(|s| !s.enabled).count();
        if disabled > 0 {
            warnings.push(format!(
                "{disabled} disabled policy source(s) omitted from daemon.json sources"
            ));
        }
    }
    next.set_rpo(policy.schedule.rpo_secs);
    next.set_power_policy(policy.schedule.power_policy.clone());

    // Retention: policy is authoritative, but legal holds already pinned in
    // daemon.json (e.g. by the anomaly scanner) are never dropped silently.
    let retention = merged_retention(&policy.retention, existing.retention.as_ref());
    if retention.is_empty() && retention.hold.is_empty() {
        next.retention = None;
    } else {
        next.retention = Some(retention);
    }

    if let Some(signing_key) = &policy.encryption.signing_key {
        next.signing_key = Some(signing_key.clone());
    }
    if let Some(identity_key) = &policy.encryption.identity_key {
        next.identity_key = Some(identity_key.clone());
    }

    next.set_limits(map_limits(policy, existing)?);
    next.cloud_sync = map_cloud_sync(policy, existing, vault_dir, warnings);
    next.notifications = map_notifications(policy, existing, warnings)?;
    Ok(next)
}

fn map_vault_config(vault_dir: &Path, policy: &Policy) -> limnium_core::Result<VaultConfig> {
    let mut config = VaultConfig::load_or_default(vault_dir)?;
    config.tiers.hot_days = policy.tiers.hot_days;
    config.tiers.warm_days = policy.tiers.warm_days;
    config.validate()?;
    Ok(config)
}

/// Map the policy's bandwidth section onto `daemon.json` `limits`:
/// global caps, optional token-bucket `burst_bytes`, and every
/// `bandwidth.windows` entry — UTC day scope and per-window rate
/// overrides included (window kbps → bytes/s ×1000, matching the global
/// caps). `burst_bytes` is bytes already, so it maps verbatim when the
/// policy sets it and preserves the existing `daemon.json` value when
/// unset. A window with no rates maps to a pause window; a daily (or
/// all-seven-days) window maps to the day-unscoped form so legacy-shaped
/// `daemon.json` windows stay unchanged.
fn map_limits(policy: &Policy, existing: &DaemonConfig) -> limnium_core::Result<RateLimitConfig> {
    let mut pause_windows = Vec::with_capacity(policy.bandwidth.windows.len());
    for (index, window) in policy.bandwidth.windows.iter().enumerate() {
        let mut parsed =
            limnium_core::parse_pause_window(&format!("{}-{}", window.start, window.end)).map_err(
                |error| VaultError::Corrupt(format!("bandwidth.windows[{index}]: {error}")),
            )?;
        parsed.days = map_bandwidth_days(&window.days, index)?;
        parsed.upload_bps = window.upload_kbps.map(|kbps| kbps.saturating_mul(1_000));
        parsed.download_bps = window.download_kbps.map(|kbps| kbps.saturating_mul(1_000));
        pause_windows.push(parsed);
    }
    let limits = RateLimitConfig {
        upload_bps: policy
            .bandwidth
            .upload_kbps
            .map(|kbps| kbps.saturating_mul(1_000)),
        download_bps: policy
            .bandwidth
            .download_kbps
            .map(|kbps| kbps.saturating_mul(1_000)),
        burst_bytes: policy.bandwidth.burst_bytes.or(existing.limits.burst_bytes),
        pause_windows,
    };
    limits.validate()?;
    Ok(limits)
}

/// Map policy day names onto daemon window days: `daily` (or all seven
/// days) becomes an empty list (every day); otherwise the days are
/// sorted and deduplicated deterministically.
fn map_bandwidth_days(
    days: &[String],
    index: usize,
) -> limnium_core::Result<Vec<limnium_core::LimitDay>> {
    let mut mapped: Vec<limnium_core::LimitDay> = Vec::new();
    for day in days {
        let normalized = day.trim().to_ascii_lowercase();
        if normalized == "daily" {
            return Ok(Vec::new());
        }
        let Some(weekday) = limnium_core::LimitDay::parse(&normalized) else {
            return Err(VaultError::Corrupt(format!(
                "bandwidth.windows[{index}]: unknown day `{day}`"
            )));
        };
        if !mapped.contains(&weekday) {
            mapped.push(weekday);
        }
    }
    mapped.sort_unstable();
    if mapped.len() == 7 {
        return Ok(Vec::new());
    }
    Ok(mapped)
}

fn map_cloud_sync(
    policy: &Policy,
    existing: &DaemonConfig,
    vault_dir: &Path,
    warnings: &mut Vec<String>,
) -> Option<CloudSyncSchedule> {
    if !policy.cloud_sync.enabled {
        return None;
    }
    let endpoint = policy.cloud_sync.endpoint.as_deref().unwrap_or_default();
    let configured = limnium_core::provider_route::ProviderConfig::load(vault_dir)
        .map(|config| config.providers)
        .unwrap_or_default();
    let configured_ids: Vec<String> = configured.iter().map(|e| e.id.clone()).collect();
    let providers = if configured_ids.iter().any(|id| id == endpoint) {
        vec![endpoint.to_string()]
    } else if let Some(existing_schedule) = &existing.cloud_sync {
        if !existing_schedule.providers.is_empty() {
            existing_schedule.providers.clone()
        } else if !configured_ids.is_empty() {
            configured_ids
        } else {
            warnings.push(format!(
                "cloud_sync.endpoint `{endpoint}` is not a provider id in providers.json; \
                 scheduled sync will report the missing provider"
            ));
            vec![endpoint.to_string()]
        }
    } else if !configured_ids.is_empty() {
        configured_ids
    } else {
        warnings.push(format!(
            "cloud_sync.endpoint `{endpoint}` is not a provider id in providers.json; \
             scheduled sync will report the missing provider"
        ));
        vec![endpoint.to_string()]
    };
    let base = existing.cloud_sync.clone().unwrap_or_default();
    let after_snapshot = policy.cloud_sync.every_secs.is_none();
    Some(CloudSyncSchedule {
        enabled: true,
        providers,
        after_snapshot,
        max_objects_per_run: base.max_objects_per_run,
        bytes_per_second: policy
            .bandwidth
            .upload_kbps
            .map(|kbps| kbps.saturating_mul(1_000))
            .or(base.bytes_per_second),
        resume: base.resume,
        allow_archive: base.allow_archive,
        every_secs: policy.cloud_sync.every_secs,
    })
}

fn map_notifications(
    policy: &Policy,
    existing: &DaemonConfig,
    warnings: &mut Vec<String>,
) -> limnium_core::Result<NotificationConfig> {
    let Some(reference) = &policy.alerting.webhook_ref else {
        let all_on = policy.alerting.on_snapshot_failure
            && policy.alerting.on_anomaly
            && policy.alerting.on_cost_cap
            && policy.alerting.on_scrub_failure;
        if !all_on && !existing.notifications.webhooks.is_empty() {
            warnings.push(
                "alerting toggles are enforced by policy maintenance, not by daemon.json \
                 webhook event filters"
                    .to_string(),
            );
        }
        return Ok(existing.notifications.clone());
    };
    let url = resolve_secret_ref(reference)?;
    let all = policy.alerting.on_snapshot_failure
        && policy.alerting.on_anomaly
        && policy.alerting.on_cost_cap
        && policy.alerting.on_scrub_failure;
    let mut events = Vec::new();
    if !all {
        if policy.alerting.on_snapshot_failure {
            events.push(AlertKind::SnapshotFailure);
        }
        if policy.alerting.on_anomaly
            || policy.alerting.on_cost_cap
            || policy.alerting.on_scrub_failure
        {
            events.push(AlertKind::AuditAnomaly);
        }
    }
    let mut notifications = NotificationConfig::default();
    notifications
        .add_webhook(WebhookConfig::new(url, events))
        .map_err(|error| VaultError::Corrupt(format!("alerting.webhook_ref: {error}")))?;
    Ok(notifications)
}

fn resolve_secret_ref(reference: &str) -> limnium_core::Result<String> {
    resolve_secret_ref_with(reference, &limnium_core::credentials::SystemKeychain)
}

fn resolve_secret_ref_with(
    reference: &str,
    backend: &dyn limnium_core::credentials::KeychainBackend,
) -> limnium_core::Result<String> {
    let secret = limnium_core::credentials::resolve_reference_with(
        reference,
        backend,
        |name| std::env::var(name).ok(),
        |path| std::fs::read_to_string(path),
    )
    .map_err(|error| VaultError::Corrupt(format!("alerting.webhook_ref: {error}")))?;
    let url = secret.expose().trim().to_string();
    if url.is_empty() {
        return Err(VaultError::Corrupt(format!(
            "alerting.webhook_ref: `{reference}` resolved to an empty value"
        )));
    }
    Ok(url)
}

/// Apply a policy directly to a vault directory (CLI without a running
/// daemon). Reads the existing `daemon.json`, the current tier footprint
/// when a vault exists, then prepares and (unless `dry_run`) persists
/// the mapped configs.
///
/// # Errors
///
/// Propagates policy validation/guardrail refusals and config I/O errors.
pub fn apply_policy_direct(
    vault_dir: &Path,
    policy: &Policy,
    now_ms: u64,
    dry_run: bool,
) -> limnium_core::Result<PolicyApplyReport> {
    let existing_daemon = DaemonConfig::load(vault_dir)?;
    let current = current_tier_bytes(vault_dir)?;
    let plan = prepare_policy_apply(vault_dir, policy, &existing_daemon, &current, now_ms)?;
    if !dry_run {
        persist_policy_apply(vault_dir, &plan)?;
    }
    Ok(plan.report(dry_run))
}

fn current_tier_bytes(vault_dir: &Path) -> limnium_core::Result<TierBytes> {
    if vault_dir.join("vault.idx").exists() || vault_dir.join("catalog.json").exists() {
        let vault = limnium_core::Vault::open(vault_dir)?;
        let status = vault.status()?;
        Ok(TierBytes {
            hot: status.hot_bytes,
            warm: status.warm_bytes,
            cold: status.cold_bytes,
        })
    } else {
        Ok(TierBytes::default())
    }
}

/// Union of the policy's retention rules with existing legal holds.
#[must_use]
pub fn merged_retention(
    policy: &RetentionPolicy,
    existing: Option<&RetentionPolicy>,
) -> RetentionPolicy {
    let mut merged = policy.clone();
    if let Some(existing) = existing {
        for seq in &existing.hold {
            if !merged.hold.contains(seq) {
                merged.hold.push(*seq);
            }
        }
        merged.hold.sort_unstable();
        merged.hold.dedup();
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    use limnium_core::policy::{
        BandwidthWindow, CloudSyncPolicy, PlacementPolicy, PolicySource, SchedulePolicy,
        TierHorizonPolicy,
    };
    use limnium_core::redundancy::{ObjectLockMode, Provider};
    use limnium_core::tier::{Horizons, RetrievalTier};
    use limnium_core::worm::WormPolicy;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-policy-apply-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn sample_policy() -> Policy {
        let mut policy = Policy {
            name: Some("test-policy".to_string()),
            sources: vec![
                PolicySource {
                    path: std::path::PathBuf::from("/data/docs"),
                    tag: "docs".to_string(),
                    enabled: true,
                    linux: None,
                    windows: None,
                },
                PolicySource {
                    path: std::path::PathBuf::from("/data/old"),
                    tag: "old".to_string(),
                    enabled: false,
                    linux: None,
                    windows: None,
                },
            ],
            schedule: SchedulePolicy {
                rpo_secs: 900,
                power_policy: "always".to_string(),
                enabled: true,
            },
            ..Policy::default()
        };
        policy.retention.daily = Some(3);
        policy.retention.hold = vec![7];
        policy.tiers = TierHorizonPolicy {
            hot_days: 2,
            warm_days: 9,
            hot_slabs: Some(4),
            cold_class: 1,
            billable_horizons: Horizons {
                warm_days: 30,
                cold_days: 90,
            },
            storage_class: limnium_core::TierStorageClasses::default(),
        };
        policy.placement = PlacementPolicy {
            providers: vec![
                Provider {
                    name: "b2".to_string(),
                    failure_domain: "b2".to_string(),
                    media: "object".to_string(),
                    local: false,
                    object_lock: true,
                },
                Provider {
                    name: "glacier-deep".to_string(),
                    failure_domain: "aws".to_string(),
                    media: "cold-archive".to_string(),
                    local: false,
                    object_lock: true,
                },
            ],
            topology: Some(limnium_core::redundancy::Topology::Mirror { replicas: 2 }),
            tier_providers: [
                ("hot".to_string(), "b2".to_string()),
                ("cold".to_string(), "glacier-deep".to_string()),
            ]
            .into_iter()
            .collect(),
            price_overrides: Vec::new(),
        };
        policy.cloud_sync = CloudSyncPolicy {
            enabled: true,
            endpoint: Some("b2".to_string()),
            token_ref: Some("env:LIMNIUM_TOKEN".to_string()),
            every_secs: Some(120),
        };
        policy.bandwidth.upload_kbps = Some(64);
        policy.bandwidth.download_kbps = Some(32);
        policy.bandwidth.windows = vec![
            BandwidthWindow {
                days: vec!["daily".to_string()],
                start: "22:00".to_string(),
                end: "06:00".to_string(),
                upload_kbps: None,
                download_kbps: None,
            },
            BandwidthWindow {
                days: vec!["mon".to_string()],
                start: "09:00".to_string(),
                end: "17:00".to_string(),
                upload_kbps: Some(5),
                download_kbps: Some(2),
            },
        ];
        policy.guardrails.monthly_cost_cap_usd = Some(100.0);
        policy.guardrails.max_retrieval_tier = Some(RetrievalTier::Cold);
        policy.worm = WormPolicy {
            mode: ObjectLockMode::Compliance,
            retention_days: 14,
            providers: vec!["b2".to_string(), "glacier-deep".to_string()],
            ..WormPolicy::default()
        };
        policy
    }

    #[test]
    #[allow(clippy::too_many_lines)] // full mapping assertion matrix
    fn prepare_maps_every_config_and_persists_atomically() {
        let dir = temp_dir("map");
        let mut existing = DaemonConfig::default();
        existing.sources.push(Source {
            path: std::path::PathBuf::from("/old/src"),
            tag: "old".to_string(),
            exclusions: limnium_core::exclusions::ExclusionRules::default(),
            hooks: crate::hooks::SourceHooks::default(),
            linux: None,
            windows: None,
        });
        existing.retention = Some(RetentionPolicy {
            daily: Some(1),
            hold: vec![5],
            ..RetentionPolicy::default()
        });
        existing.limits = RateLimitConfig {
            upload_bps: Some(10_000),
            burst_bytes: Some(4_096),
            ..RateLimitConfig::default()
        };
        existing.cloud_sync = Some(CloudSyncSchedule {
            enabled: true,
            providers: vec!["b2".to_string()],
            after_snapshot: true,
            max_objects_per_run: Some(10),
            bytes_per_second: Some(5_000),
            resume: true,
            allow_archive: false,
            every_secs: None,
        });
        let mut notifications = NotificationConfig::default();
        notifications
            .add_webhook(WebhookConfig::new(
                "http://127.0.0.1:9/hook",
                vec![AlertKind::SnapshotFailure],
            ))
            .expect("webhook");
        existing.notifications = notifications.clone();

        let policy = sample_policy();
        let plan = prepare_policy_apply(&dir, &policy, &existing, &TierBytes::default(), 0)
            .expect("prepare plan");
        assert_eq!(plan.daemon.sources.len(), 1, "disabled source omitted");
        assert_eq!(plan.daemon.sources[0].tag, "docs");
        assert_eq!(plan.daemon.rpo_secs, 900);
        assert_eq!(plan.daemon.power_policy, "always");
        let retention = plan.daemon.retention.as_ref().expect("retention");
        assert_eq!(retention.daily, Some(3));
        assert_eq!(retention.hold, vec![5, 7], "existing holds preserved");
        let limits = &plan.daemon.limits;
        assert_eq!(limits.upload_bps, Some(64_000));
        assert_eq!(limits.download_bps, Some(32_000));
        assert_eq!(
            limits.burst_bytes,
            Some(4_096),
            "existing burst preserved when policy leaves it unset"
        );
        assert_eq!(limits.pause_windows.len(), 2, "all windows mapped");
        let daily = &limits.pause_windows[0];
        assert!(daily.days.is_empty(), "daily window stays unscoped");
        assert!(daily.is_pause());
        assert_eq!(daily.start_minute, 22 * 60);
        assert_eq!(daily.end_minute, 6 * 60);
        let monday = &limits.pause_windows[1];
        assert_eq!(monday.days, vec![limnium_core::LimitDay::Mon]);
        assert_eq!(monday.start_minute, 9 * 60);
        assert_eq!(monday.end_minute, 17 * 60);
        assert_eq!(monday.upload_bps, Some(5_000), "window kbps → bps ×1000");
        assert_eq!(monday.download_bps, Some(2_000));
        assert!(
            !plan
                .warnings
                .iter()
                .any(|warning| warning.contains("bandwidth") || warning.contains("day-scoped")),
            "{:?}",
            plan.warnings
        );
        let cloud = plan.daemon.cloud_sync.as_ref().expect("cloud sync");
        assert_eq!(cloud.providers, vec!["b2".to_string()]);
        assert_eq!(cloud.every_secs, Some(120));
        assert!(!cloud.after_snapshot, "cadence override owns scheduling");
        assert_eq!(cloud.max_objects_per_run, Some(10), "tuning preserved");
        assert_eq!(
            plan.daemon.notifications, notifications,
            "webhooks preserved"
        );
        assert_eq!(plan.tier_config.hot_slabs, Some(4));
        assert_eq!(plan.tier_config.cold_class, 1);
        assert_eq!(plan.tier_config.horizons.warm_days, 30);
        assert_eq!(
            plan.tier_config.max_retrieval_tier,
            Some(RetrievalTier::Cold)
        );
        assert_eq!(plan.vault_config.tiers.hot_days, 2);
        assert_eq!(plan.vault_config.tiers.warm_days, 9);
        assert_eq!(
            plan.cost_config
                .tier_providers
                .get("cold")
                .map(String::as_str),
            Some("glacier-deep")
        );
        let redundancy = plan.redundancy.as_ref().expect("redundancy");
        assert_eq!(redundancy.object_lock.mode, ObjectLockMode::Compliance);
        assert_eq!(redundancy.providers.len(), 2);
        let report = plan.report(true);
        assert!(!report.applied);
        assert!(report.dry_run);
        assert!(report.written_files.is_empty(), "expected empty");
        assert!(report.guardrails.ok);
        assert!(report
            .changes
            .iter()
            .any(|change| change.file == POLICY_FILE && change.action == "write"));

        // Dry-run report must not have created any file.
        assert!(!dir.join(POLICY_FILE).exists());
        assert!(!dir.join(crate::config::CONFIG_FILE).exists());

        let written = persist_policy_apply(&dir, &plan).expect("persist");
        assert!(written.contains(&POLICY_FILE.to_string()));
        let daemon_on_disk: DaemonConfig =
            serde_json::from_str(&std::fs::read_to_string(dir.join("daemon.json")).unwrap())
                .expect("daemon json");
        assert_eq!(daemon_on_disk.rpo_secs, 900);
        assert_eq!(daemon_on_disk.limits.upload_bps, Some(64_000));
        assert_eq!(daemon_on_disk.limits.burst_bytes, Some(4_096));
        let tier_on_disk: limnium_core::tier::TierConfig =
            serde_json::from_str(&std::fs::read_to_string(dir.join("tier.json")).unwrap())
                .expect("tier json");
        assert_eq!(tier_on_disk.hot_slabs, Some(4));
        let policy_on_disk = Policy::load(&dir).expect("load policy").expect("present");
        assert_eq!(policy_on_disk, policy);
        let vault_toml = std::fs::read_to_string(dir.join("vault.toml")).expect("vault.toml");
        assert!(vault_toml.contains("hot_days = 2"), "{vault_toml}");
        assert!(vault_toml.contains("warm_days = 9"), "{vault_toml}");

        // Idempotent second pass: nothing changes.
        let again = prepare_policy_apply(&dir, &policy, &plan.daemon, &TierBytes::default(), 0)
            .expect("second plan");
        let report = again.report(true);
        assert!(
            report
                .changes
                .iter()
                .all(|change| change.action == "unchanged"),
            "{:?}",
            report.changes
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prepare_refuses_guardrail_breaches_and_bad_references() {
        let dir = temp_dir("refuse");
        let existing = DaemonConfig::default();

        // Retrieval ceiling below a mapped cold provider.
        let mut ceiling = Policy::default();
        ceiling
            .placement
            .tier_providers
            .insert("cold".to_string(), "glacier-deep".to_string());
        ceiling.guardrails.max_retrieval_tier = Some(RetrievalTier::Hot);
        let error = prepare_policy_apply(&dir, &ceiling, &existing, &TierBytes::default(), 0)
            .expect_err("max retrieval tier");
        assert!(error.to_string().contains("max-retrieval-tier"), "{error}");

        // Cost cap breach against the current footprint.
        let mut capped = sample_policy();
        capped.guardrails.monthly_cost_cap_usd = Some(0.01);
        let error = prepare_policy_apply(
            &dir,
            &capped,
            &existing,
            &TierBytes {
                hot: 100_000_000_000,
                ..TierBytes::default()
            },
            0,
        )
        .expect_err("cost cap");
        assert!(error.to_string().contains("monthly-cost-cap"), "{error}");

        // Manifests hot-only invariant.
        let mut hot_only = Policy::default();
        hot_only.guardrails.manifests_hot_only = false;
        let error = prepare_policy_apply(&dir, &hot_only, &existing, &TierBytes::default(), 0)
            .expect_err("manifests_hot_only");
        assert!(error.to_string().contains("manifests"), "{error}");

        // WORM requires an object-lock capable provider.
        let mut worm = Policy::default();
        worm.worm.mode = ObjectLockMode::Compliance;
        worm.worm.retention_days = 30;
        worm.placement.providers.push(Provider {
            name: "b2".to_string(),
            failure_domain: "b2".to_string(),
            media: "object".to_string(),
            local: false,
            object_lock: false,
        });
        let error = prepare_policy_apply(&dir, &worm, &existing, &TierBytes::default(), 0)
            .expect_err("worm eligibility");
        assert!(error.to_string().contains("object-lock"), "{error}");

        // Unresolvable secret reference.
        let mut reference = Policy::default();
        reference.alerting.webhook_ref = Some("env:LIMNIUM_APPLY_TEST_MISSING_WEBHOOK".to_string());
        std::env::remove_var("LIMNIUM_APPLY_TEST_MISSING_WEBHOOK");
        let error = prepare_policy_apply(&dir, &reference, &existing, &TierBytes::default(), 0)
            .expect_err("missing env reference");
        assert!(error.to_string().contains("not set"), "{error}");

        // File reference resolves into the notification config.
        let hook_file = dir.join("hook.txt");
        std::fs::write(&hook_file, "http://127.0.0.1:9/policy-hook\n").expect("hook file");
        reference.alerting.webhook_ref = Some(format!("file:{}", hook_file.display()));
        let plan = prepare_policy_apply(&dir, &reference, &existing, &TierBytes::default(), 0)
            .expect("file reference");
        assert_eq!(plan.daemon.notifications.webhooks.len(), 1);
        assert_eq!(
            plan.daemon.notifications.webhooks[0].url,
            "http://127.0.0.1:9/policy-hook"
        );
        assert!(
            plan.daemon.notifications.webhooks[0].events.is_empty(),
            "expected empty"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keychain_webhook_ref_resolves_with_mock_backend() {
        use limnium_core::credentials::{KeychainBackend as _, MemoryKeychain};

        let backend = MemoryKeychain::new();
        backend
            .set(
                "limnium-test",
                "alert-webhook",
                "http://127.0.0.1:9/keychain-hook",
            )
            .expect("seed webhook");
        let url = resolve_secret_ref_with("keychain:limnium-test/alert-webhook", &backend)
            .expect("keychain webhook resolution");
        assert_eq!(url, "http://127.0.0.1:9/keychain-hook");
        let error = resolve_secret_ref_with("keychain:limnium-test/missing", &backend)
            .expect_err("missing keychain webhook")
            .to_string();
        assert!(error.contains("alerting.webhook_ref"), "{error}");
        assert!(error.contains("keychain:limnium-test/missing"), "{error}");
    }

    #[test]
    fn map_limits_keeps_all_policy_windows_days_and_rate_overrides() {
        let mut policy = Policy::default();
        policy.bandwidth.upload_kbps = Some(100);
        policy.bandwidth.download_kbps = Some(50);
        policy.bandwidth.windows = vec![
            BandwidthWindow {
                days: vec!["daily".to_string()],
                start: "22:00".to_string(),
                end: "06:00".to_string(),
                upload_kbps: None,
                download_kbps: None,
            },
            BandwidthWindow {
                days: vec!["Fri".to_string(), "mon".to_string(), "mon".to_string()],
                start: "09:00".to_string(),
                end: "17:00".to_string(),
                upload_kbps: Some(5),
                download_kbps: Some(2),
            },
            BandwidthWindow {
                days: vec![
                    "sun".to_string(),
                    "sat".to_string(),
                    "fri".to_string(),
                    "thu".to_string(),
                    "wed".to_string(),
                    "tue".to_string(),
                    "mon".to_string(),
                ],
                start: "12:00".to_string(),
                end: "13:00".to_string(),
                upload_kbps: Some(1),
                download_kbps: None,
            },
        ];
        policy.validate().expect("policy valid");
        let existing = DaemonConfig {
            limits: RateLimitConfig {
                burst_bytes: Some(4_096),
                ..RateLimitConfig::default()
            },
            ..DaemonConfig::default()
        };
        let limits = map_limits(&policy, &existing).expect("mapped limits");
        assert_eq!(limits.upload_bps, Some(100_000));
        assert_eq!(limits.download_bps, Some(50_000));
        assert_eq!(
            limits.burst_bytes,
            Some(4_096),
            "burst preserved when policy leaves it unset"
        );
        assert_eq!(limits.pause_windows.len(), 3);
        let daily = &limits.pause_windows[0];
        assert!(daily.days.is_empty(), "daily maps to the unscoped form");
        assert!(daily.is_pause());
        assert_eq!(daily.start_minute, 22 * 60);
        assert_eq!(daily.end_minute, 6 * 60);
        let scoped = &limits.pause_windows[1];
        assert_eq!(
            scoped.days,
            vec![limnium_core::LimitDay::Mon, limnium_core::LimitDay::Fri],
            "days sorted and deduplicated"
        );
        assert_eq!(scoped.upload_bps, Some(5_000));
        assert_eq!(scoped.download_bps, Some(2_000));
        assert!(!scoped.is_pause());
        let all_week = &limits.pause_windows[2];
        assert!(all_week.days.is_empty(), "all seven days collapse to daily");
        assert_eq!(all_week.upload_bps, Some(1_000));
        assert!(all_week.download_bps.is_none());
        limits.validate().expect("mapped limits validate");
        // Deterministic JSON round-trip.
        let json = serde_json::to_string(&limits).expect("json");
        let back: RateLimitConfig = serde_json::from_str(&json).expect("round trip");
        assert_eq!(back, limits);
    }

    #[test]
    fn map_limits_uses_policy_burst_bytes_and_preserves_when_unset() {
        let existing = DaemonConfig {
            limits: RateLimitConfig {
                burst_bytes: Some(4_096),
                ..RateLimitConfig::default()
            },
            ..DaemonConfig::default()
        };

        let mut policy = Policy::default();
        policy.bandwidth.burst_bytes = Some(8_192);
        policy.validate().expect("policy valid");
        let limits = map_limits(&policy, &existing).expect("mapped limits");
        assert_eq!(limits.burst_bytes, Some(8_192), "policy burst wins");

        let unset = Policy::default();
        let limits = map_limits(&unset, &existing).expect("mapped limits");
        assert_eq!(
            limits.burst_bytes,
            Some(4_096),
            "existing burst preserved when policy leaves it unset"
        );

        let limits = map_limits(&unset, &DaemonConfig::default()).expect("mapped limits");
        assert_eq!(limits.burst_bytes, None, "no burst configured anywhere");
    }

    #[test]
    fn apply_round_trips_policy_burst_bytes_to_daemon_json() {
        let dir = temp_dir("burst");
        let mut policy = Policy::default();
        policy.bandwidth.burst_bytes = Some(65_536);
        policy.validate().expect("policy valid");
        let plan = prepare_policy_apply(
            &dir,
            &policy,
            &DaemonConfig::default(),
            &TierBytes::default(),
            0,
        )
        .expect("prepare plan");
        assert_eq!(plan.daemon.limits.burst_bytes, Some(65_536));
        persist_policy_apply(&dir, &plan).expect("persist");
        let daemon_on_disk: DaemonConfig =
            serde_json::from_str(&std::fs::read_to_string(dir.join("daemon.json")).unwrap())
                .expect("daemon json");
        assert_eq!(daemon_on_disk.limits.burst_bytes, Some(65_536));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn map_daemon_config_preserves_per_source_hooks_and_exclusions() {
        let mut existing = DaemonConfig::default();
        existing.sources.push(Source {
            path: std::path::PathBuf::from("/data/docs"),
            tag: "docs".to_string(),
            exclusions: limnium_core::exclusions::ExclusionRules::from_patterns(["*.iso"]),
            hooks: crate::hooks::SourceHooks {
                pre: vec!["systemctl stop docs".to_string()],
                post: vec!["systemctl start docs".to_string()],
                ..crate::hooks::SourceHooks::default()
            },
            linux: None,
            windows: None,
        });
        let policy = sample_policy();
        let mut warnings = Vec::new();
        let mapped = map_daemon_config(
            &policy,
            &existing,
            std::path::Path::new("/vault"),
            &mut warnings,
        )
        .expect("mapped config");
        let docs = mapped
            .sources
            .iter()
            .find(|source| source.tag == "docs")
            .expect("docs source");
        assert_eq!(docs.hooks.pre, vec!["systemctl stop docs".to_string()]);
        assert_eq!(docs.hooks.post, vec!["systemctl start docs".to_string()]);
        assert_eq!(docs.exclusions.patterns, vec!["*.iso".to_string()]);
        // Sources the policy adds start with no hooks.
        let old = mapped.sources.iter().find(|source| source.tag == "old");
        assert!(old.is_none(), "disabled policy sources are omitted");
    }
}
