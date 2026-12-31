//! Policy-driven daemon maintenance orchestration (#114).
//!
//! The daemon's maintenance cycle executes the due actions described by
//! the resolved policy document:
//!
//! * **tier** — compute and apply `tier plan/apply` transitions,
//! * **cloud-sync** — run the scheduled cloud sync to configured
//!   providers (cost-capped; dry-run preview on request),
//! * **retention** — GFS prune under `policy.retention` (legal holds and
//!   `dry_run_destructive` are always respected),
//! * **scrub** — sampled/full/hashes scrub at `maintenance.scrub_every_days`,
//! * **audit** — PoR-lite frame audit at `maintenance.audit_every_days`,
//! * **drill** — restore fire drill at `maintenance.restore_drill_every_days`,
//! * **health** — provider endpoint connectivity checks at
//!   `maintenance.health_check_every_secs`,
//! * **anomaly** — anomaly scan at `maintenance.anomaly_every_days`
//!   with the policy thresholds and legal-hold pinning for pre-incident
//!   snapshots.
//!
//! Cadence and last outcomes persist in `<vault>/maintenance.json` so a
//! restarted daemon does not repeat already-run actions. Every action
//! records a structured [`MaintenanceAction`] (ok/summary/detail/error)
//! that the daemon exposes in `status`, IPC, and telemetry. The clock is
//! injectable (`MaintenanceOptions::now_ms`) so cadence tests run
//! instantly.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use limnium_core::notify::{AlertEvent, AlertKind};
use limnium_core::policy::{PlanOptions, Policy, TierBytes};
use limnium_core::{ScrubMode, ScrubOptions, Vault};

use crate::config::DaemonConfig;

/// File inside the vault directory holding maintenance cadence state.
pub const MAINTENANCE_FILE: &str = "maintenance.json";
/// Milliseconds in one day.
pub const DAY_MS: u64 = 86_400_000;
/// State layout version.
pub const STATE_VERSION: u32 = 1;

/// Action identifiers (deterministic order and state keys).
pub const ACTION_RETENTION: &str = "retention";
pub const ACTION_TIER: &str = "tier";
pub const ACTION_CLOUD_SYNC: &str = "cloud-sync";
pub const ACTION_SCRUB: &str = "scrub";
pub const ACTION_AUDIT: &str = "audit";
pub const ACTION_DRILL: &str = "drill";
pub const ACTION_HEALTH: &str = "health";
pub const ACTION_ANOMALY: &str = "anomaly";

/// Files sampled by the policy restore drill.
const DRILL_SAMPLE_FILES: usize = 4;
/// Drops sampled by the scheduled `PoR` challenge (maintenance window).
const POR_SAMPLE_DROPS: usize = 16;
/// Frames challenged per sampled drop.
const POR_FRAMES_PER_DROP: usize = 4;

fn hex_bytes(bytes: &[u8]) -> String {
    limnium_core::por::hex(bytes)
}

/// Last outcome of one maintenance action (persisted across restarts).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ms: Option<u64>,
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Persisted maintenance cadence state (`<vault>/maintenance.json`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MaintenanceState {
    #[serde(default = "default_state_version")]
    pub version: u32,
    /// Monotonic maintenance pass counter (drill/audit/scrub seeds).
    #[serde(default)]
    pub cycle: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_ms: Option<u64>,
    /// Per-action last attempt state.
    #[serde(default)]
    pub actions: BTreeMap<String, ActionStatus>,
    /// Full report of the most recent non-preview maintenance pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_report: Option<MaintenanceReport>,
}

fn default_state_version() -> u32 {
    STATE_VERSION
}

impl Default for MaintenanceState {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            cycle: 0,
            last_run_ms: None,
            actions: BTreeMap::new(),
            last_report: None,
        }
    }
}

impl MaintenanceState {
    /// Load `<vault>/maintenance.json`, or defaults when absent or
    /// unreadable (a corrupt cadence file must never block the daemon).
    #[must_use]
    pub fn load(vault_dir: &Path) -> Self {
        let path = vault_dir.join(MAINTENANCE_FILE);
        let Ok(text) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        let mut state: Self = serde_json::from_str(&text).unwrap_or_default();
        if state.version == 0 {
            state.version = STATE_VERSION;
        }
        state
    }

    /// Persist atomically.
    ///
    /// # Errors
    ///
    /// Propagates serialization and I/O errors.
    pub fn save(&self, vault_dir: &Path) -> limnium_core::Result<()> {
        let text = serde_json::to_string_pretty(self)?;
        limnium_core::vault::atomic_write(&vault_dir.join(MAINTENANCE_FILE), text.as_bytes())
    }

    /// Mark every action due again (called when a policy is applied).
    pub fn mark_all_due(&mut self) {
        for status in self.actions.values_mut() {
            status.last_ms = None;
        }
    }
}

/// Machine-readable status view included in daemon `Status`/`Policy`.
#[must_use]
pub fn status_view(state: &MaintenanceState) -> Value {
    serde_json::json!({
        "cycle": state.cycle,
        "last_run_ms": state.last_run_ms,
        "actions": state.actions,
        "last_report": state.last_report,
    })
}

/// One action's execution report.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)] // independent report flags
pub struct MaintenanceAction {
    pub action: String,
    pub due: bool,
    pub ran: bool,
    pub dry_run: bool,
    pub ok: bool,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub detail: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
}

/// One complete maintenance pass.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MaintenanceReport {
    pub now_ms: u64,
    pub dry_run: bool,
    pub cycle: u64,
    pub ok: bool,
    pub actions: Vec<MaintenanceAction>,
}

/// Inputs for a maintenance pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MaintenanceOptions {
    /// Preview pass: no file/state mutation and no destructive action.
    pub dry_run: bool,
    /// Ignore cadence and evaluate every enabled action now.
    pub force: bool,
    /// Explicit confirmation to execute destructive actions even when
    /// `guardrails.dry_run_destructive` is true.
    pub confirm_destructive: bool,
    /// Injectable clock (unix ms); defaults to wall-clock now.
    pub now_ms: Option<u64>,
}

/// Result of a maintenance pass: the report plus any alerts the actions
/// raised (delivered by the daemon's alert center).
#[derive(Clone, Debug)]
pub struct MaintenanceOutcome {
    pub report: MaintenanceReport,
    pub alerts: Vec<AlertEvent>,
}

struct ActionResult {
    ran: bool,
    dry_run: bool,
    ok: bool,
    summary: String,
    detail: Value,
    error: Option<String>,
    skipped_reason: Option<String>,
}

impl ActionResult {
    fn skipped(reason: impl Into<String>) -> Self {
        Self {
            ran: false,
            dry_run: false,
            ok: true,
            summary: String::new(),
            detail: Value::Null,
            error: None,
            skipped_reason: Some(reason.into()),
        }
    }

    fn ok(summary: impl Into<String>, detail: Value, dry_run: bool) -> Self {
        Self {
            ran: true,
            dry_run,
            ok: true,
            summary: summary.into(),
            detail,
            error: None,
            skipped_reason: None,
        }
    }

    fn failed(summary: impl Into<String>, detail: Value, error: String, dry_run: bool) -> Self {
        Self {
            ran: true,
            dry_run,
            ok: false,
            summary: summary.into(),
            detail,
            error: Some(error),
            skipped_reason: None,
        }
    }

    fn from_error(error: &impl ToString) -> Self {
        let message = error.to_string();
        Self {
            ran: true,
            dry_run: false,
            ok: false,
            summary: "failed".to_string(),
            detail: Value::Null,
            error: Some(message),
            skipped_reason: None,
        }
    }
}

fn record_action(
    state: &mut MaintenanceState,
    actions: &mut Vec<MaintenanceAction>,
    name: &str,
    due: bool,
    result: ActionResult,
    now: u64,
    preview: bool,
) {
    let action = MaintenanceAction {
        action: name.to_string(),
        due,
        ran: result.ran,
        dry_run: result.dry_run,
        ok: result.ok,
        summary: result.summary,
        detail: result.detail,
        error: result.error,
        skipped_reason: result.skipped_reason,
    };
    if !preview && due {
        state.actions.insert(
            name.to_string(),
            ActionStatus {
                last_ms: Some(now),
                ok: action.ok,
                summary: action.summary.clone(),
                error: action.error.clone(),
            },
        );
    }
    actions.push(action);
}

fn action_due(state: &MaintenanceState, action: &str, now_ms: u64, interval_ms: u64) -> bool {
    match state.actions.get(action).and_then(|status| status.last_ms) {
        None => true,
        Some(last) => now_ms.saturating_sub(last) >= interval_ms,
    }
}

fn days_ms(days: u32) -> u64 {
    u64::from(days).saturating_mul(DAY_MS)
}

/// Run one policy maintenance pass over the vault. Performs no daemon
/// IPC or telemetry; callers persist `state` when `!options.dry_run`.
#[allow(clippy::too_many_lines, clippy::if_not_else)] // one sequential action block per policy section
pub fn run_maintenance(
    vault: &mut Vault,
    vault_dir: &Path,
    policy: &Policy,
    daemon: &mut DaemonConfig,
    state: &mut MaintenanceState,
    options: &MaintenanceOptions,
) -> MaintenanceOutcome {
    let now = options.now_ms.unwrap_or_else(limnium_core::now_ms);
    let preview = options.dry_run;
    if !preview {
        state.cycle = state.cycle.saturating_add(1);
    }
    let seed = state.cycle.max(1);
    let mut actions: Vec<MaintenanceAction> = Vec::new();
    let mut alerts: Vec<AlertEvent> = Vec::new();

    // 1. Retention / prune ------------------------------------------------
    let retention_interval = DAY_MS;
    if policy.retention.is_empty() {
        record_action(
            state,
            &mut actions,
            ACTION_RETENTION,
            false,
            ActionResult::skipped("no retention policy configured"),
            now,
            preview,
        );
    } else {
        let due = options.force || action_due(state, ACTION_RETENTION, now, retention_interval);
        if !due {
            record_action(
                state,
                &mut actions,
                ACTION_RETENTION,
                false,
                ActionResult::skipped("not due"),
                now,
                preview,
            );
        } else {
            let result = retention_action(vault, policy, options, now);
            record_action(
                state,
                &mut actions,
                ACTION_RETENTION,
                true,
                result,
                now,
                preview,
            );
        }
    }

    // 2. Tier transitions -------------------------------------------------
    {
        let result = tier_action(vault, options, now);
        record_action(state, &mut actions, ACTION_TIER, true, result, now, preview);
    }

    // 3. Cloud sync -------------------------------------------------------
    {
        let schedule = daemon.cloud_sync.clone();
        match schedule {
            None => record_action(
                state,
                &mut actions,
                ACTION_CLOUD_SYNC,
                false,
                ActionResult::skipped("cloud sync disabled"),
                now,
                preview,
            ),
            Some(schedule) if !schedule.enabled || schedule.providers.is_empty() => record_action(
                state,
                &mut actions,
                ACTION_CLOUD_SYNC,
                false,
                ActionResult::skipped("cloud sync disabled or no providers"),
                now,
                preview,
            ),
            Some(schedule)
                if schedule.after_snapshot && schedule.every_secs.is_none() && !options.force =>
            {
                record_action(
                    state,
                    &mut actions,
                    ACTION_CLOUD_SYNC,
                    false,
                    ActionResult::skipped("follows the snapshot schedule"),
                    now,
                    preview,
                );
            }
            Some(schedule) => {
                let interval = schedule.every_secs.map_or_else(
                    || policy.schedule.rpo_secs.saturating_mul(1_000),
                    |secs| secs.saturating_mul(1_000),
                );
                let due = options.force || action_due(state, ACTION_CLOUD_SYNC, now, interval);
                if !due {
                    record_action(
                        state,
                        &mut actions,
                        ACTION_CLOUD_SYNC,
                        false,
                        ActionResult::skipped("not due"),
                        now,
                        preview,
                    );
                } else {
                    let result =
                        cloud_sync_action(vault, policy, &schedule, options, now, &mut alerts);
                    record_action(
                        state,
                        &mut actions,
                        ACTION_CLOUD_SYNC,
                        true,
                        result,
                        now,
                        preview,
                    );
                }
            }
        }
    }

    // 4. Scrub ------------------------------------------------------------
    if policy.maintenance.scrub_every_days == 0 {
        record_action(
            state,
            &mut actions,
            ACTION_SCRUB,
            false,
            ActionResult::skipped("disabled (scrub_every_days = 0)"),
            now,
            preview,
        );
    } else {
        let interval = days_ms(policy.maintenance.scrub_every_days);
        let due = options.force || action_due(state, ACTION_SCRUB, now, interval);
        if !due {
            record_action(
                state,
                &mut actions,
                ACTION_SCRUB,
                false,
                ActionResult::skipped("not due"),
                now,
                preview,
            );
        } else {
            let result = scrub_action(vault, policy, options, now, seed, &mut alerts);
            record_action(
                state,
                &mut actions,
                ACTION_SCRUB,
                true,
                result,
                now,
                preview,
            );
        }
    }

    // 5. PoR audit --------------------------------------------------------
    if policy.maintenance.audit_every_days == 0 {
        record_action(
            state,
            &mut actions,
            ACTION_AUDIT,
            false,
            ActionResult::skipped("disabled (audit_every_days = 0)"),
            now,
            preview,
        );
    } else {
        let interval = days_ms(policy.maintenance.audit_every_days);
        let due = options.force || action_due(state, ACTION_AUDIT, now, interval);
        if !due {
            record_action(
                state,
                &mut actions,
                ACTION_AUDIT,
                false,
                ActionResult::skipped("not due"),
                now,
                preview,
            );
        } else if preview {
            record_action(
                state,
                &mut actions,
                ACTION_AUDIT,
                true,
                ActionResult::skipped("dry run"),
                now,
                preview,
            );
        } else {
            let result = audit_action(vault, vault_dir, policy, now, seed, &mut alerts);
            record_action(
                state,
                &mut actions,
                ACTION_AUDIT,
                true,
                result,
                now,
                preview,
            );
        }
    }

    // 6. Restore drill ----------------------------------------------------
    if policy.maintenance.restore_drill_every_days == 0 {
        record_action(
            state,
            &mut actions,
            ACTION_DRILL,
            false,
            ActionResult::skipped("disabled (restore_drill_every_days = 0)"),
            now,
            preview,
        );
    } else {
        let interval = days_ms(policy.maintenance.restore_drill_every_days);
        let due = options.force || action_due(state, ACTION_DRILL, now, interval);
        if !due {
            record_action(
                state,
                &mut actions,
                ACTION_DRILL,
                false,
                ActionResult::skipped("not due"),
                now,
                preview,
            );
        } else if preview {
            record_action(
                state,
                &mut actions,
                ACTION_DRILL,
                true,
                ActionResult::skipped("dry run"),
                now,
                preview,
            );
        } else if vault.latest().is_none() {
            record_action(
                state,
                &mut actions,
                ACTION_DRILL,
                true,
                ActionResult::skipped("no snapshots in vault"),
                now,
                preview,
            );
        } else {
            let result = drill_action(vault, policy, now, seed, &mut alerts);
            record_action(
                state,
                &mut actions,
                ACTION_DRILL,
                true,
                result,
                now,
                preview,
            );
        }
    }

    // 7. Provider health check -------------------------------------------
    if policy.maintenance.health_check_every_secs == 0 {
        record_action(
            state,
            &mut actions,
            ACTION_HEALTH,
            false,
            ActionResult::skipped("disabled (health_check_every_secs = 0)"),
            now,
            preview,
        );
    } else {
        let interval = policy
            .maintenance
            .health_check_every_secs
            .saturating_mul(1_000);
        let due = options.force || action_due(state, ACTION_HEALTH, now, interval);
        if !due {
            record_action(
                state,
                &mut actions,
                ACTION_HEALTH,
                false,
                ActionResult::skipped("not due"),
                now,
                preview,
            );
        } else if preview {
            record_action(
                state,
                &mut actions,
                ACTION_HEALTH,
                true,
                ActionResult::skipped("dry run"),
                now,
                preview,
            );
        } else {
            let result = health_action(vault_dir, policy, &mut alerts);
            record_action(
                state,
                &mut actions,
                ACTION_HEALTH,
                true,
                result,
                now,
                preview,
            );
        }
    }

    // 8. Anomaly scan + legal-hold pinning -------------------------------
    if policy.maintenance.anomaly_every_days == 0 {
        record_action(
            state,
            &mut actions,
            ACTION_ANOMALY,
            false,
            ActionResult::skipped("disabled (anomaly_every_days = 0)"),
            now,
            preview,
        );
    } else {
        let interval = days_ms(policy.maintenance.anomaly_every_days);
        let due = options.force || action_due(state, ACTION_ANOMALY, now, interval);
        if !due {
            record_action(
                state,
                &mut actions,
                ACTION_ANOMALY,
                false,
                ActionResult::skipped("not due"),
                now,
                preview,
            );
        } else {
            let result =
                anomaly_action(vault, vault_dir, policy, daemon, options, now, &mut alerts);
            record_action(
                state,
                &mut actions,
                ACTION_ANOMALY,
                true,
                result,
                now,
                preview,
            );
        }
    }

    let ok = actions
        .iter()
        .filter(|action| action.due)
        .all(|action| action.ok);
    let report = MaintenanceReport {
        now_ms: now,
        dry_run: preview,
        cycle: state.cycle,
        ok,
        actions,
    };
    if !preview {
        state.last_run_ms = Some(now);
        state.last_report = Some(report.clone());
    }
    MaintenanceOutcome { report, alerts }
}

fn retention_action(
    vault: &mut Vault,
    policy: &Policy,
    options: &MaintenanceOptions,
    _now: u64,
) -> ActionResult {
    let destructive_preview =
        options.dry_run || (policy.guardrails.dry_run_destructive && !options.confirm_destructive);
    if destructive_preview {
        return match vault.prune_preview(&policy.retention) {
            Ok(preview) => {
                let detail = json!({
                    "dry_run": true,
                    "would_prune_snapshots": preview.delete.len(),
                    "dead_drops": preview.dead_drops,
                    "dead_slabs": preview.dead_slabs,
                    "reclaimed_bytes": preview.reclaimed_bytes,
                    "tombstoned_slabs": preview.tombstoned_slabs,
                    "pending_reclaim_bytes": preview.pending_reclaim_bytes,
                    "guardrail": if options.dry_run { "dry_run" } else { "dry_run_destructive" },
                });
                ActionResult::ok(
                    format!(
                        "would prune {} snapshot(s) (dry run: {})",
                        preview.delete.len(),
                        if options.dry_run {
                            "explicit"
                        } else {
                            "guardrail dry_run_destructive"
                        }
                    ),
                    detail,
                    true,
                )
            }
            Err(error) => ActionResult::from_error(&error),
        };
    }
    match vault.prune_with_policy(&policy.retention) {
        Ok(report) => {
            let detail = serde_json::to_value(report).unwrap_or(Value::Null);
            let summary = format!(
                "pruned {} snapshot(s), {} slab(s), reclaimed {} byte(s)",
                report.pruned_snapshots, report.dead_slabs, report.reclaimed_bytes
            );
            ActionResult::ok(summary, detail, false)
        }
        Err(error) => ActionResult::from_error(&error),
    }
}

fn tier_action(vault: &mut Vault, options: &MaintenanceOptions, now: u64) -> ActionResult {
    match vault.tier_plan_at(now) {
        Ok(plan) => {
            let transitions = plan.transitions.len();
            if transitions == 0 {
                return ActionResult::ok(
                    "no tier transitions".to_string(),
                    json!({
                        "transitions": 0,
                        "projected": plan.projected,
                    }),
                    options.dry_run,
                );
            }
            if options.dry_run {
                let detail = json!({
                    "dry_run": true,
                    "transitions": transitions,
                    "plan": plan,
                });
                return ActionResult::ok(
                    format!("{transitions} tier transition(s) planned (dry run)"),
                    detail,
                    true,
                );
            }
            match vault.tier_apply_at(now) {
                Ok(report) => {
                    let applied = report.applied;
                    let detail = json!({
                        "applied": applied,
                        "transitions": transitions,
                        "projected": report.plan.projected,
                    });
                    ActionResult::ok(
                        format!("applied {applied} tier transition(s)"),
                        detail,
                        false,
                    )
                }
                Err(error) => ActionResult::from_error(&error),
            }
        }
        Err(error) => ActionResult::from_error(&error),
    }
}

#[allow(clippy::too_many_lines)] // guardrail -> preview -> actual sync sequence
fn cloud_sync_action(
    vault: &mut Vault,
    policy: &Policy,
    schedule: &crate::config::CloudSyncSchedule,
    options: &MaintenanceOptions,
    now: u64,
    alerts: &mut Vec<AlertEvent>,
) -> ActionResult {
    // Guardrails before any paid provider writes: cost caps and retrieval
    // ceilings from the policy.
    let current = match vault.status() {
        Ok(status) => TierBytes {
            hot: status.hot_bytes,
            warm: status.warm_bytes,
            cold: status.cold_bytes,
        },
        Err(error) => return ActionResult::from_error(&error),
    };
    if let Err(error) = policy.validate_for_apply(&current, now) {
        if policy.alerting.on_cost_cap {
            alerts.push(
                AlertEvent::new(
                    AlertKind::AuditAnomaly,
                    format!("Policy cloud sync blocked by guardrail: {error}"),
                )
                .with_detail("phase", "cost-cap"),
            );
        }
        return ActionResult::failed(
            "blocked by policy guardrail",
            json!({"guardrail": error.to_string()}),
            error.to_string(),
            options.dry_run,
        );
    }
    let make_options = |dry_run: bool| limnium_core::cloud::CloudSyncOptions {
        providers: schedule.providers.clone(),
        dry_run,
        resume: schedule.resume,
        allow_archive: schedule.allow_archive,
        max_objects: schedule.max_objects_per_run,
        bytes_per_second: schedule.bytes_per_second,
    };
    if options.dry_run {
        let preview = make_options(true);
        return match limnium_core::cloud::cloud_sync(vault, &preview, &mut |_| {}) {
            Ok(report) => {
                let detail = serde_json::to_value(&report).unwrap_or(Value::Null);
                let summary = format!(
                    "dry run: {} replica(s) planned across {} provider(s), projected ${:.4}",
                    report.replicas_planned,
                    report.providers.len(),
                    report.cost_preview_total_usd
                );
                ActionResult::ok(summary, detail, true)
            }
            Err(error) => ActionResult::from_error(&error),
        };
    }
    // A configured monthly cap also bounds the one-off sync cost preview.
    if let Some(cap) = policy.guardrails.monthly_cost_cap_usd {
        let preview = make_options(true);
        match limnium_core::cloud::cloud_sync(vault, &preview, &mut |_| {}) {
            Ok(report) if report.cost_preview_total_usd > cap => {
                let message = format!(
                    "monthly-cost-cap: projected cloud sync cost ${:.4} exceeds the cap \
                     ${cap:.4}",
                    report.cost_preview_total_usd
                );
                if policy.alerting.on_cost_cap {
                    alerts.push(
                        AlertEvent::new(
                            AlertKind::AuditAnomaly,
                            format!("Policy cloud sync blocked by cost cap: {message}"),
                        )
                        .with_detail("phase", "cost-cap")
                        .with_detail("projected_usd", report.cost_preview_total_usd)
                        .with_detail("cap_usd", cap),
                    );
                }
                return ActionResult::failed(
                    "blocked by monthly cost cap",
                    json!({
                        "projected_usd": report.cost_preview_total_usd,
                        "cap_usd": cap,
                    }),
                    message,
                    false,
                );
            }
            Ok(_) => {}
            Err(error) => return ActionResult::from_error(&error),
        }
    }
    let run_options = make_options(false);
    match limnium_core::cloud::cloud_sync(vault, &run_options, &mut |_| {}) {
        Ok(report) => {
            let detail = serde_json::to_value(&report).unwrap_or(Value::Null);
            let failed = report.failures.len();
            let ok = report.complete && failed == 0;
            let summary = format!(
                "{} replica(s) written, {} skipped, {} deferred, {failed} failure(s), ${:.4}",
                report.replicas_written,
                report.replicas_skipped,
                report.replicas_deferred,
                report.cost_preview_total_usd
            );
            if !ok && policy.alerting.on_anomaly {
                alerts.push(
                    AlertEvent::new(
                        AlertKind::AuditAnomaly,
                        format!(
                            "Policy cloud sync incomplete: {failed} failure(s), complete={}",
                            report.complete
                        ),
                    )
                    .with_detail("phase", "cloud-sync")
                    .with_detail("failures", failed as u64),
                );
            }
            if ok {
                ActionResult::ok(summary, detail, false)
            } else {
                ActionResult::failed(
                    summary,
                    detail,
                    format!("cloud sync incomplete ({failed} failure(s))"),
                    false,
                )
            }
        }
        Err(error) => ActionResult::from_error(&error),
    }
}

fn scrub_action(
    vault: &mut Vault,
    policy: &Policy,
    options: &MaintenanceOptions,
    _now: u64,
    seed: u64,
    alerts: &mut Vec<AlertEvent>,
) -> ActionResult {
    let mode = policy.maintenance.scrub_mode.scrub_mode();
    let (sample_count, percent) = match mode {
        ScrubMode::Sample => (None, Some(policy.maintenance.scrub_percent)),
        _ => (None, None),
    };
    let opts = ScrubOptions {
        seq: None,
        seed,
        mode,
        sample_count,
        percent,
        max_retrieval_gb: None,
        pricing: None,
        dry_run: options.dry_run,
        repair: false,
    };
    let report = match vault.scrub(&opts) {
        Ok(report) => report,
        Err(error) => return ActionResult::from_error(&error),
    };
    let mut coverage = Value::Null;
    if !options.dry_run {
        let universe = vault
            .drop_prefix_universe(Some(report.snapshot))
            .unwrap_or_default();
        let ledger = crate::health::record_verified(vault.dir(), &report.drops, &universe);
        crate::health::save_scrub_verify(
            vault.dir(),
            report.verified,
            report.failed.len(),
            report.sampled,
            report.plaintext_bytes,
            &report.mode,
        );
        coverage = serde_json::to_value(ledger.coverage).unwrap_or(Value::Null);
    }
    let failed = report.failed.len();
    let deep = report.deep.as_ref();
    let detail = json!({
        "snapshot": report.snapshot,
        "mode": report.mode,
        "verified": report.verified,
        "failed": failed,
        "sampled": report.sampled,
        "plaintext_bytes": report.plaintext_bytes,
        "retrieval_gb": report.retrieval_gb,
        "projected_cost_usd": report.projected_cost_usd,
        "coverage": coverage,
        "deep": deep.is_some(),
        "deep_read_only": deep.is_some_and(|report| report.read_only),
        "deep_slabs_ok": deep.map(|report| report.slabs_ok),
        "deep_slabs_total": deep.map(|report| report.slabs_total),
        "deep_issues": deep.map(|report| report.issues.len()),
    });
    let summary = format!(
        "{} {}: {} verified, {failed} failed ({} byte(s) plaintext)",
        if options.dry_run { "planned" } else { "scrub" },
        report.mode,
        report.verified,
        report.plaintext_bytes
    );
    if failed > 0 && !options.dry_run {
        alerts.push(
            AlertEvent::new(
                AlertKind::VerifyFailure,
                format!(
                    "Scrub verified {failed} failing drop(s) out of {}",
                    report.verified
                ),
            )
            .with_detail("phase", "scrub")
            .with_detail("failed", failed as u64)
            .with_detail("verified", report.verified as u64)
            .with_detail("mode", report.mode.clone()),
        );
    }
    if failed > 0 {
        if policy.alerting.on_scrub_failure || policy.alerting.on_anomaly {
            alerts.push(
                AlertEvent::new(
                    AlertKind::AuditAnomaly,
                    format!(
                        "Policy scrub found {failed} failed drop(s) out of {} verified",
                        report.verified
                    ),
                )
                .with_detail("phase", "scrub")
                .with_detail("failed", failed as u64)
                .with_detail("verified", report.verified as u64)
                .with_detail("mode", report.mode),
            );
        }
        return ActionResult::failed(
            summary,
            detail,
            format!("{failed} drop(s) failed scrub"),
            options.dry_run,
        );
    }
    ActionResult::ok(summary, detail, options.dry_run)
}

#[allow(clippy::too_many_lines)]
fn audit_action(
    vault: &mut Vault,
    vault_dir: &Path,
    policy: &Policy,
    _now: u64,
    seed: u64,
    alerts: &mut Vec<AlertEvent>,
) -> ActionResult {
    let built = match vault
        .slab_paths()
        .and_then(|paths| limnium_core::por::build_manifest(&paths))
    {
        Ok(built) => built,
        Err(error) => return ActionResult::from_error(&error),
    };
    let history_path = limnium_core::por::history_path(vault_dir);
    let mut history = match limnium_core::por::load_history(&history_path) {
        Ok(history) => history,
        Err(error) => return ActionResult::from_error(&error),
    };
    let params = limnium_core::AuditParams {
        percent: policy.maintenance.scrub_percent,
        seed,
        ..limnium_core::AuditParams::default()
    };
    let mut locator = limnium_core::por::LocalSlabLocator::new(vault_dir);
    let report =
        match limnium_core::por::audit(&built.manifest, &mut locator, &params, &mut history) {
            Ok(report) => report,
            Err(error) => return ActionResult::from_error(&error),
        };
    if let Err(error) = limnium_core::por::save_history(&history_path, &history) {
        return ActionResult::from_error(&error);
    }

    // Scheduled sampled PoR challenge over LMSK v2 frame commitments
    // (#201, engine `por`): a deterministic sample of the latest
    // snapshot's drops, answered and verified locally. Results fold into
    // the verify-coverage ledger and a `por_failure` alert (#201).
    let por_seed = limnium_core::por_protocol::seed_from_cycle(seed);
    let por_detail;
    let mut por_failed = false;
    let mut por_ok = true;
    if vault.latest().is_none() {
        por_detail = json!({"skipped": "no snapshots in vault"});
    } else {
        match limnium_core::por_sampled(
            vault,
            None,
            &por_seed,
            POR_SAMPLE_DROPS,
            POR_FRAMES_PER_DROP,
        ) {
            Ok(outcome) => {
                let prefixes: Vec<u64> = outcome
                    .drops
                    .iter()
                    .map(limnium_core::drop_prefix)
                    .collect();
                let universe = vault.drop_prefix_universe(None).unwrap_or_default();
                let coverage = crate::health::record_verified(vault.dir(), &prefixes, &universe);
                por_failed = !outcome.report.ok;
                por_ok = !por_failed;
                por_detail = json!({
                    "seed": hex_bytes(&por_seed),
                    "drops_sampled": outcome.challenge.scope_drops,
                    "drops_challenged": outcome.report.drops.len(),
                    "drops_skipped": outcome.challenge.skipped_drops,
                    "frames_challenged": outcome.challenge.frames_challenged,
                    "frames_verified": outcome.report.frames_verified,
                    "failed_frames": outcome.report.failed_frames,
                    "plaintext_bytes": outcome.report.plaintext_bytes,
                    "local_only": outcome.report.local_only,
                    "provider_requests": outcome.report.provider_requests,
                    "coverage": coverage.coverage,
                });
                if por_failed {
                    alerts.push(
                        AlertEvent::new(
                            AlertKind::PorFailure,
                            format!(
                                "Scheduled PoR challenge failed: {} frame(s) failed out of {} challenged across {} drop(s)",
                                outcome.report.failed_frames,
                                outcome.challenge.frames_challenged,
                                outcome.report.drops.len()
                            ),
                        )
                        .with_detail("phase", "por")
                        .with_detail("failed_frames", outcome.report.failed_frames as u64)
                        .with_detail(
                            "frames_challenged",
                            outcome.challenge.frames_challenged as u64,
                        )
                        .with_detail("seed", hex_bytes(&por_seed)),
                    );
                }
            }
            Err(error) => {
                por_failed = true;
                por_ok = false;
                por_detail = json!({
                    "seed": hex_bytes(&por_seed),
                    "error": error.to_string(),
                    "local_only": true,
                    "provider_requests": 0,
                });
                alerts.push(
                    AlertEvent::new(
                        AlertKind::PorFailure,
                        format!("Scheduled PoR challenge failed: {error}"),
                    )
                    .with_detail("phase", "por")
                    .with_detail("seed", hex_bytes(&por_seed)),
                );
            }
        }
    }

    let failed = report.failed.len();
    let ok = report.root_ok && failed == 0 && por_ok;
    let detail = json!({
        "root_ok": report.root_ok,
        "slabs_in_manifest": report.slabs_in_manifest,
        "slabs_sampled": report.slabs_sampled,
        "frames_verified": report.frames_verified,
        "failed": failed,
        "bytes_fetched": report.bytes_fetched,
        "estimated_cost_usd": report.estimated_cost_usd,
        "auditable_slabs": built.auditable_slabs,
        "not_auditable_slabs": built.not_auditable_slabs,
        "por": por_detail,
        "por_failed": por_failed,
    });
    let summary = format!(
        "PoR audit: root_ok={}, {}/{} frame(s) verified, {failed} failed, {} slab(s) sampled",
        report.root_ok, report.frames_verified, report.frames_in_manifest, report.slabs_sampled
    );
    if ok {
        ActionResult::ok(summary, detail, false)
    } else {
        if policy.alerting.on_scrub_failure || policy.alerting.on_anomaly {
            alerts.push(
                AlertEvent::new(
                    AlertKind::AuditAnomaly,
                    format!(
                        "Policy PoR audit failed: {failed} failed check(s), root_ok={}, por_ok={}",
                        report.root_ok, por_ok
                    ),
                )
                .with_detail("phase", "audit")
                .with_detail("failed", failed as u64)
                .with_detail("por_failed", por_failed),
            );
        }
        ActionResult::failed(
            summary,
            detail,
            format!(
                "PoR audit failed ({failed} check(s), root_ok={}, por_ok={})",
                report.root_ok, por_ok
            ),
            false,
        )
    }
}

fn drill_action(
    vault: &mut Vault,
    policy: &Policy,
    _now: u64,
    seed: u64,
    alerts: &mut Vec<AlertEvent>,
) -> ActionResult {
    let opts = limnium_core::DrillOptions {
        seq: None,
        seed,
        sample_count: DRILL_SAMPLE_FILES,
        scratch_parent: None,
        keep_scratch: false,
        rpo_target_ms: Some(policy.schedule.rpo_secs.saturating_mul(1_000)),
        rto_target_ms: None,
    };
    let report = match limnium_core::run_drill(vault, &opts) {
        Ok(report) => report,
        Err(error) => return ActionResult::from_error(&error),
    };
    let detail = json!({
        "passed": report.passed,
        "snapshot": report.snapshot,
        "files_selected": report.files_selected,
        "files_passed": report.files_passed,
        "files_failed": report.files_failed,
        "drops_verified": report.drops_verified,
        "rto_ms": report.rto_ms,
        "rpo_age_ms": report.rpo_age_ms,
        "rpo_compliant": report.rpo_compliant,
        "scratch_cleaned": report.scratch_cleaned,
    });
    let summary = format!(
        "restore drill {}: {}/{} file(s) verified, rto {} ms",
        if report.passed { "PASS" } else { "FAIL" },
        report.files_passed,
        report.files_selected,
        report.rto_ms
    );
    if report.passed {
        ActionResult::ok(summary, detail, false)
    } else {
        if policy.alerting.on_anomaly || policy.alerting.on_scrub_failure {
            alerts.push(
                AlertEvent::new(
                    AlertKind::AuditAnomaly,
                    format!(
                        "Policy restore drill failed: {} of {} sampled file(s) failed",
                        report.files_failed, report.files_selected
                    ),
                )
                .with_detail("phase", "drill")
                .with_detail("snapshot", report.snapshot)
                .with_detail("files_selected", report.files_selected as u64)
                .with_detail("files_failed", report.files_failed as u64),
            );
        }
        let error = report.error.clone().unwrap_or_else(|| {
            format!(
                "{} of {} file(s) failed",
                report.files_failed, report.files_selected
            )
        });
        ActionResult::failed(summary, detail, error, false)
    }
}

fn health_action(vault_dir: &Path, policy: &Policy, alerts: &mut Vec<AlertEvent>) -> ActionResult {
    let config = match limnium_core::provider_route::ProviderConfig::load(vault_dir) {
        Ok(config) => config,
        Err(error) => return ActionResult::from_error(&error),
    };
    if config.providers.is_empty() {
        return ActionResult::skipped("no providers configured");
    }
    let mut endpoints = config.providers.clone();
    endpoints.sort_by(|a, b| a.id.cmp(&b.id));
    let mut results = Vec::new();
    let mut failures = 0u64;
    for endpoint in &endpoints {
        match limnium_core::cloud::test_provider_endpoint(vault_dir, endpoint, false) {
            Ok(report) => {
                results.push(json!({
                    "provider": report.provider,
                    "transport": report.transport,
                    "ok": report.ok,
                    "latency_ms": report.latency_ms,
                    "objects_seen": report.objects_seen,
                    "message": report.message,
                    "warnings": report.warnings,
                }));
                if !report.ok {
                    failures += 1;
                }
            }
            Err(error) => {
                failures += 1;
                results.push(json!({
                    "provider": endpoint.id,
                    "ok": false,
                    "error": error.to_string(),
                }));
            }
        }
    }
    let checked = endpoints.len();
    let detail = json!({"providers": results, "checked": checked, "failed": failures});
    let summary = format!("checked {checked} provider(s), {failures} failed");
    if failures > 0 {
        if policy.alerting.on_anomaly {
            alerts.push(
                AlertEvent::new(
                    AlertKind::AuditAnomaly,
                    format!(
                        "Policy provider health check: {failures} of {checked} provider(s) failed"
                    ),
                )
                .with_detail("phase", "provider-health")
                .with_detail("failed", failures)
                .with_detail("checked", checked as u64),
            );
        }
        ActionResult::failed(
            summary,
            detail,
            format!("{failures} provider check(s) failed"),
            false,
        )
    } else {
        ActionResult::ok(summary, detail, false)
    }
}

fn anomaly_action(
    vault: &mut Vault,
    vault_dir: &Path,
    policy: &Policy,
    daemon: &mut DaemonConfig,
    options: &MaintenanceOptions,
    now: u64,
    alerts: &mut Vec<AlertEvent>,
) -> ActionResult {
    let report = match limnium_core::anomaly::analyze_vault(vault, &policy.anomaly, now) {
        Ok(report) => report,
        Err(error) => return ActionResult::from_error(&error),
    };
    if !report.anomalous {
        return ActionResult::ok(
            format!(
                "no anomalies detected ({} snapshot(s) analyzed)",
                report.snapshots_analyzed
            ),
            json!({
                "anomalous": false,
                "snapshots_analyzed": report.snapshots_analyzed,
                "max_severity": report.max_severity.as_str(),
                "incidents": 0,
            }),
            false,
        );
    }
    let holds = limnium_core::anomaly::recommended_holds(&report);
    let pin = if holds.is_empty() {
        None
    } else {
        match limnium_core::anomaly::apply_recommended_holds(vault_dir, &report, options.dry_run) {
            Ok(pin) => Some(pin),
            Err(error) => return ActionResult::from_error(&error),
        }
    };
    if let Some(pin) = &pin {
        if !options.dry_run && pin.written {
            let mut retention = daemon.retention.clone().unwrap_or_default();
            retention.hold.clone_from(&pin.holds);
            daemon.retention = Some(retention);
        }
    }
    let incidents = report.incidents.len();
    let severity = report.max_severity;
    if policy.alerting.on_anomaly && severity >= policy.alerting.min_severity {
        let mut event = AlertEvent::new(
            AlertKind::AuditAnomaly,
            format!(
                "Policy anomaly scan found {incidents} incident(s) (max severity {})",
                severity.as_str()
            ),
        )
        .with_detail("phase", "anomaly")
        .with_detail("incidents", incidents as u64)
        .with_detail("max_severity", severity.as_str());
        if let Some(pin) = &pin {
            event = event
                .with_detail("holds_added", pin.added.len() as u64)
                .with_detail("holds_already_held", pin.already_held.len() as u64);
        }
        alerts.push(event);
    }
    let summary = match &pin {
        Some(pin) => format!(
            "anomalous: {incidents} incident(s), max severity {}, holds added {} (already held {})",
            severity.as_str(),
            pin.added.len(),
            pin.already_held.len()
        ),
        None => format!(
            "anomalous: {incidents} incident(s), max severity {}, no pre-incident hold candidates",
            severity.as_str()
        ),
    };
    let detail = json!({
        "anomalous": true,
        "snapshots_analyzed": report.snapshots_analyzed,
        "max_severity": severity.as_str(),
        "incidents": incidents,
        "recommended_holds": holds,
        "pin": pin,
    });
    ActionResult::ok(summary, detail, options.dry_run)
}

/// Helper used by status/GUI: recompute the guardrail evaluation at the
/// vault's current tier footprint.
///
/// # Errors
///
/// Propagates policy validation/projection errors.
pub fn evaluate_guardrails(
    policy: &Policy,
    current: &TierBytes,
    now_ms: u64,
) -> limnium_core::Result<limnium_core::policy::GuardrailEvaluation> {
    let options = PlanOptions {
        years: 1,
        now_ms,
        current: *current,
        ..PlanOptions::default()
    };
    let projection = policy.plan(&options)?;
    Ok(projection.guardrails)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CloudSyncSchedule;
    use limnium_core::cost::CostConfig;
    use limnium_core::policy::ScrubCadenceMode;
    use limnium_core::provider_route::{ProviderConfig, ProviderEndpoint, ProviderTransport};
    use limnium_core::SnapshotOptions;
    use serde_json::json;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-maint-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn noise_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            for byte in z.to_le_bytes() {
                if out.len() == len {
                    break;
                }
                out.push(byte);
            }
        }
        out
    }

    fn snapshot_vault(name: &str) -> (std::path::PathBuf, Vault, std::path::PathBuf, u64) {
        let dir = temp_dir(name);
        let src = dir.join("src");
        std::fs::create_dir_all(&src).expect("src");
        std::fs::write(src.join("note.bin"), noise_bytes(200_000, 5)).expect("write");
        let vault_dir = dir.join("vault");
        let mut vault = Vault::open(&vault_dir).expect("open vault");
        let entry = vault
            .snapshot(&src, "tag", &SnapshotOptions::default())
            .expect("snapshot");
        (dir, vault, vault_dir, entry.created_ms)
    }

    fn base_policy() -> Policy {
        let mut policy = Policy::default();
        policy.retention.daily = Some(5);
        policy.maintenance.scrub_every_days = 1;
        policy.maintenance.scrub_mode = ScrubCadenceMode::Sample;
        policy.maintenance.scrub_percent = 50.0;
        policy.maintenance.audit_every_days = 1;
        policy.maintenance.restore_drill_every_days = 1;
        policy.maintenance.health_check_every_secs = 1;
        policy
    }

    fn action<'a>(report: &'a MaintenanceReport, name: &str) -> &'a MaintenanceAction {
        report
            .actions
            .iter()
            .find(|action| action.action == name)
            .unwrap_or_else(|| panic!("missing action {name}: {:?}", report.actions))
    }

    #[test]
    #[allow(clippy::too_many_lines)] // end-to-end cadence assertion matrix
    fn maintenance_runs_due_actions_with_injectable_clock_and_is_idempotent() {
        let (dir, mut vault, vault_dir, created_ms) = snapshot_vault("due");
        let policy = base_policy();
        let mut daemon = DaemonConfig::default();
        let mut state = MaintenanceState::default();
        let now = created_ms + 40 * DAY_MS;
        let options = MaintenanceOptions {
            dry_run: false,
            force: true,
            confirm_destructive: false,
            now_ms: Some(now),
        };
        let outcome = run_maintenance(
            &mut vault,
            &vault_dir,
            &policy,
            &mut daemon,
            &mut state,
            &options,
        );
        let report = outcome.report;
        assert!(report.ok, "{report:?}");
        assert_eq!(report.actions.len(), 8);
        assert_eq!(report.cycle, 1);

        // Tier transitions ran and recorded overrides.
        let tier = action(&report, ACTION_TIER);
        assert!(tier.due && tier.ran && tier.ok, "{tier:?}");
        assert!(
            tier.detail["transitions"].as_u64().unwrap_or(0) >= 1,
            "{tier:?}"
        );
        assert!(
            !limnium_core::TierState::load(&vault_dir)
                .expect("tier state")
                .overrides
                .is_empty(),
            "{tier:?}"
        );

        // Retention respects the dry_run_destructive guardrail by default.
        let retention = action(&report, ACTION_RETENTION);
        assert!(
            retention.due && retention.dry_run && retention.ok,
            "{retention:?}"
        );
        assert!(retention.summary.contains("would prune"), "{retention:?}");

        // Scrub, audit, drill, and anomaly scan all ran.
        for name in [ACTION_SCRUB, ACTION_AUDIT, ACTION_DRILL, ACTION_ANOMALY] {
            let entry = action(&report, name);
            assert!(entry.due && entry.ran && entry.ok, "{name}: {entry:?}");
        }
        // No providers configured: health is a clean skip.
        let health = action(&report, ACTION_HEALTH);
        assert_eq!(
            health.skipped_reason.as_deref(),
            Some("no providers configured")
        );
        // Cloud sync is air-gapped by default.
        let cloud = action(&report, ACTION_CLOUD_SYNC);
        assert!(!cloud.due);
        assert_eq!(cloud.skipped_reason.as_deref(), Some("cloud sync disabled"));

        // State persisted and reloadable.
        state.save(&vault_dir).expect("save state");
        let loaded = MaintenanceState::load(&vault_dir);
        assert_eq!(loaded, state);
        assert_eq!(loaded.last_run_ms, Some(now));
        assert!(loaded.last_report.is_some());

        // Same timestamp without force: cadence skips done daily actions.
        let later = MaintenanceOptions {
            dry_run: false,
            force: false,
            confirm_destructive: false,
            now_ms: Some(now + 1_000),
        };
        let outcome = run_maintenance(
            &mut vault,
            &vault_dir,
            &policy,
            &mut daemon,
            &mut state,
            &later,
        );
        let report = outcome.report;
        assert_eq!(
            action(&report, ACTION_SCRUB).skipped_reason.as_deref(),
            Some("not due")
        );
        assert_eq!(
            action(&report, ACTION_DRILL).skipped_reason.as_deref(),
            Some("not due")
        );
        assert_eq!(report.cycle, 2);
        // Tier has no remaining transitions once overrides are recorded.
        let tier = action(&report, ACTION_TIER);
        assert!(
            tier.ok && tier.summary.contains("no tier transitions"),
            "{tier:?}"
        );
        // Health cadence is 1 s, so it is due again.
        let health = action(&report, ACTION_HEALTH);
        assert!(health.due);

        // Advance one day: scrub is due again and with confirm_destructive
        // retention preview becomes a real prune.
        let next_day = MaintenanceOptions {
            dry_run: false,
            force: false,
            confirm_destructive: true,
            now_ms: Some(now + 2_000 + DAY_MS),
        };
        let outcome = run_maintenance(
            &mut vault,
            &vault_dir,
            &policy,
            &mut daemon,
            &mut state,
            &next_day,
        );
        let report = outcome.report;
        assert!(action(&report, ACTION_SCRUB).ran, "{report:?}");
        let retention = action(&report, ACTION_RETENTION);
        assert!(
            retention.ran && !retention.dry_run && retention.ok,
            "{retention:?}"
        );

        // Explicit dry run leaves the state untouched.
        let before = state.clone();
        let preview = MaintenanceOptions {
            dry_run: true,
            force: true,
            confirm_destructive: false,
            now_ms: Some(now + 3 * DAY_MS),
        };
        let outcome = run_maintenance(
            &mut vault,
            &vault_dir,
            &policy,
            &mut daemon,
            &mut state,
            &preview,
        );
        assert!(outcome.report.dry_run);
        assert_eq!(state, before, "dry run must not mutate maintenance state");
        assert_eq!(
            action(&outcome.report, ACTION_DRILL)
                .skipped_reason
                .as_deref(),
            Some("dry run")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)] // provider + cost-cap assertion matrix
    fn cloud_sync_action_runs_and_respects_cost_cap() {
        let (dir, mut vault, vault_dir, created_ms) = snapshot_vault("cloud");
        let provider_root = dir.join("provider-root");
        std::fs::create_dir_all(&provider_root).expect("provider root");
        let provider_config = ProviderConfig {
            providers: vec![ProviderEndpoint {
                id: "local".to_string(),
                transport: ProviderTransport::LocalDir {
                    root: provider_root.clone(),
                },
                latency_ms: 0,
                storage_class: None,
            }],
            allow_archive: false,
            limits: limnium_core::RateLimitConfig::default(),
        };
        provider_config.save(&vault_dir).expect("providers.json");
        vault
            .set_provider_config(&provider_config)
            .expect("load provider config");

        let mut policy = Policy::default();
        policy.cloud_sync.enabled = true;
        policy.cloud_sync.endpoint = Some("local".to_string());
        policy.cloud_sync.every_secs = Some(60);
        policy.maintenance.scrub_every_days = 0;
        policy.maintenance.audit_every_days = 0;
        policy.maintenance.restore_drill_every_days = 0;
        policy.maintenance.health_check_every_secs = 0;

        let mut daemon = DaemonConfig {
            cloud_sync: Some(CloudSyncSchedule {
                enabled: true,
                providers: vec!["local".to_string()],
                after_snapshot: false,
                max_objects_per_run: Some(16),
                bytes_per_second: None,
                resume: true,
                allow_archive: false,
                every_secs: Some(60),
            }),
            ..DaemonConfig::default()
        };
        let mut state = MaintenanceState::default();
        let options = MaintenanceOptions {
            dry_run: false,
            force: true,
            confirm_destructive: false,
            now_ms: Some(created_ms),
        };
        let outcome = run_maintenance(
            &mut vault,
            &vault_dir,
            &policy,
            &mut daemon,
            &mut state,
            &options,
        );
        let cloud = action(&outcome.report, ACTION_CLOUD_SYNC);
        assert!(cloud.due && cloud.ran && cloud.ok, "{cloud:?}");
        assert!(
            cloud.detail["replicas_written"].as_u64().unwrap_or(0) >= 1,
            "{cloud:?}"
        );
        assert!(
            std::fs::read_dir(&provider_root)
                .expect("provider dir")
                .next()
                .is_some(),
            "provider root should hold uploaded slab objects"
        );

        // Cost cap: a costly price row blocks the sync before uploading.
        let dir2 = temp_dir("cloud-cap");
        let cap_src = dir2.join("src");
        std::fs::create_dir_all(&cap_src).expect("cap_src");
        std::fs::write(cap_src.join("note.bin"), noise_bytes(200_000, 6)).expect("write");
        let cap_vault_path = dir2.join("vault");
        let mut cap_vault = Vault::open(&cap_vault_path).expect("open cap_vault");
        let entry = cap_vault
            .snapshot(&cap_src, "tag", &SnapshotOptions::default())
            .expect("snapshot2");
        let cap_root = dir2.join("provider-root");
        std::fs::create_dir_all(&cap_root).expect("cap_root");
        let cap_provider_config = ProviderConfig {
            providers: vec![ProviderEndpoint {
                id: "local".to_string(),
                transport: ProviderTransport::LocalDir {
                    root: cap_root.clone(),
                },
                latency_ms: 0,
                storage_class: None,
            }],
            allow_archive: false,
            limits: limnium_core::RateLimitConfig::default(),
        };
        cap_provider_config
            .save(&cap_vault_path)
            .expect("providers2");
        cap_vault
            .set_provider_config(&cap_provider_config)
            .expect("load provider config 2");
        let costly: limnium_core::cost::ProviderPricing = serde_json::from_value(json!({
            "id": "local",
            "name": "Costly local",
            "tier": "hot",
            "storage_per_tb_month": 1_000_000.0,
            "egress_per_tb": 0.0
        }))
        .expect("costly pricing");
        CostConfig {
            providers: vec![costly],
            tier_providers: std::collections::BTreeMap::default(),
        }
        .save(&cap_vault_path)
        .expect("cost.json");
        let mut capped = policy.clone();
        capped.guardrails.monthly_cost_cap_usd = Some(0.0001);
        let mut cap_daemon = daemon.clone();
        let mut cap_state = MaintenanceState::default();
        let cap_options = MaintenanceOptions {
            dry_run: false,
            force: true,
            confirm_destructive: false,
            now_ms: Some(entry.created_ms),
        };
        let outcome = run_maintenance(
            &mut cap_vault,
            &cap_vault_path,
            &capped,
            &mut cap_daemon,
            &mut cap_state,
            &cap_options,
        );
        let cloud = action(&outcome.report, ACTION_CLOUD_SYNC);
        assert!(cloud.due && !cloud.ok, "{cloud:?}");
        assert!(
            cloud
                .error
                .as_deref()
                .unwrap_or("")
                .contains("monthly-cost-cap"),
            "{cloud:?}"
        );
        assert!(
            std::fs::read_dir(&cap_root)
                .expect("cap_root dir")
                .next()
                .is_none(),
            "blocked sync must not upload"
        );
        assert!(!outcome.report.ok);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn anomaly_action_pins_holds_into_daemon_config() {
        let dir = temp_dir("anomaly");
        let src = dir.join("src");
        std::fs::create_dir_all(&src).expect("src");
        for index in 0..12 {
            let body = format!("document {index}: the lake remembers\n")
                .bytes()
                .cycle()
                .take(2048)
                .collect::<Vec<u8>>();
            std::fs::write(src.join(format!("doc{index:02}.txt")), body).expect("baseline");
        }
        let vault_dir = dir.join("vault");
        let mut vault = Vault::open(&vault_dir).expect("open vault");
        vault
            .snapshot(&src, "baseline", &SnapshotOptions::default())
            .expect("baseline snapshot");
        for index in 0..12 {
            let mut state = (index as u64 + 1).wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut body = Vec::with_capacity(2304);
            while body.len() < 2304 {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                body.extend_from_slice(&state.to_le_bytes());
            }
            body.truncate(2304);
            std::fs::write(src.join(format!("doc{index:02}.txt")), body).expect("modified");
        }
        let second = vault
            .snapshot(&src, "modified", &SnapshotOptions::default())
            .expect("modified snapshot");

        let mut policy = Policy::default();
        policy.maintenance.scrub_every_days = 0;
        policy.maintenance.restore_drill_every_days = 0;
        policy.maintenance.health_check_every_secs = 0;
        policy.maintenance.audit_every_days = 1;
        let mut daemon = DaemonConfig::default();
        let mut state = MaintenanceState::default();
        let options = MaintenanceOptions {
            dry_run: false,
            force: true,
            confirm_destructive: false,
            now_ms: Some(second.created_ms + 1_000),
        };
        let outcome = run_maintenance(
            &mut vault,
            &vault_dir,
            &policy,
            &mut daemon,
            &mut state,
            &options,
        );
        let anomaly = action(&outcome.report, ACTION_ANOMALY);
        assert!(anomaly.ok, "{anomaly:?}");
        assert_eq!(anomaly.detail["anomalous"], true, "{anomaly:?}");
        assert_eq!(
            anomaly.detail["recommended_holds"],
            json!([1]),
            "{anomaly:?}"
        );
        let retention = daemon.retention.as_ref().expect("daemon retention holds");
        assert!(retention.hold.contains(&1), "{retention:?}");
        let on_disk: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(vault_dir.join("daemon.json")).expect("daemon.json"),
        )
        .expect("daemon json");
        assert_eq!(on_disk["retention"]["hold"], json!([1]));
        assert!(
            outcome
                .alerts
                .iter()
                .any(|alert| alert.kind == AlertKind::AuditAnomaly),
            "anomaly should raise an alert"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn anomaly_cadence_is_independent_of_audit_cadence() {
        let (dir, mut vault, vault_dir, created_ms) = snapshot_vault("anomaly-cadence");
        let mut policy = Policy::default();
        policy.maintenance.scrub_every_days = 0;
        policy.maintenance.restore_drill_every_days = 0;
        policy.maintenance.health_check_every_secs = 0;
        policy.maintenance.audit_every_days = 1;
        policy.maintenance.anomaly_every_days = 0;
        let mut daemon = DaemonConfig::default();
        let mut state = MaintenanceState::default();
        let t0 = created_ms + 2 * DAY_MS;
        let forced = MaintenanceOptions {
            dry_run: false,
            force: true,
            confirm_destructive: false,
            now_ms: Some(t0),
        };
        let outcome = run_maintenance(
            &mut vault,
            &vault_dir,
            &policy,
            &mut daemon,
            &mut state,
            &forced,
        );
        let anomaly = action(&outcome.report, ACTION_ANOMALY);
        assert!(!anomaly.due && !anomaly.ran, "{anomaly:?}");
        assert_eq!(
            anomaly.skipped_reason.as_deref(),
            Some("disabled (anomaly_every_days = 0)")
        );
        let audit = action(&outcome.report, ACTION_AUDIT);
        assert!(audit.due && audit.ran && audit.ok, "{audit:?}");

        // Independent interval: anomaly every 2 days, audit every day.
        policy.maintenance.anomaly_every_days = 2;
        let mut state = MaintenanceState::default();
        let outcome = run_maintenance(
            &mut vault,
            &vault_dir,
            &policy,
            &mut daemon,
            &mut state,
            &forced,
        );
        assert!(
            action(&outcome.report, ACTION_ANOMALY).ran,
            "{:?}",
            outcome.report
        );
        assert!(action(&outcome.report, ACTION_AUDIT).ran);

        // One day later: audit is due again, the 2-day anomaly scan is not.
        let next_day = MaintenanceOptions {
            dry_run: false,
            force: false,
            confirm_destructive: false,
            now_ms: Some(t0 + DAY_MS + 1_000),
        };
        let outcome = run_maintenance(
            &mut vault,
            &vault_dir,
            &policy,
            &mut daemon,
            &mut state,
            &next_day,
        );
        assert!(
            action(&outcome.report, ACTION_AUDIT).ran,
            "{:?}",
            outcome.report
        );
        let anomaly = action(&outcome.report, ACTION_ANOMALY);
        assert!(!anomaly.due, "{anomaly:?}");
        assert_eq!(anomaly.skipped_reason.as_deref(), Some("not due"));

        // Two days after the last anomaly run it is due again.
        let two_days = MaintenanceOptions {
            dry_run: false,
            force: false,
            confirm_destructive: false,
            now_ms: Some(t0 + 2 * DAY_MS + 1_000),
        };
        let outcome = run_maintenance(
            &mut vault,
            &vault_dir,
            &policy,
            &mut daemon,
            &mut state,
            &two_days,
        );
        let anomaly = action(&outcome.report, ACTION_ANOMALY);
        assert!(anomaly.due && anomaly.ran && anomaly.ok, "{anomaly:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn por_framable_vault(name: &str) -> (std::path::PathBuf, Vault, std::path::PathBuf, u64) {
        let dir = temp_dir(name);
        let src = dir.join("src");
        std::fs::create_dir_all(&src).expect("src");
        let line = b"line the quick brown limnium fox jumps over the lazy lake 0123456789\n";
        let text: Vec<u8> = line.iter().copied().cycle().take(3_000_000).collect();
        std::fs::write(src.join("big.txt"), &text).expect("write");
        let vault_dir = dir.join("vault");
        let mut vault = Vault::open(&vault_dir).expect("open vault");
        let opts = SnapshotOptions {
            profile: Some("max-speed".to_string()),
            avg_chunk_size: Some(4 * 1024 * 1024),
            ..SnapshotOptions::default()
        };
        let entry = vault.snapshot(&src, "tag", &opts).expect("snapshot");
        (dir, vault, vault_dir, entry.created_ms)
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn scheduled_por_and_deep_verify_update_coverage_and_alert_on_failure() {
        let (dir, mut vault, vault_dir, created_ms) = por_framable_vault("por-deep");
        let mut policy = Policy::default();
        policy.maintenance.scrub_every_days = 1;
        policy.maintenance.scrub_mode = ScrubCadenceMode::Sample;
        policy.maintenance.scrub_percent = 50.0;
        policy.maintenance.audit_every_days = 1;
        policy.maintenance.anomaly_every_days = 0;
        policy.maintenance.restore_drill_every_days = 0;
        policy.maintenance.health_check_every_secs = 0;
        let mut daemon = DaemonConfig::default();
        let mut state = MaintenanceState::default();
        let options = MaintenanceOptions {
            dry_run: false,
            force: true,
            confirm_destructive: false,
            now_ms: Some(created_ms + 5_000),
        };
        let outcome = run_maintenance(
            &mut vault,
            &vault_dir,
            &policy,
            &mut daemon,
            &mut state,
            &options,
        );
        let report = &outcome.report;
        assert!(report.ok, "{report:?}");

        // Scheduled deep verify runs through the engine orchestrator and
        // folds its result into the verify-coverage ledger.
        let scrub = action(report, ACTION_SCRUB);
        assert!(scrub.due && scrub.ran && scrub.ok, "{scrub:?}");
        assert_eq!(scrub.detail["deep"], true, "{scrub:?}");
        assert!(
            scrub.detail["deep_slabs_total"].as_u64().unwrap_or(0) >= 1,
            "{scrub:?}"
        );
        assert!(
            scrub.detail["coverage"].as_f64().unwrap_or(0.0) > 0.0,
            "{scrub:?}"
        );

        // Scheduled sampled PoR challenge verifies LMSK v2 frames, records
        // coverage, and raises no por_failure on a clean vault.
        let audit = action(report, ACTION_AUDIT);
        assert!(audit.due && audit.ran && audit.ok, "{audit:?}");
        let por = &audit.detail["por"];
        assert!(
            por["drops_challenged"].as_u64().unwrap_or(0) >= 1,
            "{audit:?}"
        );
        assert!(
            por["frames_challenged"].as_u64().unwrap_or(0) >= 1,
            "{audit:?}"
        );
        assert_eq!(
            por["frames_verified"], por["frames_challenged"],
            "{audit:?}"
        );
        assert_eq!(por["failed_frames"], 0, "{audit:?}");
        assert!(por["coverage"].as_f64().unwrap_or(0.0) > 0.0, "{audit:?}");
        assert_eq!(por["local_only"], true, "{audit:?}");
        assert_eq!(por["provider_requests"], 0, "{audit:?}");
        assert!(vault_dir.join("coverage.json").is_file());
        let ledger = crate::health::load_coverage(&vault_dir).expect("coverage ledger");
        assert!(ledger.coverage > 0.0, "{ledger:?}");
        assert!(
            outcome
                .alerts
                .iter()
                .all(|alert| alert.kind != AlertKind::PorFailure),
            "{:?}",
            outcome.alerts
        );

        // Corrupt every LMSK v2 frame's compressed bytes: the next
        // scheduled PoR challenge must fail and raise por_failure.
        let slabs = vault.slab_paths().expect("slab paths");
        let built = limnium_core::por::build_manifest(&slabs).expect("manifest");
        assert!(built.frames >= 1, "need frame-auditable drops: {built:?}");
        for slab in &built.manifest.slabs {
            let path = vault_dir.join(&slab.file);
            let mut bytes = std::fs::read(&path).expect("slab");
            let mut changed = false;
            for drop in &slab.drops {
                for frame in &drop.frames {
                    let offset = frame.start as usize;
                    if offset < bytes.len() {
                        bytes[offset] ^= 0xFF;
                        changed = true;
                    }
                }
            }
            if changed {
                std::fs::write(&path, &bytes).expect("write corrupted slab");
            }
        }
        policy.maintenance.scrub_every_days = 0;
        let next = MaintenanceOptions {
            dry_run: false,
            force: true,
            confirm_destructive: false,
            now_ms: Some(created_ms + 10_000),
        };
        let outcome = run_maintenance(
            &mut vault,
            &vault_dir,
            &policy,
            &mut daemon,
            &mut state,
            &next,
        );
        let audit = action(&outcome.report, ACTION_AUDIT);
        assert!(
            !audit.ok,
            "corrupted frames must fail the scheduled PoR audit: {audit:?}"
        );
        assert_eq!(audit.detail["por_failed"], true, "{audit:?}");
        assert!(
            outcome
                .alerts
                .iter()
                .any(|alert| alert.kind == AlertKind::PorFailure),
            "expected por_failure alert: {:?}",
            outcome.alerts
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
