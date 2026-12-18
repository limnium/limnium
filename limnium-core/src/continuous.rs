//! Continuous sync trigger (#94): an optional, off-by-default mode
//! where the daemon snapshots a source after the OS event journal has
//! been quiet for a debounce window, instead of waiting for the
//! periodic RPO timer.
//!
//! The decision helper is pure: given the journal's pending change
//! count, its first/last event timestamps, the last snapshot time, and
//! the current time, it decides whether to snapshot now, wait, or stay
//! idle. Snapshots retain versions; restore conflict handling is the
//! existing `--overwrite` / `pit::sync` contract.

use serde::{Deserialize, Serialize};

/// Default quiet (debounce) window in seconds.
pub const DEFAULT_CONTINUOUS_DEBOUNCE_SECS: u64 = 30;
/// Default cap from the first pending change to a snapshot, in seconds.
pub const DEFAULT_CONTINUOUS_MAX_DELAY_SECS: u64 = 120;
/// Default floor between two continuous snapshots, in seconds.
pub const DEFAULT_CONTINUOUS_MIN_INTERVAL_SECS: u64 = 30;

fn default_debounce_secs() -> u64 {
    DEFAULT_CONTINUOUS_DEBOUNCE_SECS
}

fn default_max_delay_secs() -> u64 {
    DEFAULT_CONTINUOUS_MAX_DELAY_SECS
}

fn default_min_interval_secs() -> u64 {
    DEFAULT_CONTINUOUS_MIN_INTERVAL_SECS
}

/// Continuous sync settings stored in `daemon.json` under
/// `continuous` (serde-defaulted; older configs load disabled).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContinuousSyncConfig {
    /// Off by default.
    #[serde(default)]
    pub enabled: bool,
    /// Snapshot once journal activity has been quiet for this long.
    #[serde(default = "default_debounce_secs")]
    pub debounce_secs: u64,
    /// Upper bound from the first pending change while writes keep
    /// arriving (0 disables the cap).
    #[serde(default = "default_max_delay_secs")]
    pub max_delay_secs: u64,
    /// Minimum gap between two consecutive snapshots (0 disables the
    /// floor).
    #[serde(default = "default_min_interval_secs")]
    pub min_interval_secs: u64,
}

impl Default for ContinuousSyncConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            debounce_secs: DEFAULT_CONTINUOUS_DEBOUNCE_SECS,
            max_delay_secs: DEFAULT_CONTINUOUS_MAX_DELAY_SECS,
            min_interval_secs: DEFAULT_CONTINUOUS_MIN_INTERVAL_SECS,
        }
    }
}

impl ContinuousSyncConfig {
    /// Disabled config (same as the default).
    #[must_use]
    pub fn disabled() -> Self {
        Self::default()
    }

    /// Enabled config from a debounce/idle window in seconds: max delay
    /// is four windows and the minimum interval is one window.
    #[must_use]
    pub fn from_secs(debounce_secs: u64) -> Self {
        Self {
            enabled: true,
            debounce_secs,
            max_delay_secs: debounce_secs.saturating_mul(4),
            min_interval_secs: debounce_secs,
        }
    }

    /// Whether triggers should be evaluated at all.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.enabled && self.debounce_secs > 0
    }

    /// Validate user-supplied values; `Err` carries a user-facing
    /// message.
    pub fn validate(&self) -> Result<(), String> {
        if self.enabled && self.debounce_secs == 0 {
            return Err("continuous debounce_secs must be greater than zero".to_string());
        }
        Ok(())
    }
}

/// Inputs to the pure trigger decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContinuousInput {
    /// Journal entries recorded since the last consumed snapshot.
    pub pending_changes: u64,
    /// Timestamp of the oldest unconsumed journal entry.
    pub first_pending_ms: Option<u64>,
    /// Timestamp of the most recent journal entry.
    pub last_change_ms: Option<u64>,
    /// Completion time of the last successful snapshot.
    pub last_snapshot_ms: u64,
    /// Current unix time in milliseconds.
    pub now_ms: u64,
}

/// Why a continuous snapshot is due.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContinuousTriggerReason {
    /// Journal activity has been quiet for the debounce window.
    Debounced,
    /// Writes kept arriving until the max-delay cap expired.
    MaxDelay,
}

impl ContinuousTriggerReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debounced => "debounced",
            Self::MaxDelay => "max-delay",
        }
    }
}

/// Result of evaluating the continuous sync trigger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContinuousDecision {
    /// Nothing pending (or continuous sync disabled).
    Idle,
    /// Pending changes exist but the debounce/idle window, max delay,
    /// or minimum interval still holds.
    Wait { remaining_ms: u64 },
    /// Snapshot now.
    Snapshot {
        pending: u64,
        reason: ContinuousTriggerReason,
    },
}

/// Decide whether journal activity should trigger a snapshot now.
///
/// A snapshot becomes due at the earliest of the debounce deadline
/// (`last_change + debounce_secs`) and the max-delay deadline
/// (`first_pending + max_delay_secs`, when enabled); it is never taken
/// before `last_snapshot + min_interval_secs`.
#[must_use]
pub fn decide_continuous_snapshot(
    input: ContinuousInput,
    config: &ContinuousSyncConfig,
) -> ContinuousDecision {
    if !config.is_active() || input.pending_changes == 0 {
        return ContinuousDecision::Idle;
    }
    // Missing timestamps anchor at the last snapshot so pending entries
    // without recorded activity still become due after one window.
    let last_change = input
        .last_change_ms
        .or(input.first_pending_ms)
        .unwrap_or(input.last_snapshot_ms);
    let debounce_due = last_change.saturating_add(config.debounce_secs.saturating_mul(1_000));
    let max_delay_due = if config.max_delay_secs == 0 {
        u64::MAX
    } else {
        let first = input.first_pending_ms.unwrap_or(last_change);
        first.saturating_add(config.max_delay_secs.saturating_mul(1_000))
    };
    let activity_due = debounce_due.min(max_delay_due);
    let interval_due = if config.min_interval_secs == 0 {
        0
    } else {
        input
            .last_snapshot_ms
            .saturating_add(config.min_interval_secs.saturating_mul(1_000))
    };
    let due_at = activity_due.max(interval_due);
    if input.now_ms >= due_at {
        let reason = if max_delay_due <= debounce_due {
            ContinuousTriggerReason::MaxDelay
        } else {
            ContinuousTriggerReason::Debounced
        };
        ContinuousDecision::Snapshot {
            pending: input.pending_changes,
            reason,
        }
    } else {
        ContinuousDecision::Wait {
            remaining_ms: due_at - input.now_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(pending: u64, first: u64, last: u64, snapshot: u64, now: u64) -> ContinuousInput {
        ContinuousInput {
            pending_changes: pending,
            first_pending_ms: Some(first),
            last_change_ms: Some(last),
            last_snapshot_ms: snapshot,
            now_ms: now,
        }
    }

    #[test]
    fn disabled_or_empty_is_idle() {
        let cfg = ContinuousSyncConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(
            decide_continuous_snapshot(input(5, 0, 0, 0, 1_000_000), &cfg),
            ContinuousDecision::Idle
        );
        let enabled = ContinuousSyncConfig::from_secs(10);
        assert!(enabled.enabled);
        assert_eq!(
            decide_continuous_snapshot(input(0, 0, 0, 0, 1_000_000), &enabled),
            ContinuousDecision::Idle
        );
    }

    #[test]
    fn debounce_waits_for_quiet_window() {
        let cfg = ContinuousSyncConfig {
            enabled: true,
            debounce_secs: 30,
            max_delay_secs: 120,
            min_interval_secs: 0,
        };
        // Change at t=10s; now=20s -> 20s remaining until quiet at 40s.
        assert_eq!(
            decide_continuous_snapshot(input(1, 10_000, 10_000, 0, 20_000), &cfg),
            ContinuousDecision::Wait {
                remaining_ms: 20_000
            }
        );
        // New activity at 35s pushes the debounce deadline to 65s.
        assert_eq!(
            decide_continuous_snapshot(input(2, 10_000, 35_000, 0, 40_000), &cfg),
            ContinuousDecision::Wait {
                remaining_ms: 25_000
            }
        );
        // Quiet through 65s -> snapshot.
        assert_eq!(
            decide_continuous_snapshot(input(2, 10_000, 35_000, 0, 65_000), &cfg),
            ContinuousDecision::Snapshot {
                pending: 2,
                reason: ContinuousTriggerReason::Debounced
            }
        );
    }

    #[test]
    fn max_delay_caps_continuous_activity() {
        let cfg = ContinuousSyncConfig {
            enabled: true,
            debounce_secs: 30,
            max_delay_secs: 60,
            min_interval_secs: 0,
        };
        // Writes every 10s: first at 0, latest at 50; debounce due 80,
        // max delay due 60 -> snapshot at 60 with reason max-delay.
        assert_eq!(
            decide_continuous_snapshot(input(9, 0, 50_000, 0, 55_000), &cfg),
            ContinuousDecision::Wait {
                remaining_ms: 5_000
            }
        );
        assert_eq!(
            decide_continuous_snapshot(input(9, 0, 50_000, 0, 60_000), &cfg),
            ContinuousDecision::Snapshot {
                pending: 9,
                reason: ContinuousTriggerReason::MaxDelay
            }
        );
        // A zero max delay disables the cap (debounce only).
        let no_cap = ContinuousSyncConfig {
            max_delay_secs: 0,
            ..cfg.clone()
        };
        assert_eq!(
            decide_continuous_snapshot(input(9, 0, 50_000, 0, 60_000), &no_cap),
            ContinuousDecision::Wait {
                remaining_ms: 20_000
            }
        );
    }

    #[test]
    fn min_interval_floor_holds_snapshots() {
        let cfg = ContinuousSyncConfig {
            enabled: true,
            debounce_secs: 5,
            max_delay_secs: 20,
            min_interval_secs: 60,
        };
        // Last snapshot at 0; change at 10s, now at 16s: debounce due
        // 15s but interval floor is 60s.
        assert_eq!(
            decide_continuous_snapshot(input(1, 10_000, 10_000, 0, 16_000), &cfg),
            ContinuousDecision::Wait {
                remaining_ms: 44_000
            }
        );
        assert_eq!(
            decide_continuous_snapshot(input(1, 10_000, 10_000, 0, 60_000), &cfg),
            ContinuousDecision::Snapshot {
                pending: 1,
                reason: ContinuousTriggerReason::Debounced
            }
        );
    }

    #[test]
    fn config_defaults_and_missing_timestamps() {
        let legacy: ContinuousSyncConfig = serde_json::from_str("{}").expect("legacy");
        assert!(!legacy.enabled);
        let minimal: ContinuousSyncConfig =
            serde_json::from_str(r#"{"enabled":true}"#).expect("minimal");
        assert!(minimal.enabled);
        assert_eq!(minimal.debounce_secs, DEFAULT_CONTINUOUS_DEBOUNCE_SECS);
        assert_eq!(minimal.max_delay_secs, DEFAULT_CONTINUOUS_MAX_DELAY_SECS);
        assert_eq!(
            minimal.min_interval_secs,
            DEFAULT_CONTINUOUS_MIN_INTERVAL_SECS
        );
        let secs = ContinuousSyncConfig::from_secs(10);
        assert_eq!(secs.debounce_secs, 10);
        assert_eq!(secs.max_delay_secs, 40);
        assert_eq!(secs.min_interval_secs, 10);
        let json = serde_json::to_string(&secs).expect("serialize");
        let back: ContinuousSyncConfig = serde_json::from_str(&json).expect("roundtrip");
        assert_eq!(back, secs);
        assert!(ContinuousSyncConfig::default().validate().is_ok());
        let bad = ContinuousSyncConfig {
            enabled: true,
            debounce_secs: 0,
            ..ContinuousSyncConfig::default()
        };
        assert!(bad.validate().is_err());
        // Missing timestamps anchor at the last snapshot: pending
        // entries without recorded activity become due immediately when
        // the interval allows, or after one window from that snapshot.
        let cfg = ContinuousSyncConfig::from_secs(5);
        let missing = ContinuousInput {
            pending_changes: 3,
            first_pending_ms: None,
            last_change_ms: None,
            last_snapshot_ms: 0,
            now_ms: 100_000,
        };
        assert_eq!(
            decide_continuous_snapshot(missing, &cfg),
            ContinuousDecision::Snapshot {
                pending: 3,
                reason: ContinuousTriggerReason::Debounced
            }
        );
        assert_eq!(
            decide_continuous_snapshot(
                ContinuousInput {
                    last_snapshot_ms: 100_000,
                    now_ms: 100_500,
                    ..missing
                },
                &cfg
            ),
            ContinuousDecision::Wait {
                remaining_ms: 4_500
            }
        );
    }
}
