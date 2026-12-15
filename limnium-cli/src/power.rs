//! Host power and thermal state for the RPO schedule (#56).
//!
//! With the default `power_policy = "ac-only"`, the daemon defers
//! *scheduled* snapshots while the machine is on battery or seriously
//! thermally throttled; `"always"` snapshots unconditionally. Reads
//! are best-effort: when the host gives no answer (desktops, VMs,
//! unknown kernels) the state is healthy, because missing data must
//! never stall backups.
//!
//! macOS note: `IOKit` power-source queries would need
//! `objc2-io-kit`, which is not in this workspace's dependency tree
//! (gpui pulls only the objc2 GUI crates). Adding a heavyweight FFI
//! dependency for two booleans is not worth it, so this module shells
//! out to `pmset` and `sysctl`. This is a product path, not engine
//! code, so the engine's no-subprocess law does not bind here; the
//! commands are exec'd on the schedule thread at most once per
//! cycle.

/// Point-in-time host power/thermal health.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PowerState {
    /// Running on battery rather than drawing from AC.
    pub on_battery: bool,
    /// Thermal pressure is serious enough to defer heavy work.
    pub thermal_serious: bool,
}

impl PowerState {
    /// Why the schedule should pause, if it should. Battery wins
    /// over thermal so the pause reason is stable and reportable.
    #[must_use]
    pub fn pause_reason(&self) -> Option<&'static str> {
        if self.on_battery {
            Some("battery")
        } else if self.thermal_serious {
            Some("thermal")
        } else {
            None
        }
    }
}

/// Should a scheduled snapshot run now, given the configured policy?
///
/// `"ac-only"` defers while on battery or seriously throttled;
/// anything else (`"always"`, or an unknown value) runs
/// unconditionally.
#[must_use]
pub fn should_snapshot(policy: &str, state: PowerState) -> bool {
    policy != "ac-only" || state.pause_reason().is_none()
}

/// Poll the host for its current power/thermal state.
#[must_use]
pub fn power_state() -> PowerState {
    PowerState {
        on_battery: on_battery(),
        thermal_serious: thermal_serious(),
    }
}

/// `true` when the host is known to be drawing from a battery.
#[cfg(target_os = "macos")]
fn on_battery() -> bool {
    std::process::Command::new("pmset")
        .args(["-g", "batt"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| parse_pmset_on_battery(&String::from_utf8_lossy(&out.stdout)))
        .unwrap_or(false)
}

/// `true` when any thermal level the host reports is serious.
#[cfg(target_os = "macos")]
fn thermal_serious() -> bool {
    ["kern.thermallevel", "machdep.xcpm.cpu_thermal_level"]
        .into_iter()
        .any(|oid| sysctl_level(oid).is_some_and(|level| level >= 1))
}

/// `true` when a power supply in sysfs reports it is discharging.
#[cfg(target_os = "linux")]
fn on_battery() -> bool {
    let Ok(entries) = std::fs::read_dir("/sys/class/power_supply") else {
        return false;
    };
    entries.flatten().any(|entry| {
        std::fs::read_to_string(entry.path().join("status"))
            .map(|status| status.trim() == "Discharging")
            .unwrap_or(false)
    })
}

/// `true` when any CPU core reports a nonzero throttle level.
/// Missing files (most kernels) mean healthy.
#[cfg(target_os = "linux")]
fn thermal_serious() -> bool {
    let Ok(entries) = std::fs::read_dir("/sys/devices/system/cpu") else {
        return false;
    };
    entries.flatten().any(|entry| {
        std::fs::read_to_string(entry.path().join("thermal_throttle/throttle_level"))
            .ok()
            .and_then(|text| parse_level(&text))
            .is_some_and(|level| level > 0)
    })
}

/// Windows daemon does not exist yet (#55 covers named pipes); the
/// host is assumed on AC until a `GetSystemPowerStatus` probe lands.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn on_battery() -> bool {
    false
}

/// Windows daemon does not exist yet (#55); assumed thermally fine.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn thermal_serious() -> bool {
    false
}

/// Parse `pmset -g batt` output: `Some(true)` = on battery,
/// `Some(false)` = on AC, `None` = unrecognized (desktop Macs and
/// VMs may print no "Now drawing from" line).
#[cfg(target_os = "macos")]
fn parse_pmset_on_battery(output: &str) -> Option<bool> {
    for line in output.lines() {
        if line.trim_start().starts_with("Now drawing from") {
            return Some(line.contains("Battery Power"));
        }
    }
    None
}

/// Read `sysctl -n <oid>` as an integer level, `None` when the oid
/// is unknown or the value is not an integer.
#[cfg(target_os = "macos")]
fn sysctl_level(oid: &str) -> Option<i64> {
    let output = std::process::Command::new("sysctl")
        .arg("-n")
        .arg(oid)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_level(&String::from_utf8_lossy(&output.stdout))
}

/// Parse a host-reported integer level such as `"0\n"`.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn parse_level(text: &str) -> Option<i64> {
    text.trim().parse::<i64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pause_reason_prefers_battery_over_thermal() {
        assert_eq!(PowerState::default().pause_reason(), None);
        assert_eq!(
            PowerState {
                on_battery: true,
                thermal_serious: true,
            }
            .pause_reason(),
            Some("battery")
        );
        assert_eq!(
            PowerState {
                on_battery: false,
                thermal_serious: true,
            }
            .pause_reason(),
            Some("thermal")
        );
        assert_eq!(
            PowerState {
                on_battery: true,
                thermal_serious: false,
            }
            .pause_reason(),
            Some("battery")
        );
    }

    #[test]
    fn policy_decision_defers_only_ac_only_unhealthy() {
        let healthy = PowerState::default();
        let battery = PowerState {
            on_battery: true,
            thermal_serious: false,
        };
        let hot = PowerState {
            on_battery: false,
            thermal_serious: true,
        };
        // ac-only: snapshot on AC, defer on battery or thermal.
        assert!(should_snapshot("ac-only", healthy));
        assert!(!should_snapshot("ac-only", battery));
        assert!(!should_snapshot("ac-only", hot));
        // always: snapshot regardless.
        assert!(should_snapshot("always", healthy));
        assert!(should_snapshot("always", battery));
        assert!(should_snapshot("always", hot));
        // Unknown values act as "always" (never stall backups).
        assert!(should_snapshot("turbo", battery));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn pmset_output_parses() {
        let ac = "Now drawing from 'AC Power'\n\
                  -InternalBattery-0 (id=8912995)\t96%; charging; 0:36 remaining present: true\n";
        assert_eq!(parse_pmset_on_battery(ac), Some(false));
        let battery = "Now drawing from 'Battery Power'\n\
                       -InternalBattery-0 (id=8912995)\t92%; discharging; 4:12 remaining present: true\n";
        assert_eq!(parse_pmset_on_battery(battery), Some(true));
        // Leading whitespace on the source line must not matter.
        assert_eq!(
            parse_pmset_on_battery(" Now drawing from 'Battery Power'\n"),
            Some(true)
        );
        // Desktops and VMs print no power-source line.
        assert_eq!(parse_pmset_on_battery("No batteries installed.\n"), None);
        assert_eq!(parse_pmset_on_battery(""), None);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn levels_parse() {
        assert_eq!(parse_level("0\n"), Some(0));
        assert_eq!(parse_level("2\n"), Some(2));
        assert_eq!(parse_level(" 1 "), Some(1));
        assert_eq!(parse_level(""), None);
        assert_eq!(parse_level("unknown oid\n"), None);
    }
}
