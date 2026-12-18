//! macOS APFS local-snapshot consistency hook (#93), opt-in only.
//!
//! When explicitly requested (`--apfs-snapshot`, or the daemon
//! `apfs_snapshot` schedule option) a snapshot run first asks
//! `/usr/bin/tmutil` for an APFS local snapshot of the boot volume so
//! the backup reads a consistent filesystem point-in-time. This is a
//! platform consistency aid, not part of the vault format: it is a
//! no-op with a warning on non-macOS hosts or when `tmutil` is
//! unavailable/permission-denied, and a backup never fails because of
//! it. Command construction and output parsing are pure functions so
//! tests never invoke `tmutil`.

use std::process::Command;

use serde::{Deserialize, Serialize};

/// Absolute path to the macOS Time Machine utility.
pub const TMUTIL_PATH: &str = "/usr/bin/tmutil";
/// Name prefix used by macOS for local APFS snapshots.
pub const APFS_SNAPSHOT_PREFIX: &str = "com.apple.TimeMachine.";

/// The argv for creating a local APFS snapshot.
#[must_use]
pub fn create_command() -> (&'static str, &'static [&'static str]) {
    (TMUTIL_PATH, &["localsnapshot"])
}

/// The argv for listing local APFS snapshots of `/`.
#[must_use]
pub fn list_command() -> (&'static str, &'static [&'static str]) {
    (TMUTIL_PATH, &["listlocalsnapshots", "/"])
}

/// Captured result of one external command (test-injectable).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Injectable command runner: production uses [`SystemRunner`], tests
/// use a fake so `tmutil` is never actually executed.
pub trait ApfsRunner {
    fn run(&self, program: &str, args: &[&str]) -> std::io::Result<CommandOutput>;
}

/// The real process runner.
pub struct SystemRunner;

impl ApfsRunner for SystemRunner {
    fn run(&self, program: &str, args: &[&str]) -> std::io::Result<CommandOutput> {
        let output = Command::new(program).args(args).output()?;
        Ok(CommandOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// Host platform gate for the hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    MacOs,
    Other,
}

/// Host platform as seen by [`create_local_snapshot`].
#[must_use]
pub fn host_platform() -> Platform {
    if cfg!(target_os = "macos") {
        Platform::MacOs
    } else {
        Platform::Other
    }
}

/// Outcome of the opt-in APFS local-snapshot hook. `status` is one of
/// `created`, `disabled`, `unsupported`, `unavailable`, or `failed`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApfsOutcome {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

impl ApfsOutcome {
    #[must_use]
    pub fn created(snapshot: Option<String>, warning: Option<String>) -> Self {
        Self {
            status: "created".to_string(),
            snapshot,
            warning,
        }
    }

    #[must_use]
    pub fn is_created(&self) -> bool {
        self.status == "created"
    }
}

/// Parse the snapshot name from `tmutil localsnapshot` stdout.
///
/// Accepts both the date-form line (`Created local snapshot with
/// date: YYYY-MM-DD-HHMMSS`) and an already-qualified
/// `com.apple.TimeMachine.*` name.
#[must_use]
pub fn parse_create_output(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        for token in line
            .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | '(' | ')'))
        {
            let token = token.trim_end_matches('.');
            if token.len() > APFS_SNAPSHOT_PREFIX.len() && token.starts_with(APFS_SNAPSHOT_PREFIX) {
                return Some(token.to_string());
            }
        }
        if let Some((_, rest)) = line.split_once("date:") {
            let date = rest.trim().trim_end_matches('.');
            if is_snapshot_date(date) {
                return Some(format!("{APFS_SNAPSHOT_PREFIX}{date}.local"));
            }
        }
    }
    None
}

fn is_snapshot_date(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    parts.len() == 4
        && parts[0].len() == 4
        && parts[1].len() == 2
        && parts[2].len() == 2
        && parts[3].len() == 6
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

/// Parse snapshot names from `tmutil listlocalsnapshots /` stdout,
/// ignoring headers and blank lines while preserving output order.
#[must_use]
pub fn parse_list_output(stdout: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim().trim_end_matches('\r');
        if trimmed.len() > APFS_SNAPSHOT_PREFIX.len()
            && trimmed.starts_with(APFS_SNAPSHOT_PREFIX)
            && !names.iter().any(|name| name == trimmed)
        {
            names.push(trimmed.to_string());
        }
    }
    names
}

fn first_nonempty(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_string)
}

/// Create a local APFS snapshot when `enabled`; otherwise a disabled
/// no-op. Non-macOS hosts and missing/permission-denied `tmutil` return
/// a warning outcome instead of failing the caller's snapshot.
#[must_use]
pub fn create_local_snapshot(enabled: bool) -> ApfsOutcome {
    create_local_snapshot_with(enabled, host_platform(), &SystemRunner)
}

/// Testable form of [`create_local_snapshot`] with an injectable
/// platform and command runner.
#[must_use]
pub fn create_local_snapshot_with(
    enabled: bool,
    platform: Platform,
    runner: &dyn ApfsRunner,
) -> ApfsOutcome {
    if !enabled {
        return ApfsOutcome {
            status: "disabled".to_string(),
            snapshot: None,
            warning: None,
        };
    }
    if platform != Platform::MacOs {
        return ApfsOutcome {
            status: "unsupported".to_string(),
            snapshot: None,
            warning: Some("APFS local snapshots are only available on macOS; skipping".to_string()),
        };
    }
    let (program, args) = create_command();
    match runner.run(program, args) {
        Ok(output) if output.success => {
            let snapshot = parse_create_output(&output.stdout);
            let warning = if snapshot.is_none() {
                Some(
                    "tmutil localsnapshot succeeded but the snapshot name could not be parsed"
                        .to_string(),
                )
            } else {
                None
            };
            ApfsOutcome::created(snapshot, warning)
        }
        Ok(output) => {
            let detail = first_nonempty(&output.stderr).or_else(|| first_nonempty(&output.stdout));
            let warning = match detail {
                Some(detail) => format!("tmutil localsnapshot failed: {detail}"),
                None => "tmutil localsnapshot failed".to_string(),
            };
            ApfsOutcome {
                status: "failed".to_string(),
                snapshot: None,
                warning: Some(warning),
            }
        }
        Err(error) => ApfsOutcome {
            status: "unavailable".to_string(),
            snapshot: None,
            warning: Some(format!("tmutil localsnapshot unavailable: {error}")),
        },
    }
}

/// Outcome of listing local APFS snapshots. `status` is `ok`,
/// `unsupported`, `unavailable`, or `failed`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApfsListOutcome {
    pub status: String,
    #[serde(default)]
    pub snapshots: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// List local APFS snapshots (explicit request only; `tmutil
/// listlocalsnapshots /`).
#[must_use]
pub fn list_local_snapshots() -> ApfsListOutcome {
    list_local_snapshots_with(host_platform(), &SystemRunner)
}

/// Testable form of [`list_local_snapshots`].
#[must_use]
pub fn list_local_snapshots_with(platform: Platform, runner: &dyn ApfsRunner) -> ApfsListOutcome {
    if platform != Platform::MacOs {
        return ApfsListOutcome {
            status: "unsupported".to_string(),
            snapshots: Vec::new(),
            warning: Some("APFS local snapshots are only available on macOS; skipping".to_string()),
        };
    }
    let (program, args) = list_command();
    match runner.run(program, args) {
        Ok(output) if output.success => ApfsListOutcome {
            status: "ok".to_string(),
            snapshots: parse_list_output(&output.stdout),
            warning: None,
        },
        Ok(output) => {
            let detail = first_nonempty(&output.stderr).or_else(|| first_nonempty(&output.stdout));
            ApfsListOutcome {
                status: "failed".to_string(),
                snapshots: Vec::new(),
                warning: Some(match detail {
                    Some(detail) => format!("tmutil listlocalsnapshots failed: {detail}"),
                    None => "tmutil listlocalsnapshots failed".to_string(),
                }),
            }
        }
        Err(error) => ApfsListOutcome {
            status: "unavailable".to_string(),
            snapshots: Vec::new(),
            warning: Some(format!("tmutil listlocalsnapshots unavailable: {error}")),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct FakeRunner {
        result: Result<CommandOutput, String>,
        calls: RefCell<Vec<(String, Vec<String>)>>,
    }

    impl FakeRunner {
        fn ok(stdout: &str) -> Self {
            Self {
                result: Ok(CommandOutput {
                    success: true,
                    stdout: stdout.to_string(),
                    stderr: String::new(),
                }),
                calls: RefCell::new(Vec::new()),
            }
        }

        fn failed(stderr: &str) -> Self {
            Self {
                result: Ok(CommandOutput {
                    success: false,
                    stdout: String::new(),
                    stderr: stderr.to_string(),
                }),
                calls: RefCell::new(Vec::new()),
            }
        }

        fn error(message: &str) -> Self {
            Self {
                result: Err(message.to_string()),
                calls: RefCell::new(Vec::new()),
            }
        }

        fn calls(&self) -> usize {
            self.calls.borrow().len()
        }
    }

    impl ApfsRunner for FakeRunner {
        fn run(&self, program: &str, args: &[&str]) -> std::io::Result<CommandOutput> {
            self.calls.borrow_mut().push((
                program.to_string(),
                args.iter().map(|arg| (*arg).to_string()).collect(),
            ));
            match &self.result {
                Ok(output) => Ok(output.clone()),
                Err(message) => Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    message.clone(),
                )),
            }
        }
    }

    #[test]
    fn command_construction_is_pure() {
        let (program, args) = create_command();
        assert_eq!(program, "/usr/bin/tmutil");
        assert_eq!(args, ["localsnapshot"]);
        let (program, args) = list_command();
        assert_eq!(program, "/usr/bin/tmutil");
        assert_eq!(args, ["listlocalsnapshots", "/"]);
    }

    #[test]
    fn parses_date_form_and_qualified_names() {
        assert_eq!(
            parse_create_output("Created local snapshot with date: 2026-12-18-101500\n"),
            Some("com.apple.TimeMachine.2026-12-18-101500.local".to_string())
        );
        assert_eq!(
            parse_create_output("com.apple.TimeMachine.2026-12-18-101500.local\n"),
            Some("com.apple.TimeMachine.2026-12-18-101500.local".to_string())
        );
        assert_eq!(parse_create_output("Created local snapshot.\n"), None);
        assert_eq!(parse_create_output(""), None);
    }

    #[test]
    fn parses_local_snapshot_listing_fixture() {
        let fixture = "Snapshots for volume group containing disk /:\n\
                       com.apple.TimeMachine.2026-12-17-080000.local\n\
                       com.apple.TimeMachine.2026-12-18-090000.local\n\
                       com.apple.TimeMachine.2026-12-18-090000.local\n";
        assert_eq!(
            parse_list_output(fixture),
            vec![
                "com.apple.TimeMachine.2026-12-17-080000.local".to_string(),
                "com.apple.TimeMachine.2026-12-18-090000.local".to_string(),
            ]
        );
        assert!(
            parse_list_output("No local snapshots.\n").is_empty(),
            "no snapshots means an empty list"
        );
    }

    #[test]
    fn disabled_hook_is_a_no_op_without_running_anything() {
        let runner = FakeRunner::ok("");
        let outcome = create_local_snapshot_with(false, Platform::MacOs, &runner);
        assert_eq!(outcome.status, "disabled");
        assert_eq!(outcome.snapshot, None);
        assert_eq!(outcome.warning, None);
        assert_eq!(runner.calls(), 0);
    }

    #[test]
    fn non_macos_is_a_graceful_warning_no_op() {
        let runner = FakeRunner::ok("ignored");
        let outcome = create_local_snapshot_with(true, Platform::Other, &runner);
        assert_eq!(outcome.status, "unsupported");
        assert_eq!(outcome.snapshot, None);
        assert!(
            outcome
                .warning
                .as_deref()
                .is_some_and(|warning| warning.contains("macOS")),
            "{outcome:?}"
        );
        assert_eq!(runner.calls(), 0);
        let listed = list_local_snapshots_with(Platform::Other, &runner);
        assert_eq!(listed.status, "unsupported");
        assert!(listed.snapshots.is_empty(), "no snapshots listed");
        assert_eq!(runner.calls(), 0);
    }

    #[test]
    fn macos_success_parses_snapshot_name() {
        let runner = FakeRunner::ok("Created local snapshot with date: 2026-12-18-101500\n");
        let outcome = create_local_snapshot_with(true, Platform::MacOs, &runner);
        assert_eq!(outcome.status, "created");
        assert_eq!(
            outcome.snapshot.as_deref(),
            Some("com.apple.TimeMachine.2026-12-18-101500.local")
        );
        assert_eq!(outcome.warning, None);
        assert_eq!(runner.calls(), 1);
        assert_eq!(runner.calls.borrow()[0].1, vec!["localsnapshot"]);
    }

    #[test]
    fn permission_and_unavailable_failures_warn_but_do_not_error() {
        let failed = FakeRunner::failed("Operation not permitted\n");
        let outcome = create_local_snapshot_with(true, Platform::MacOs, &failed);
        assert_eq!(outcome.status, "failed");
        assert!(outcome.snapshot.is_none());
        assert!(
            outcome
                .warning
                .as_deref()
                .is_some_and(|warning| warning.contains("Operation not permitted")),
            "{outcome:?}"
        );
        let missing = FakeRunner::error("No such file or directory");
        let outcome = create_local_snapshot_with(true, Platform::MacOs, &missing);
        assert_eq!(outcome.status, "unavailable");
        assert!(
            outcome
                .warning
                .as_deref()
                .is_some_and(|warning| warning.contains("unavailable")),
            "{outcome:?}"
        );
        let listed = list_local_snapshots_with(Platform::MacOs, &FakeRunner::failed("denied"));
        assert_eq!(listed.status, "failed");
        assert!(listed.snapshots.is_empty(), "no snapshots listed");
        assert!(listed.warning.is_some(), "{listed:?}");
    }

    #[test]
    fn list_success_returns_parsed_names() {
        let runner = FakeRunner::ok(
            "Snapshots for volume group containing disk /:\n\
             com.apple.TimeMachine.2026-12-18-101500.local\n",
        );
        let listed = list_local_snapshots_with(Platform::MacOs, &runner);
        assert_eq!(listed.status, "ok");
        assert_eq!(
            listed.snapshots,
            vec!["com.apple.TimeMachine.2026-12-18-101500.local".to_string()]
        );
        assert_eq!(runner.calls.borrow()[0].1, vec!["listlocalsnapshots", "/"]);
    }
}
