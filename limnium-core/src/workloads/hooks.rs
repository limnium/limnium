//! Quiesce / application-consistency hooks for workload backups (#301).
//!
//! Hooks are user-configured commands (the same explicit exception to
//! the no-subprocesses rule as the daemon's per-source hooks, #196):
//! `pre` runs before the provider snapshot, `post` always runs after
//! the attempt, and `post_on_failure` runs only after a failed attempt
//! so nothing stays quiesced. Each hook has a bounded timeout, captured
//! output (truncated), exit status, and error reporting; a failed
//! `pre` hook either aborts the backup (`Abort`, default) or falls back
//! to a crash-consistent snapshot (`Continue`).

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Default per-hook timeout in seconds.
pub const DEFAULT_HOOK_TIMEOUT_SECS: u64 = 120;
/// Maximum output characters retained per hook.
const MAX_OUTPUT_CHARS: usize = 2_000;
/// Poll interval while waiting for a hook.
const POLL: Duration = Duration::from_millis(10);

/// What to do when a `pre` hook fails.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreFailurePolicy {
    /// Skip the backup (the source may be half-quiesced).
    #[default]
    Abort,
    /// Continue with a crash-consistent snapshot; record the failure.
    Continue,
}

impl PreFailurePolicy {
    /// Parse `abort` / `continue`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "abort" | "stop" => Some(Self::Abort),
            "continue" | "ignore" | "proceed" => Some(Self::Continue),
            _ => None,
        }
    }
}

/// Per-workload quiesce hook configuration (`workloads.json` →
/// `hooks`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuiescePolicy {
    /// Commands run before the provider snapshot, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pre: Vec<String>,
    /// Commands run after the attempt regardless of outcome.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub post: Vec<String>,
    /// Commands run only after a failed snapshot.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub post_on_failure: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub on_pre_failure: PreFailurePolicy,
}

impl QuiescePolicy {
    /// True when no hook command is configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pre.is_empty() && self.post.is_empty() && self.post_on_failure.is_empty()
    }

    /// True when at least one `pre` hook could quiesce the workload.
    #[must_use]
    pub fn has_pre(&self) -> bool {
        !self.pre.is_empty()
    }

    /// Effective timeout per hook.
    #[must_use]
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_secs.unwrap_or(DEFAULT_HOOK_TIMEOUT_SECS))
    }

    /// Validate commands and timeout.
    pub fn validate(&self) -> Result<(), String> {
        for list in [&self.pre, &self.post, &self.post_on_failure] {
            if list.iter().any(|command| command.trim().is_empty()) {
                return Err("hook commands must not be blank".to_string());
            }
        }
        if self.timeout_secs == Some(0) {
            return Err("hook timeout_secs must be at least 1".to_string());
        }
        Ok(())
    }
}

/// Hook phase label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookPhase {
    Pre,
    Post,
    PostOnFailure,
    Export,
}

impl HookPhase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pre => "pre",
            Self::Post => "post",
            Self::PostOnFailure => "post_on_failure",
            Self::Export => "export",
        }
    }
}

/// Outcome of one hook command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookOutcome {
    pub phase: String,
    pub command: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub output: String,
}

fn truncate_chars(text: &str, max: usize) -> String {
    let mut out: String = text.trim().chars().take(max).collect();
    if text.trim().chars().count() > max {
        out.push('…');
    }
    out
}

fn shell_command(command: &str) -> Command {
    if cfg!(windows) {
        let mut cmd = Command::new("cmd");
        cmd.arg("/C").arg(command);
        cmd
    } else {
        let shell = std::env::var("SHELL").unwrap_or_else(|_| "sh".to_string());
        let mut cmd = Command::new(shell);
        cmd.arg("-c").arg(command);
        cmd
    }
}

fn run_one(
    command: &str,
    phase: HookPhase,
    env: &[(&str, &str)],
    timeout: Duration,
) -> HookOutcome {
    let started = Instant::now();
    let mut cmd = shell_command(command);
    for (key, value) in env {
        cmd.env(key, value);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(error) => {
            return HookOutcome {
                phase: phase.as_str().to_string(),
                command: command.to_string(),
                ok: false,
                exit_code: None,
                timed_out: false,
                duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                output: format!("spawn failed: {error}"),
            };
        }
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stdout_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut out) = stdout {
            let _ = out.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut err) = stderr {
            let _ = err.read_to_end(&mut buf);
        }
        buf
    });
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => {
                if started.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait();
                }
                std::thread::sleep(POLL);
            }
            Err(error) => break Err(error),
        }
    };
    let stdout = stdout_reader.join().unwrap_or_default();
    let stderr = stderr_reader.join().unwrap_or_default();
    let mut output = String::from_utf8_lossy(&stdout).into_owned();
    let err_text = String::from_utf8_lossy(&stderr);
    if !err_text.trim().is_empty() {
        if !output.is_empty() {
            output.push('\n');
        }
        output.push_str(&err_text);
    }
    let exit_code = status
        .as_ref()
        .ok()
        .and_then(std::process::ExitStatus::code);
    let ok = status.as_ref().is_ok_and(std::process::ExitStatus::success) && !timed_out;
    HookOutcome {
        phase: phase.as_str().to_string(),
        command: command.to_string(),
        ok,
        exit_code,
        timed_out,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        output: if timed_out {
            let suffix = if output.is_empty() {
                String::new()
            } else {
                format!("\n{output}")
            };
            truncate_chars(
                &format!("timed out after {} ms{suffix}", timeout.as_millis()),
                MAX_OUTPUT_CHARS,
            )
        } else {
            truncate_chars(&output, MAX_OUTPUT_CHARS)
        },
    }
}

/// Run one hook phase's commands in order. Later commands still run
/// after an earlier failure so every cleanup hook gets its chance.
#[must_use]
pub fn run_phase(
    commands: &[String],
    phase: HookPhase,
    env: &[(&str, &str)],
    timeout: Duration,
) -> Vec<HookOutcome> {
    commands
        .iter()
        .map(|command| run_one(command, phase, env, timeout))
        .collect()
}

/// Run `post` hooks (always).
#[must_use]
pub fn run_post(policy: &QuiescePolicy, env: &[(&str, &str)]) -> Vec<HookOutcome> {
    run_phase(&policy.post, HookPhase::Post, env, policy.timeout())
}

/// Run `post_on_failure` hooks.
#[must_use]
pub fn run_post_on_failure(policy: &QuiescePolicy, env: &[(&str, &str)]) -> Vec<HookOutcome> {
    run_phase(
        &policy.post_on_failure,
        HookPhase::PostOnFailure,
        env,
        policy.timeout(),
    )
}
