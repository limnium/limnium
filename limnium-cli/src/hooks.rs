//! Pre/post-snapshot command hooks (#196).
//!
//! Application-consistent backups want a quiesce point: flush and lock a
//! database, stop a container, freeze a VM. Each protected source may
//! declare `pre` (run before its snapshot), `post` (always run after the
//! attempt, success or not, so nothing is left quiesced), and
//! `post_on_failure` (only after a failed snapshot) commands, a
//! `hook_timeout_secs`, and an `on_pre_failure` policy (`abort` skips the
//! snapshot when a pre-hook fails; `continue` snapshots anyway).
//!
//! Hooks are the one documented, explicit exception to the "no
//! subprocesses in product paths" law: they are user-configured commands,
//! visible in `daemon.json`, run only for their source. Each command runs
//! through the user's shell (`$SHELL -c`; `cmd /C` on Windows) with a
//! minimal environment plus `LIMNIUM_HOOK_PHASE`, `LIMNIUM_SOURCE`, and
//! `LIMNIUM_SNAPSHOT_SEQ`. Output is captured, redacted through the
//! diagnostics redactor, truncated, and kept for telemetry and alerts.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use limnium_core::redact_text;

/// Default per-hook timeout.
pub const DEFAULT_HOOK_TIMEOUT_SECS: u64 = 120;
/// Maximum characters of combined stdout/stderr kept per hook.
const MAX_OUTPUT_CHARS: usize = 2_000;
/// Poll interval while waiting for a hook.
const POLL: Duration = Duration::from_millis(50);
/// How long to wait for a killed hook's pipes to close before taking
/// whatever output was captured (a hook may have backgrounded a child
/// that inherited them).
const DRAIN_GRACE: Duration = Duration::from_millis(500);
/// Upper bound on captured stdout/stderr bytes per hook (4 bytes per
/// character covers multi-byte UTF-8); more is read and discarded so a
/// chatty hook never blocks on a full pipe or grows memory without bound.
const MAX_CAPTURE_BYTES: usize = MAX_OUTPUT_CHARS * 4;

/// What the daemon does when a `pre` hook fails.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreFailurePolicy {
    /// Skip the snapshot (the default): the source may be half-quiesced.
    #[default]
    Abort,
    /// Snapshot anyway; the failure is telemetry and an alert.
    Continue,
}

impl PreFailurePolicy {
    /// Parse `abort` / `continue` (case-insensitive).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "abort" | "stop" => Some(PreFailurePolicy::Abort),
            "continue" | "ignore" | "proceed" => Some(PreFailurePolicy::Continue),
            _ => None,
        }
    }
}

/// Per-source hook configuration (`daemon.json` → `sources[].hooks`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceHooks {
    /// Commands run before the snapshot, in order.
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

impl SourceHooks {
    /// True when no command is configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pre.is_empty() && self.post.is_empty() && self.post_on_failure.is_empty()
    }

    /// Effective per-hook timeout.
    #[must_use]
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_secs.unwrap_or(DEFAULT_HOOK_TIMEOUT_SECS))
    }

    /// Validate the configuration (non-empty commands, sane timeout).
    ///
    /// # Errors
    ///
    /// Returns a user-facing message for blank commands or a zero timeout.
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

/// Which phase a hook belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookPhase {
    Pre,
    Post,
    PostOnFailure,
}

impl HookPhase {
    /// Human label used in alerts.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            HookPhase::Pre => "pre-snapshot",
            HookPhase::Post => "post-snapshot",
            HookPhase::PostOnFailure => "post-failure",
        }
    }

    /// Wire name used in `LIMNIUM_HOOK_PHASE` and telemetry.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            HookPhase::Pre => "pre",
            HookPhase::Post => "post",
            HookPhase::PostOnFailure => "post_on_failure",
        }
    }
}

/// Context handed to every hook through the environment.
#[derive(Clone, Debug, Default)]
pub struct HookEnv {
    pub source_path: String,
    pub source_tag: String,
    /// Snapshot sequence once known (`post` phases).
    pub snapshot_seq: Option<u64>,
}

/// Result of one hook command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookOutcome {
    pub phase: &'static str,
    /// Redacted command text (secrets/paths redacted like every label).
    pub command: String,
    pub ok: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    /// Redacted, truncated combined output.
    pub output: String,
    pub duration_ms: u64,
}

impl HookOutcome {
    /// Short human reason for a failed hook.
    #[must_use]
    pub fn failure_reason(&self) -> String {
        if self.timed_out {
            "timed out".to_string()
        } else if let Some(code) = self.exit_code {
            format!("exit code {code}")
        } else {
            "did not run".to_string()
        }
    }
}

/// Run every command of `phase` sequentially; a failing hook does not stop
/// the remaining hooks of the same phase (all of them run so a quiesce
/// is always followed by its resume).
#[must_use]
pub fn run_phase(
    hooks: &SourceHooks,
    phase: HookPhase,
    env: &HookEnv,
    shell: Option<&Path>,
) -> Vec<HookOutcome> {
    let commands: &[String] = match phase {
        HookPhase::Pre => &hooks.pre,
        HookPhase::Post => &hooks.post,
        HookPhase::PostOnFailure => &hooks.post_on_failure,
    };
    commands
        .iter()
        .map(|command| run_hook(command, phase, env, hooks.timeout(), shell))
        .collect()
}

/// True when the snapshot may proceed after the `pre` outcomes.
#[must_use]
pub fn pre_allows_snapshot(policy: PreFailurePolicy, outcomes: &[HookOutcome]) -> bool {
    policy == PreFailurePolicy::Continue || outcomes.iter().all(|outcome| outcome.ok)
}

/// Run one hook command through the user's shell with a bounded wait.
/// stdout/stderr are drained concurrently so a chatty hook cannot block
/// on a full pipe; a hook that outlives `timeout` is killed — with its
/// whole process group on Unix — and reported.
#[must_use]
pub fn run_hook(
    command: &str,
    phase: HookPhase,
    env: &HookEnv,
    timeout: Duration,
    shell: Option<&Path>,
) -> HookOutcome {
    let started = Instant::now();
    let mut process = Command::new(shell_command(shell));
    process.arg(shell_arg());
    // cmd.exe parses its own quoting rules, which are not what Rust's
    // argument escaping produces for embedded quotes; on Windows the
    // command therefore runs from a temporary script file whose path is
    // the only (plain) argument. The script is removed on drop.
    #[cfg(windows)]
    let _script = match windows_script(command) {
        Ok(script) => {
            process.arg(script.path());
            Some(script)
        }
        Err(error) => return spawn_failure(command, phase, started, &error),
    };
    #[cfg(not(windows))]
    process.arg(command);
    process.env_clear();
    process.envs(hook_environment(env, phase));
    process.stdin(Stdio::null());
    process.stdout(Stdio::piped());
    process.stderr(Stdio::piped());
    // Own process group on Unix so a timeout kills the shell's children
    // too (a shell that forks cannot leave a grandchild holding the pipes).
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        process.process_group(0);
    }
    let mut child = match process.spawn() {
        Ok(child) => child,
        Err(error) => return spawn_failure(command, phase, started, &error.to_string()),
    };
    let (stdout_buf, stdout_done) = drain_pipe(child.stdout.take());
    let (stderr_buf, stderr_done) = drain_pipe(child.stderr.take());

    let deadline = started + timeout;
    let timed_out = loop {
        match child.try_wait() {
            Ok(Some(_)) => break false,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    #[cfg(unix)]
                    kill_process_group(child.id());
                    let _ = child.wait();
                    break true;
                }
                std::thread::sleep(POLL);
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return spawn_failure(command, phase, started, &error.to_string());
            }
        }
    };
    let status = child.wait().ok();
    // Never block on the readers forever: a hook may background a child
    // that inherited the pipes. After the grace period take what was
    // captured so far.
    let _ = stdout_done.recv_timeout(DRAIN_GRACE);
    let _ = stderr_done.recv_timeout(DRAIN_GRACE);
    let out_bytes = collected(&stdout_buf);
    let err_bytes = collected(&stderr_buf);
    let mut text = String::from_utf8_lossy(&out_bytes).to_string();
    text.push_str(&String::from_utf8_lossy(&err_bytes));
    HookOutcome {
        phase: phase.as_str(),
        command: redact_text(command),
        ok: !timed_out && status.is_some_and(|status| status.success()),
        exit_code: status.and_then(|status| status.code()),
        timed_out,
        output: truncate(&redact_text(&text)),
        duration_ms: started.elapsed().as_millis() as u64,
    }
}

/// Temporary `.cmd` script carrying one hook command on Windows; removed
/// when dropped.
#[cfg(windows)]
struct ScriptGuard(std::path::PathBuf);

#[cfg(windows)]
impl ScriptGuard {
    fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(windows)]
impl Drop for ScriptGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Write `command` to a fresh `.cmd` file in the system temp directory so
/// cmd.exe runs it with its native quoting, redirection, and `exit`
/// semantics.
#[cfg(windows)]
fn windows_script(command: &str) -> Result<ScriptGuard, String> {
    use std::io::Write as _;
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let path = std::env::temp_dir().join(format!(
        "limnium-hook-{}-{}-{}.cmd",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        nanos
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|error| format!("create hook script: {error}"))?;
    file.write_all(command.as_bytes())
        .map_err(|error| format!("write hook script: {error}"))?;
    Ok(ScriptGuard(path))
}

/// Drain one child pipe on a thread into a bounded shared buffer and
/// signal completion on the returned channel. Excess bytes are read and
/// discarded so a chatty hook cannot block on a full pipe.
fn drain_pipe(
    pipe: Option<impl std::io::Read + Send + 'static>,
) -> (Arc<Mutex<Vec<u8>>>, mpsc::Receiver<()>) {
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let (tx, rx) = mpsc::channel();
    let shared = Arc::clone(&buffer);
    std::thread::spawn(move || {
        if let Some(mut pipe) = pipe {
            let mut chunk = [0_u8; 4_096];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Ok(mut buf) = shared.lock() {
                            let room = MAX_CAPTURE_BYTES.saturating_sub(buf.len());
                            let keep = room.min(n);
                            buf.extend_from_slice(&chunk[..keep]);
                        }
                    }
                }
            }
        }
        let _ = tx.send(());
    });
    (buffer, rx)
}

fn collected(buffer: &Arc<Mutex<Vec<u8>>>) -> Vec<u8> {
    buffer.lock().map(|buf| buf.clone()).unwrap_or_default()
}

/// Kill the process group created by `CommandExt::process_group(0)` at
/// spawn so a timed-out shell cannot leave grandchildren running.
#[cfg(unix)]
#[allow(unsafe_code)]
fn kill_process_group(pid: u32) {
    let Ok(pid) = i32::try_from(pid) else {
        return;
    };
    if pid <= 0 {
        return;
    }
    // SAFETY: `kill(2)` with a negative pid signals the process group
    // whose id is our own just-killed child's pid (set by
    // `process_group(0)` before exec); that group holds only the hook's
    // shell and its descendants. SIGKILL cannot be caught or ignored.
    let _ = unsafe { libc::kill(-pid, libc::SIGKILL) };
}

fn spawn_failure(command: &str, phase: HookPhase, started: Instant, error: &str) -> HookOutcome {
    HookOutcome {
        phase: phase.as_str(),
        command: redact_text(command),
        ok: false,
        exit_code: None,
        timed_out: false,
        output: truncate(&redact_text(error)),
        duration_ms: started.elapsed().as_millis() as u64,
    }
}

fn truncate(text: &str) -> String {
    if text.chars().count() <= MAX_OUTPUT_CHARS {
        return text.to_string();
    }
    let mut out: String = text.chars().take(MAX_OUTPUT_CHARS).collect();
    out.push('…');
    out
}

/// The shell used to run hooks: the user's `$SHELL` on Unix, `cmd` on
/// Windows; tests inject a fixed shell.
fn shell_command(shell: Option<&Path>) -> PathBuf {
    if let Some(shell) = shell {
        return shell.to_path_buf();
    }
    #[cfg(unix)]
    {
        std::env::var_os("SHELL").map_or_else(|| PathBuf::from("/bin/sh"), PathBuf::from)
    }
    #[cfg(windows)]
    {
        // The interpreter named by COMSPEC (normally cmd.exe), else a
        // PATH lookup of `cmd`.
        std::env::var_os("COMSPEC").map_or_else(|| PathBuf::from("cmd"), PathBuf::from)
    }
    #[cfg(not(any(unix, windows)))]
    {
        PathBuf::from("sh")
    }
}

fn shell_arg() -> &'static str {
    if cfg!(windows) {
        "/C"
    } else {
        "-c"
    }
}

/// Minimal environment plus the hook variables — nothing from the
/// daemon's own environment (which may carry provider tokens) leaks in.
fn hook_environment(env: &HookEnv, phase: HookPhase) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for key in [
        "PATH",
        "HOME",
        "TMPDIR",
        "TEMP",
        "SystemRoot",
        "USERPROFILE",
    ] {
        if let Some(value) = std::env::var_os(key) {
            out.insert(key.to_string(), value.to_string_lossy().to_string());
        }
    }
    out.insert("LIMNIUM_HOOK_PHASE".to_string(), phase.as_str().to_string());
    out.insert("LIMNIUM_SOURCE".to_string(), env.source_path.clone());
    out.insert("LIMNIUM_SOURCE_TAG".to_string(), env.source_tag.clone());
    if let Some(seq) = env.snapshot_seq {
        out.insert("LIMNIUM_SNAPSHOT_SEQ".to_string(), seq.to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn env() -> HookEnv {
        HookEnv {
            source_path: "/tmp/src".to_string(),
            source_tag: "docs".to_string(),
            snapshot_seq: Some(7),
        }
    }

    #[test]
    fn policy_parses_and_hooks_validate() {
        assert_eq!(PreFailurePolicy::default(), PreFailurePolicy::Abort);
        assert_eq!(
            PreFailurePolicy::parse("Continue"),
            Some(PreFailurePolicy::Continue)
        );
        assert_eq!(PreFailurePolicy::parse("nope"), None);
        let hooks = SourceHooks {
            pre: vec!["echo hi".to_string()],
            ..Default::default()
        };
        assert!(!hooks.is_empty());
        assert_eq!(
            hooks.timeout(),
            Duration::from_secs(DEFAULT_HOOK_TIMEOUT_SECS)
        );
        assert!(hooks.validate().is_ok());
        let blank = SourceHooks {
            pre: vec!["  ".to_string()],
            ..Default::default()
        };
        assert!(blank.validate().is_err());
        let zero = SourceHooks {
            timeout_secs: Some(0),
            ..Default::default()
        };
        assert!(zero.validate().is_err());
        let json = serde_json::to_string(&hooks).expect("serialize");
        assert!(json.contains("\"pre\":[\"echo hi\"]"), "{json}");
        let back: SourceHooks = serde_json::from_str("{}").expect("legacy");
        assert!(back.is_empty());
    }

    #[test]
    fn pre_policy_gates_the_snapshot() {
        let ok = HookOutcome {
            phase: "pre",
            command: "x".to_string(),
            ok: true,
            exit_code: Some(0),
            timed_out: false,
            output: String::new(),
            duration_ms: 0,
        };
        let failed = HookOutcome {
            ok: false,
            exit_code: Some(3),
            ..ok.clone()
        };
        assert!(pre_allows_snapshot(
            PreFailurePolicy::Abort,
            std::slice::from_ref(&ok)
        ));
        assert!(!pre_allows_snapshot(
            PreFailurePolicy::Abort,
            std::slice::from_ref(&failed)
        ));
        assert!(pre_allows_snapshot(PreFailurePolicy::Continue, &[failed]));
        assert!(pre_allows_snapshot(PreFailurePolicy::Abort, &[]));
    }

    #[test]
    #[cfg(unix)]
    fn run_hook_captures_output_env_and_failures() {
        let shell = Path::new("/bin/sh");
        let ok = run_hook(
            "echo phase=$LIMNIUM_HOOK_PHASE seq=$LIMNIUM_SNAPSHOT_SEQ src=$LIMNIUM_SOURCE",
            HookPhase::Pre,
            &env(),
            Duration::from_secs(10),
            Some(shell),
        );
        assert!(ok.ok, "{ok:?}");
        // Paths and secrets in hook output pass through the diagnostics
        // redactor, exactly like alert and telemetry text.
        assert!(
            ok.output.contains("phase=pre seq=7 src=<redacted-path>"),
            "{ok:?}"
        );
        assert!(!ok.output.contains("/tmp/src"), "{ok:?}");
        assert_eq!(ok.phase, "pre");

        let failed = run_hook(
            "exit 3",
            HookPhase::Post,
            &env(),
            Duration::from_secs(10),
            Some(shell),
        );
        assert!(!failed.ok);
        assert_eq!(failed.exit_code, Some(3));

        let redacted = run_hook(
            "echo token=abc123secret",
            HookPhase::Post,
            &env(),
            Duration::from_secs(10),
            Some(shell),
        );
        assert!(!redacted.output.contains("abc123secret"), "{redacted:?}");
        assert!(
            redacted
                .output
                .contains(limnium_core::diagnostics::REDACTED),
            "{redacted:?}"
        );

        let timed_out = run_hook(
            "sleep 5",
            HookPhase::Pre,
            &env(),
            Duration::from_millis(200),
            Some(shell),
        );
        assert!(timed_out.timed_out, "{timed_out:?}");
        assert!(!timed_out.ok);
        assert!(timed_out.duration_ms < 2_000, "{timed_out:?}");

        // A shell that forks a grandchild holding the pipes (as dash
        // does) is killed at the timeout with its whole process group,
        // so the outcome does not wait for the grandchild to exit.
        let forked = run_hook(
            "sleep 5 | cat",
            HookPhase::Pre,
            &env(),
            Duration::from_millis(200),
            Some(shell),
        );
        assert!(forked.timed_out, "{forked:?}");
        assert!(forked.duration_ms < 2_000, "{forked:?}");

        // A hook that backgrounds a child inheriting the pipes still
        // returns promptly with the output captured so far.
        let backgrounded = run_hook(
            "(sleep 5) & echo ok",
            HookPhase::Post,
            &env(),
            Duration::from_secs(10),
            Some(shell),
        );
        assert!(backgrounded.ok, "{backgrounded:?}");
        assert!(backgrounded.output.contains("ok"), "{backgrounded:?}");
        assert!(backgrounded.duration_ms < 2_000, "{backgrounded:?}");
    }

    #[test]
    #[cfg(unix)]
    fn run_phase_runs_every_command_even_after_a_failure() {
        let hooks = SourceHooks {
            pre: vec!["exit 1".to_string(), "echo second".to_string()],
            ..Default::default()
        };
        let outcomes = run_phase(&hooks, HookPhase::Pre, &env(), Some(Path::new("/bin/sh")));
        assert_eq!(outcomes.len(), 2);
        assert!(!outcomes[0].ok);
        assert!(outcomes[1].ok);
    }
}
