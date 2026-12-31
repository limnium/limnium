#![allow(clippy::assert_is_empty)]

//! Governed agentic operations (#296): `limnium agent inventory/guard/
//! diff/rewind/status/audit`, scoped MCP tokens, approval-gated
//! destructive tools, automatic checkpoints, classification policy over
//! MCP, HTTP transport, and the hash-chained governance audit trail.

#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read as _, Write as _};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

type TreeSnapshot = BTreeMap<String, (String, Vec<u8>, u32, Option<String>)>;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("lagv-{}-{name}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_bin(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .env("LIMNIUM_LOCALE", "en")
        .output()
        .expect("spawn limnium")
}

fn json_output(out: &Output) -> Value {
    assert!(
        out.status.success(),
        "command failed ({}): stdout={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
        panic!(
            "invalid JSON ({error}): stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn run_json(args: &[&str], vault: &Path) -> Value {
    json_output(&run_bin(args, vault))
}

fn write(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, text).expect("write");
}

#[cfg(unix)]
fn chmod(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

#[cfg(not(unix))]
fn chmod(_path: &Path, _mode: u32) {}

fn tree_snapshot(root: &Path) -> TreeSnapshot {
    fn walk(root: &Path, relative: &str, out: &mut TreeSnapshot) {
        let dir = if relative.is_empty() {
            root.to_path_buf()
        } else {
            root.join(relative)
        };
        let Ok(entries) = fs::read_dir(&dir) else {
            return;
        };
        let mut children: Vec<_> = entries.filter_map(Result::ok).collect();
        children.sort_by_key(fs::DirEntry::file_name);
        for child in children {
            let name = child.file_name().to_string_lossy().to_string();
            let rel = if relative.is_empty() {
                name
            } else {
                format!("{relative}/{name}")
            };
            let meta = fs::symlink_metadata(child.path()).expect("meta");
            if meta.file_type().is_symlink() {
                out.insert(
                    rel,
                    (
                        "symlink".to_string(),
                        Vec::new(),
                        0,
                        Some(
                            fs::read_link(child.path())
                                .expect("readlink")
                                .to_string_lossy()
                                .to_string(),
                        ),
                    ),
                );
            } else if meta.file_type().is_dir() {
                out.insert(rel.clone(), ("dir".to_string(), Vec::new(), 0, None));
                walk(root, &rel, out);
            } else {
                #[cfg(unix)]
                let mode = {
                    use std::os::unix::fs::PermissionsExt as _;
                    meta.permissions().mode() & 0o7777
                };
                #[cfg(not(unix))]
                let mode = 0u32;
                out.insert(
                    rel,
                    (
                        "file".to_string(),
                        fs::read(child.path()).expect("read"),
                        mode,
                        None,
                    ),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, "", &mut out);
    out
}

#[test]
fn agent_inventory_cli_discovers_registers_and_never_leaks_secrets() {
    let work = workdir("inventory");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let root = work.join("home");
    assert!(run_bin(&["init"], &vault).status.success());
    write(
        &root.join("Library/Application Support/Claude/claude_desktop_config.json"),
        r#"{"mcpServers":{"filesystem":{"command":"npx","args":["-y","server-fs","/tmp/ws-data"],"env":{"GITHUB_TOKEN":"TOPSECRETVALUE"}}}}"#,
    );
    write(
        &root.join(".cursor/mcp.json"),
        r#"{"mcpServers":{"readonly":{"url":"http://localhost:3000"}}}"#,
    );
    write(
        &root.join(".vscode/settings.json"),
        r#"{"mcp":{"servers":{"vscode-server":{"command":"node","args":["server.js"]}}}}"#,
    );
    write(
        &root.join(".claude/settings.json"),
        r#"{"permissions":{"allow":["Bash(git:*)","Write"]},"env":{"OPENAI_API_KEY":"NOPE"}}"#,
    );
    write(
        &root.join("CLAUDE.md"),
        "# Agent\nYou may run bash and write files and curl https://example.com\n",
    );
    write(
        &root.join(".cursor/rules/style.mdc"),
        "Always ask before deleting.\n",
    );

    let out = run_bin(
        &[
            "agent",
            "inventory",
            "--root",
            root.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    for secret in ["TOPSECRETVALUE", "NOPE"] {
        assert!(!stdout.contains(secret), "secret leaked: {secret}");
    }
    let report = json_output(&out);
    let agents = report["agents"].as_array().expect("agents");
    let kinds: Vec<&str> = agents
        .iter()
        .filter_map(|agent| agent["kind"].as_str())
        .collect();
    for expected in [
        "claude_desktop",
        "cursor",
        "vscode",
        "claude_settings",
        "prompt",
        "cursor_rules",
    ] {
        assert!(kinds.contains(&expected), "missing {expected}: {kinds:?}");
    }
    let claude = agents
        .iter()
        .find(|agent| agent["kind"] == "claude_desktop")
        .expect("claude");
    assert_eq!(claude["mcp_servers"], json!(["filesystem"]));
    assert_eq!(claude["secret_refs"], json!(["GITHUB_TOKEN"]));
    assert_eq!(claude["risk"], "high");
    assert!(claude["policy_allowed"].as_bool().unwrap_or(false));
    assert!(report["risk_counts"]["high"].as_u64().unwrap_or(0) >= 2);

    // Policy max_risk=medium marks high-risk agents disallowed.
    write(
        &vault.join("policy.json"),
        &serde_json::to_string_pretty(&json!({
            "version": 1,
            "agents": { "enabled": true, "max_risk": "medium" }
        }))
        .expect("policy"),
    );
    let report = run_json(
        &[
            "agent",
            "inventory",
            "--root",
            root.to_str().expect("utf8"),
            "--register",
            "--now-ms",
            "1700000000000",
            "--json",
        ],
        &vault,
    );
    let strict = report["report"]["agents"].as_array().expect("agents");
    assert!(strict
        .iter()
        .any(|agent| agent["kind"] == "claude_desktop" && agent["policy_allowed"] == false));
    assert!(strict
        .iter()
        .any(|agent| agent["kind"] == "cursor" && agent["policy_allowed"] == true));
    assert!(vault.join("agents/registry.json").is_file());
    let registry = fs::read_to_string(vault.join("agents/registry.json")).expect("registry");
    for secret in ["TOPSECRETVALUE", "NOPE"] {
        assert!(!registry.contains(secret));
    }
    let status = run_json(&["agent", "status", "--json"], &vault);
    assert!(status["registry"].is_object(), "{status}");
    assert!(status["checkpoints"]
        .as_array()
        .expect("checkpoints")
        .is_empty());
}

#[test]
fn agent_guard_corrupt_diff_rewind_and_undo_are_byte_exact() {
    let work = workdir("rewind");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let workspace = work.join("workspace");
    assert!(run_bin(&["init"], &vault).status.success());
    write(&workspace.join("notes.txt"), "alpha\nbeta\n");
    write(&workspace.join("config.json"), "{\"mode\":\"original\"}\n");
    write(&workspace.join("scripts/run.sh"), "#!/bin/sh\necho ok\n");
    chmod(&workspace.join("scripts/run.sh"), 0o755);
    fs::create_dir_all(workspace.join("sub/empty")).expect("empty dir");
    #[cfg(unix)]
    std::os::unix::fs::symlink("notes.txt", workspace.join("link")).expect("symlink");
    let original = tree_snapshot(&workspace);

    let checkpoint = run_json(
        &[
            "agent",
            "guard",
            "--workspace",
            workspace.to_str().expect("utf8"),
            "--agent",
            "test-agent",
            "--label",
            "pre-agent",
            "--now-ms",
            "1700000000000",
            "--json",
        ],
        &vault,
    );
    let checkpoint_id = checkpoint["id"]
        .as_str()
        .expect("checkpoint id")
        .to_string();
    assert!(checkpoint_id.starts_with("chk_"));
    assert_eq!(checkpoint["total_files"], 3);
    assert_eq!(checkpoint["kind"], "guard");

    // Simulated agent corruption.
    write(&workspace.join("notes.txt"), "corrupted by agent\n");
    fs::remove_file(workspace.join("config.json")).expect("delete");
    write(&workspace.join("evil.locked"), "RANSOMWARE-NOTE\n");
    write(&workspace.join("newdir/extra.txt"), "agent added\n");
    chmod(&workspace.join("scripts/run.sh"), 0o644);
    let corrupted = tree_snapshot(&workspace);

    // Enable agent alerting before the destructive diff.
    write(
        &vault.join("policy.json"),
        &serde_json::to_string_pretty(&json!({
            "version": 1,
            "agents": { "enabled": true, "alert_on_destructive": true }
        }))
        .expect("policy"),
    );
    let diff = run_json(
        &[
            "agent",
            "diff",
            &checkpoint_id,
            "--now-ms",
            "1700000001000",
            "--json",
        ],
        &vault,
    );
    assert_eq!(diff["destructive"], true, "{diff}");
    assert_eq!(diff["severity"], "high");
    assert_eq!(diff["alert_raised"], true);
    assert!(diff["workspaces"][0]["added"]
        .as_array()
        .expect("added")
        .iter()
        .any(|path| path == "evil.locked"));
    assert!(diff["workspaces"][0]["deleted"]
        .as_array()
        .expect("deleted")
        .iter()
        .any(|path| path == "config.json"));
    let plan_id = diff["plan_id"].as_str().expect("plan id").to_string();
    assert_eq!(plan_id.len(), 64);
    let alerts = run_json(&["alerts", "list", "--json"], &vault);
    assert!(
        alerts["alerts"]
            .as_array()
            .expect("alerts")
            .iter()
            .any(|alert| alert["kind"] == "agent_anomaly"),
        "{alerts}"
    );

    // Dry run changes nothing.
    let dry = run_json(&["agent", "rewind", &checkpoint_id, "--json"], &vault);
    assert_eq!(dry["executed"], false);
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["plan_id"], plan_id.as_str());
    assert_eq!(tree_snapshot(&workspace), corrupted);
    // Wrong confirmation fails at the CLI boundary and changes nothing.
    let wrong = run_bin(
        &[
            "agent",
            "rewind",
            &checkpoint_id,
            "--confirm",
            "deadbeef",
            "--json",
        ],
        &vault,
    );
    assert!(!wrong.status.success());
    assert_eq!(tree_snapshot(&workspace), corrupted);
    // Confirm executes and restores byte-exactly.
    let report = run_json(
        &[
            "agent",
            "rewind",
            &checkpoint_id,
            "--confirm",
            &plan_id,
            "--json",
        ],
        &vault,
    );
    assert_eq!(report["executed"], true);
    assert_eq!(report["verified"], true, "{report}");
    #[cfg(unix)]
    assert_eq!(report["restored_files"], 3);
    #[cfg(not(unix))]
    assert_eq!(report["restored_files"], 2);
    assert_eq!(report["removed_files"], 2);
    let undo_id = report["undo_checkpoint_id"]
        .as_str()
        .expect("undo id")
        .to_string();
    assert_eq!(
        tree_snapshot(&workspace),
        original,
        "rewind must be byte-exact"
    );

    // Vault-backed undo of the rollback.
    let undo_plan = run_json(&["agent", "rewind", &undo_id, "--json"], &vault);
    let undo_plan_id = undo_plan["plan_id"]
        .as_str()
        .expect("undo plan id")
        .to_string();
    let undo = run_json(
        &[
            "agent",
            "rewind",
            &undo_id,
            "--confirm",
            &undo_plan_id,
            "--json",
        ],
        &vault,
    );
    assert_eq!(undo["verified"], true, "{undo}");
    let undone = tree_snapshot(&workspace);
    assert_eq!(undone["notes.txt"].1, b"corrupted by agent\n");
    assert!(undone.contains_key("evil.locked"));
    assert!(!undone.contains_key("config.json"));

    // Human output smoke test.
    let human = run_bin(&["agent", "status"], &vault);
    assert!(human.status.success());
    assert!(String::from_utf8_lossy(&human.stdout).contains("agent status"));

    // Audit chain verifies and tampering is detected.
    let audit = run_json(&["agent", "audit", "--verify", "--json"], &vault);
    assert_eq!(audit["ok"], true, "{audit}");
    assert!(audit["entries"].as_u64().unwrap_or(0) >= 3);
    let audit_mcp = run_json(&["mcp", "audit", "--verify", "--json"], &vault);
    assert_eq!(audit_mcp["ok"], true);
    let entries = run_json(&["agent", "audit", "--json"], &vault);
    let serialized = entries.to_string();
    assert!(!serialized.contains("corrupted by agent"));
    assert!(!serialized.contains("RANSOMWARE-NOTE"));
    let audit_path = vault.join("agent-audit.jsonl");
    let raw = fs::read_to_string(&audit_path).expect("audit file");
    fs::write(&audit_path, raw.replacen("\"allowed\"", "\"tampered\"", 1)).expect("tamper");
    let tampered = run_bin(&["agent", "audit", "--verify", "--json"], &vault);
    assert!(!tampered.status.success(), "tampered audit must fail");
    let tampered_json: Value = serde_json::from_slice(&tampered.stdout)
        .unwrap_or_else(|error| panic!("bad tampered audit JSON: {error}"));
    assert_eq!(tampered_json["ok"], false);
}

#[allow(dead_code)]
struct McpClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

#[allow(dead_code)]
impl McpClient {
    fn start(vault: &Path, extra_args: &[&str]) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_limnium"));
        command
            .arg("--vault")
            .arg(vault)
            .arg("mcp")
            .args(extra_args)
            .env_remove("LIMNIUM_MCP_TOKEN")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().expect("spawn limnium mcp");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        Self {
            child,
            stdin,
            stdout,
            next_id: 0,
        }
    }

    #[allow(clippy::needless_pass_by_value)]
    fn request(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        writeln!(
            self.stdin,
            "{}",
            json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
        )
        .expect("write");
        self.stdin.flush().expect("flush");
        let mut line = String::new();
        self.stdout.read_line(&mut line).expect("read");
        let response: Value = serde_json::from_str(&line)
            .unwrap_or_else(|error| panic!("bad response `{line}`: {error}"));
        assert_eq!(response["id"], id);
        response
    }

    fn handshake(&mut self) -> Value {
        let response = self.request(
            "initialize",
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "agentgov-test", "version": "0" }
            }),
        );
        writeln!(
            self.stdin,
            "{}",
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
        )
        .expect("notify");
        self.stdin.flush().expect("flush");
        response
    }

    #[allow(clippy::needless_pass_by_value)]
    fn call_tool(&mut self, name: &str, arguments: Value) -> Value {
        let response = self.request(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        );
        assert!(
            response.get("error").is_none(),
            "tools/call `{name}` protocol error: {response}"
        );
        response["result"].clone()
    }

    fn call_ok(&mut self, name: &str, arguments: Value) -> Value {
        let result = self.call_tool(name, arguments);
        assert_eq!(result["isError"], false, "tool `{name}` failed: {result}");
        let text = result["content"][0]["text"].as_str().expect("text content");
        let parsed: Value = serde_json::from_str(text)
            .unwrap_or_else(|error| panic!("tool `{name}` not JSON: {error}: {text}"));
        assert_eq!(result["structuredContent"], parsed);
        parsed
    }

    fn call_err(&mut self, name: &str, arguments: Value) -> String {
        let result = self.call_tool(name, arguments);
        assert_eq!(
            result["isError"], true,
            "tool `{name}` unexpectedly succeeded: {result}"
        );
        result["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }

    fn close(mut self) -> std::process::ExitStatus {
        drop(self.stdin);
        self.child.wait().expect("wait mcp")
    }
}

#[allow(dead_code)]
fn start_daemon(vault: &Path) -> Child {
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_limniumd"))
        .args(["--vault", vault.to_str().expect("utf8")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn limniumd");
    let socket = limnium_cli::ipc::socket_path(vault);
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        if socket.exists() {
            break;
        }
        if let Some(status) = daemon.try_wait().expect("wait") {
            panic!("limniumd exited early: {status}");
        }
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(50));
    }
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        if limnium_cli::ipc::call(vault, &limnium_cli::ipc::Request::Ping).is_ok() {
            break;
        }
        if let Some(status) = daemon.try_wait().expect("wait") {
            panic!("daemon exited early: {status}");
        }
        assert!(Instant::now() < deadline, "daemon never answered Ping");
        std::thread::sleep(Duration::from_millis(100));
    }
    daemon
}

#[allow(dead_code)]
fn stop_daemon(mut daemon: Child, vault: &Path) {
    let _ = limnium_cli::ipc::call(vault, &limnium_cli::ipc::Request::Shutdown);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if daemon.try_wait().expect("wait").is_some() {
            return;
        }
        if Instant::now() >= deadline {
            let _ = daemon.kill();
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[allow(dead_code)]
fn wait_snapshots(vault: &Path, count: usize) {
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        let got = limnium_cli::ipc::call(vault, &limnium_cli::ipc::Request::Snapshots)
            .ok()
            .and_then(|reply| reply.result)
            .and_then(|value| value.as_array().map(Vec::len))
            .unwrap_or(0);
        if got >= count {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "daemon snapshots never reached {count}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[allow(dead_code)]
fn http_request(addr: &str, raw: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("timeout");
    stream.write_all(raw.as_bytes()).expect("write http");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read http");
    let Some((head, body)) = response.split_once("\r\n\r\n") else {
        panic!("malformed HTTP response: {response:?}");
    };
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (status, body.to_string())
}

#[cfg(unix)]
#[test]
fn mcp_governed_tokens_approvals_restore_rollback_classification_and_http() {
    let work = workdir("mcp");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    let workspace = work.join("workspace");
    let destination = work.join("restore-dest");
    write(&src.join("docs/notes.txt"), "hello lake\n");
    write(
        &src.join("docs/contacts.txt"),
        "contact: alice@example.com\n",
    );
    write(&workspace.join("project.txt"), "original project content\n");
    write(&workspace.join("keep.sh"), "#!/bin/sh\necho keep\n");
    chmod(&workspace.join("keep.sh"), 0o755);
    assert!(run_bin(&["init"], &vault).status.success());
    assert!(run_bin(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "docs",
            "--json"
        ],
        &vault
    )
    .status
    .success());
    assert!(run_bin(
        &[
            "schedule",
            "--source",
            src.to_str().expect("utf8"),
            "--rpo",
            "3600",
        ],
        &vault
    )
    .status
    .success());
    // Classification inventory over the real vault (policy stays disabled
    // for the first half of the test).
    let scan = run_json(
        &["classify", "scan", "--now-ms", "1700000000000", "--json"],
        &vault,
    );
    assert!(scan["findings"].as_u64().unwrap_or(0) >= 1);

    let daemon = start_daemon(&vault);
    wait_snapshots(&vault, 2);
    let seq = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Snapshots)
        .expect("ipc snapshots")
        .result
        .expect("snapshots result")
        .as_array()
        .and_then(|entries| entries.iter().filter_map(|e| e["seq"].as_u64()).max())
        .expect("latest seq");

    // --- scoped tokens -------------------------------------------------
    let reader = run_json(
        &[
            "mcp", "token", "add", "reader", "--read", "--path", "docs", "--json",
        ],
        &vault,
    );
    let reader_secret = reader["token"].as_str().expect("reader token").to_string();
    assert!(reader_secret.starts_with("lmt_"));
    assert_eq!(reader["scope"]["path_prefix"], "docs");
    assert_eq!(reader["scope"]["write"], false);
    let operator = run_json(
        &[
            "mcp",
            "token",
            "add",
            "operator",
            "--destructive",
            "--workspace",
            workspace.to_str().expect("utf8"),
            "--workspace",
            destination.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let operator_secret = operator["token"]
        .as_str()
        .expect("operator token")
        .to_string();
    assert_eq!(operator["scope"]["destructive"], true);
    assert_eq!(operator["scope"]["write"], true);
    assert_eq!(operator["scope"]["read"], true);
    let token_file = fs::read_to_string(vault.join("mcp-tokens.json")).expect("token file");
    assert!(!token_file.contains(&reader_secret));
    assert!(!token_file.contains(&operator_secret));
    assert!(token_file.contains("sha256:"));
    let listed = run_json(&["mcp", "token", "list", "--json"], &vault);
    assert_eq!(listed["count"], 2);
    let listed_text = listed.to_string();
    assert!(!listed_text.contains(&reader_secret));
    assert!(!listed_text.contains(&operator_secret));
    // Past expiry and duplicate labels are rejected.
    let past = run_bin(
        &[
            "mcp",
            "token",
            "add",
            "past",
            "--read",
            "--expires-ms",
            "1000",
            "--json",
        ],
        &vault,
    );
    assert!(!past.status.success());
    let duplicate = run_bin(
        &["mcp", "token", "add", "reader", "--read", "--json"],
        &vault,
    );
    assert!(!duplicate.status.success());
    // Revoke a throwaway token.
    let throwaway = run_json(&["mcp", "token", "add", "temp", "--read", "--json"], &vault);
    assert!(throwaway["token"]
        .as_str()
        .is_some_and(|t| t.starts_with("lmt_")));
    let revoked = run_json(&["mcp", "token", "revoke", "temp", "--json"], &vault);
    assert_eq!(revoked["revoked"], "temp");

    // --- read-only token over stdio ------------------------------------
    let mut client = McpClient::start(&vault, &["--token", &reader_secret]);
    let init = client.handshake();
    assert!(init["result"]["capabilities"]["resources"].is_object());
    let tools = client.request("tools/list", json!({}));
    let mut names: Vec<String> = tools["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|tool| tool["name"].as_str().expect("name").to_string())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "agent_inventory",
            "anchor_status",
            "audit_log",
            "checkpoint_list",
            "checkpoint_show",
            "health",
            "list",
            "policy_status",
            "read_text",
            "restore_plan",
            "search",
            "snapshots",
            "verify",
            "verify_status",
            "versions"
        ]
    );
    let found = client.call_ok("search", json!({ "query": "notes" }));
    assert!(found["hits"]
        .as_array()
        .expect("hits")
        .iter()
        .any(|hit| { hit["path"] == "docs/notes.txt" }));
    // Search paths outside the prefix are denied.
    let denied_search = client.call_err("search", json!({ "query": "notes", "path": "other" }));
    assert!(
        denied_search.contains("outside this token's scope"),
        "{denied_search}"
    );
    let listing = client.call_ok("list", json!({}));
    assert_eq!(listing["path"], "docs");
    assert!(listing["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .any(|row| row["path"] == "docs/notes.txt"));
    let notes = client.call_ok("read_text", json!({ "seq": seq, "path": "docs/notes.txt" }));
    assert_eq!(notes["text"], "hello lake\n");
    let denied_read = client.call_err(
        "read_text",
        json!({ "seq": seq, "path": "outside/file.txt" }),
    );
    assert!(
        denied_read.contains("outside this token's scope"),
        "{denied_read}"
    );
    let plan = client.call_ok("restore_plan", json!({ "seq": seq }));
    assert_eq!(plan["executed"], false);
    let verify = client.call_ok("verify", json!({ "dry_run": true }));
    assert_eq!(verify["read_only"], true);
    let denied_restore = client.call_err(
        "restore",
        json!({ "seq": seq, "to": destination.to_str().expect("utf8") }),
    );
    assert!(
        denied_restore.contains("permission denied"),
        "{denied_restore}"
    );
    let resources = client.request("resources/list", json!({}));
    assert!(resources["result"]["resources"]
        .as_array()
        .expect("resources")
        .iter()
        .any(|resource| resource["uri"] == "limnium://snapshot/latest/summary"));
    let resource = client.request(
        "resources/read",
        json!({ "uri": "limnium://snapshot/latest/summary" }),
    );
    let resource_text = resource["result"]["contents"][0]["text"]
        .as_str()
        .expect("resource text");
    let summary: Value = serde_json::from_str(resource_text).expect("summary json");
    assert!(summary["latest"]["seq"].as_u64().unwrap_or(0) >= 1);
    let prompts = client.request("prompts/list", json!({}));
    assert_eq!(prompts["result"]["prompts"][0]["name"], "snapshot_summary");
    let prompt = client.request(
        "prompts/get",
        json!({ "name": "snapshot_summary", "arguments": { "seq": seq } }),
    );
    assert!(prompt["result"]["messages"][0]["content"]["text"]
        .as_str()
        .is_some_and(|text| text.contains("Limnium snapshot")));
    // Scoped token is audited.
    let audit = client.call_ok("audit_log", json!({ "limit": 50 }));
    assert!(audit["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .any(|entry| entry["principal"] == "reader" && entry["tool"] == "search"));
    assert!(audit["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .any(|entry| entry["decision"] == "denied"));
    assert!(!audit.to_string().contains("hello lake"));
    assert!(client.close().success());

    // Snapshot-restricted token cannot read other snapshots.
    let restricted = run_json(
        &[
            "mcp",
            "token",
            "add",
            "snap-only",
            "--read",
            "--snapshot",
            "999",
            "--json",
        ],
        &vault,
    );
    let restricted_secret = restricted["token"].as_str().expect("token").to_string();
    let mut client = McpClient::start(&vault, &["--token", &restricted_secret]);
    client.handshake();
    let denied_plan = client.call_err("restore_plan", json!({ "seq": seq }));
    assert!(
        denied_plan.contains("outside this token's scope"),
        "{denied_plan}"
    );
    assert!(client.close().success());

    // --- destructive token: approvals, restore, checkpoint, rollback ----
    write(&destination.join("existing.txt"), "before\n");
    let mut client = McpClient::start(&vault, &["--token", &operator_secret]);
    client.handshake();
    let tools = client.request("tools/list", json!({}));
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    for expected in ["restore", "rollback", "checkpoint"] {
        assert!(names.contains(&expected), "missing {expected}: {names:?}");
    }

    // Restore dry run: plan + approval id, nothing changed.
    let dry = client.call_ok(
        "restore",
        json!({
            "seq": seq,
            "to": destination.to_str().expect("utf8"),
            "overwrite": true
        }),
    );
    assert_eq!(dry["executed"], false);
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["approval_required"], true);
    let approval_id = dry["approval_id"]
        .as_str()
        .expect("approval id")
        .to_string();
    assert!(approval_id.starts_with("apr_"));
    assert_eq!(
        fs::read_to_string(destination.join("existing.txt")).expect("existing"),
        "before\n"
    );
    assert!(!destination.join("docs/notes.txt").exists());
    // Wrong confirmation refused.
    let wrong = client.call_err(
        "restore",
        json!({
            "seq": seq,
            "to": destination.to_str().expect("utf8"),
            "overwrite": true,
            "confirm": "apr_wrong"
        }),
    );
    assert!(wrong.contains("confirmation rejected"), "{wrong}");
    // Confirmed restore executes with an automatic pre-restore checkpoint.
    let restored = client.call_ok(
        "restore",
        json!({
            "seq": seq,
            "to": destination.to_str().expect("utf8"),
            "overwrite": true,
            "confirm": approval_id
        }),
    );
    assert_eq!(restored["executed"], true, "{restored}");
    assert!(restored["pre_checkpoint"]
        .as_str()
        .is_some_and(|id| id.starts_with("chk_")));
    assert!(destination.join("docs/notes.txt").is_file());
    // Approval is single-use.
    let reused = client.call_err(
        "restore",
        json!({
            "seq": seq,
            "to": destination.to_str().expect("utf8"),
            "overwrite": true,
            "confirm": approval_id
        }),
    );
    assert!(reused.contains("confirmation rejected"), "{reused}");

    // Checkpoint tool + corrupt workspace + rollback dry-run/confirm.
    let checkpoint = client.call_ok(
        "checkpoint",
        json!({ "workspace": workspace.to_str().expect("utf8"), "agent": "mcp-agent" }),
    );
    let checkpoint_id = checkpoint["id"]
        .as_str()
        .expect("checkpoint id")
        .to_string();
    write(&workspace.join("project.txt"), "corrupted by mcp agent\n");
    fs::remove_file(workspace.join("keep.sh")).expect("delete keep.sh");
    write(&workspace.join("ransom.locked"), "locked\n");
    let corrupted = tree_snapshot(&workspace);
    let listed_checkpoints = client.call_ok("checkpoint_list", json!({}));
    assert!(listed_checkpoints["checkpoints"]
        .as_array()
        .expect("checkpoints")
        .iter()
        .any(|item| item["id"] == checkpoint_id.as_str()));
    let shown = client.call_ok("checkpoint_show", json!({ "id": checkpoint_id }));
    assert_eq!(shown["total_files"], 2);
    let rollback_dry = client.call_ok("rollback", json!({ "checkpoint": checkpoint_id }));
    assert_eq!(rollback_dry["executed"], false);
    assert_eq!(rollback_dry["approval_required"], true);
    assert_eq!(rollback_dry["plan"]["destructive"], true);
    let rollback_approval = rollback_dry["approval_id"]
        .as_str()
        .expect("approval")
        .to_string();
    assert_eq!(tree_snapshot(&workspace), corrupted);
    // A wrong approval id is refused and changes nothing.
    let rollback_bad = client.call_err(
        "rollback",
        json!({ "checkpoint": checkpoint_id, "confirm": "apr_wrong" }),
    );
    assert!(
        rollback_bad.contains("confirmation rejected"),
        "{rollback_bad}"
    );
    assert_eq!(tree_snapshot(&workspace), corrupted);
    // The dry-run approval executes.
    let rollback = client.call_ok(
        "rollback",
        json!({ "checkpoint": checkpoint_id, "confirm": rollback_approval }),
    );
    assert_eq!(rollback["executed"], true, "{rollback}");
    assert_eq!(rollback["verified"], true, "{rollback}");
    assert!(rollback["undo_checkpoint_id"]
        .as_str()
        .is_some_and(|id| id.starts_with("chk_")));
    let restored_tree = tree_snapshot(&workspace);
    assert_eq!(
        restored_tree["project.txt"].1,
        b"original project content\n"
    );
    assert_eq!(restored_tree["keep.sh"].1, b"#!/bin/sh\necho keep\n");
    assert!(!restored_tree.contains_key("ransom.locked"));
    let policy_status = client.call_ok("policy_status", json!({}));
    assert!(policy_status["policy"].is_object());
    assert!(client.close().success());

    // --- classification policy over MCP -------------------------------
    write(
        &vault.join("policy.json"),
        &serde_json::to_string_pretty(&json!({
            "version": 1,
            "classification": { "enabled": true, "mcp": "redact", "search": "allow" },
            "agents": { "enabled": true }
        }))
        .expect("policy"),
    );
    let mut client = McpClient::start(&vault, &["--token", &reader_secret]);
    client.handshake();
    let redacted = client.call_ok(
        "read_text",
        json!({ "seq": seq, "path": "docs/contacts.txt" }),
    );
    assert_eq!(redacted["classification_redacted"], true, "{redacted}");
    assert!(redacted["text"]
        .as_str()
        .expect("text")
        .contains("[REDACTED:email]"));
    assert!(!redacted.to_string().contains("alice@example.com"));
    let redacted_search = client.call_ok("search", json!({ "query": "alice", "content": true }));
    assert_eq!(redacted_search["returned"], 1, "{redacted_search}");
    assert!(!redacted_search.to_string().contains("alice@example.com"));
    assert!(redacted_search["hits"]
        .as_array()
        .expect("hits")
        .iter()
        .all(|hit| hit["snippet"]
            .as_str()
            .is_some_and(|snippet| snippet.contains("[REDACTED:email]"))));
    assert!(client.close().success());

    write(
        &vault.join("policy.json"),
        &serde_json::to_string_pretty(&json!({
            "version": 1,
            "classification": { "enabled": true, "mcp": "block", "search": "allow" },
            "agents": { "enabled": true }
        }))
        .expect("policy"),
    );
    let mut client = McpClient::start(&vault, &["--token", &reader_secret]);
    client.handshake();
    let blocked = client.call_err(
        "read_text",
        json!({ "seq": seq, "path": "docs/contacts.txt" }),
    );
    assert!(blocked.contains("classification policy"), "{blocked}");
    assert!(!blocked.contains("alice@example.com"), "{blocked}");
    let blocked_search = client.call_ok("search", json!({ "query": "alice", "content": true }));
    assert_eq!(blocked_search["returned"], 0, "{blocked_search}");
    assert!(blocked_search["mcp_blocked"].as_u64().unwrap_or(0) >= 1);
    assert!(!blocked_search.to_string().contains("alice@example.com"));
    assert!(client.close().success());
    let alerts = run_json(&["alerts", "list", "--json"], &vault);
    assert!(alerts["alerts"]
        .as_array()
        .expect("alerts")
        .iter()
        .any(|alert| alert["kind"] == "data_exfiltration"));

    // --- governance audit chain + tamper detection ---------------------
    let audit = run_json(&["mcp", "audit", "--verify", "--json"], &vault);
    assert_eq!(audit["ok"], true, "{audit}");
    let entries = run_json(&["mcp", "audit", "--limit", "100", "--json"], &vault);
    let serialized = entries.to_string();
    assert!(serialized.contains("approval_required"));
    assert!(serialized.contains("executed"));
    assert!(serialized.contains("rollback"));
    assert!(!serialized.contains("original project content"));
    assert!(!serialized.contains("hello lake"));
    assert!(!serialized.contains(&reader_secret));
    assert!(!serialized.contains(&operator_secret));

    // --- HTTP transport with bearer auth ------------------------------
    let mut http_child = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .arg("--vault")
        .arg(&vault)
        .args(["mcp", "--http", "127.0.0.1:0"])
        .env_remove("LIMNIUM_MCP_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mcp http");
    let mut reader = BufReader::new(http_child.stdout.take().expect("stdout"));
    let mut line = String::new();
    reader.read_line(&mut line).expect("read listening line");
    let addr = line
        .trim()
        .strip_prefix("listening on ")
        .unwrap_or_else(|| panic!("unexpected listen line: {line:?}"))
        .to_string();
    let (status, body) = http_request(
        &addr,
        "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert!(body.contains("\"ok\":true"), "{body}");
    let payload = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{}}";
    let raw = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    let (status, _) = http_request(&addr, &raw);
    assert_eq!(status, 401);
    let init_payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "http-test", "version": "0" }
        }
    })
    .to_string();
    let auth_raw = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {reader_secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_payload}",
        init_payload.len()
    );
    let (status, body) = http_request(&addr, &auth_raw);
    assert_eq!(status, 200, "{body}");
    let response: Value = serde_json::from_str(&body).expect("http response json");
    assert_eq!(response["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(response["result"]["serverInfo"]["name"], "limnium");
    // Invalid bearer token is rejected.
    let bad_raw = auth_raw.replace(&reader_secret, "lmt_invalid");
    let (status, _) = http_request(&addr, &bad_raw);
    assert_eq!(status, 401);
    let _ = http_child.kill();
    let _ = http_child.wait();

    stop_daemon(daemon, &vault);
}
