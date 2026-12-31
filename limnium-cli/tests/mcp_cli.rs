//! `limnium mcp` (#203): an in-process MCP client drives the real
//! binary's stdio JSON-RPC transport — handshake, tool listing, and
//! protocol errors everywhere; every read-only tool plus daemon
//! exclusions against a live `limniumd` on Unix.

#![allow(clippy::too_many_lines)]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Output;
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};

use serde_json::{json, Value};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("limnium-cli-mcp-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn run_bin(args: &[&str], vault: &Path) -> Output {
    let out = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium");
    assert!(
        out.status.success(),
        "`limnium {}` failed ({}): {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// In-process MCP client speaking newline-delimited JSON-RPC to a real
/// `limnium mcp` child process.
struct McpClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpClient {
    fn start(vault: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_limnium"))
            .args(["mcp"])
            .env("LIMNIUM_VAULT", vault)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn limnium mcp");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        Self {
            child,
            stdin,
            stdout,
            next_id: 0,
        }
    }

    fn send_line(&mut self, line: &str) {
        writeln!(self.stdin, "{line}").expect("write message");
        self.stdin.flush().expect("flush message");
    }

    fn read_response(&mut self) -> Value {
        let mut line = String::new();
        self.stdout.read_line(&mut line).expect("read response");
        serde_json::from_str(&line)
            .unwrap_or_else(|error| panic!("bad response line `{line}`: {error}"))
    }

    #[allow(clippy::needless_pass_by_value)]
    fn request(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        self.send_line(
            &json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }).to_string(),
        );
        let response = self.read_response();
        assert_eq!(response["jsonrpc"], "2.0");
        assert_eq!(response["id"], id, "response id must answer `{method}`");
        response
    }

    fn notify(&mut self, method: &str) {
        self.send_line(&json!({ "jsonrpc": "2.0", "method": method }).to_string());
    }

    fn handshake(&mut self) {
        let response = self.request(
            "initialize",
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "in-process-mcp-client", "version": "0" }
            }),
        );
        assert_eq!(response["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(response["result"]["serverInfo"]["name"], "limnium");
        assert!(response["result"]["capabilities"]["tools"].is_object());
        self.notify("notifications/initialized");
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

    /// Call a tool that must succeed; decode the JSON text content block
    /// and check `structuredContent` mirrors it.
    #[cfg(unix)]
    fn call_tool_ok(&mut self, name: &str, arguments: Value) -> Value {
        let result = self.call_tool(name, arguments);
        assert_eq!(result["isError"], false, "tool `{name}` failed: {result}");
        let text = result["content"][0]["text"]
            .as_str()
            .expect("text content block");
        let parsed: Value = serde_json::from_str(text)
            .unwrap_or_else(|error| panic!("tool `{name}` text is not JSON: {error}: {text}"));
        assert_eq!(result["structuredContent"], parsed);
        parsed
    }

    fn call_tool_err(&mut self, name: &str, arguments: Value) -> String {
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

    fn close(self) -> ExitStatus {
        let McpClient {
            mut child,
            stdin,
            stdout,
            ..
        } = self;
        drop(stdin);
        drop(stdout);
        child.wait().expect("wait limnium mcp")
    }
}

#[test]
fn mcp_handshake_tools_list_and_protocol_errors() {
    let work = workdir("protocol");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    std::fs::create_dir_all(&vault).expect("vault dir");
    let mut client = McpClient::start(&vault);

    client.handshake();
    // The notification produced no reply: this ping reads the next line.
    let pong = client.request("ping", json!({}));
    assert_eq!(pong["result"], json!({}));

    let listed = client.request("tools/list", json!({}));
    let mut names: Vec<String> = listed["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|tool| tool["name"].as_str().expect("tool name").to_string())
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
    for tool in listed["result"]["tools"].as_array().expect("tools") {
        assert_eq!(tool["inputSchema"]["type"], "object", "{}", tool["name"]);
    }
    let search_schema = listed["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .find(|tool| tool["name"] == "search")
        .map(|tool| tool["inputSchema"].clone())
        .expect("search tool");
    assert_eq!(search_schema["required"], json!(["query"]));

    // Unknown method, unknown tool (including write-like names), bad args.
    let unknown_method = client.request("vault/restore", json!({}));
    assert_eq!(unknown_method["error"]["code"], -32601);
    for unknown_tool in ["erase", "prune", "backup"] {
        let refused = client.request(
            "tools/call",
            json!({ "name": unknown_tool, "arguments": {} }),
        );
        assert_eq!(refused["error"]["code"], -32602, "{unknown_tool}");
        assert!(refused["error"]["message"]
            .as_str()
            .expect("message")
            .contains("unknown tool"));
    }
    // Write/destructive tools exist but are not exposed to the local
    // read-only principal: calls are refused as MCP tool errors.
    for governed_tool in ["restore", "rollback", "checkpoint"] {
        let refused = client.request(
            "tools/call",
            json!({ "name": governed_tool, "arguments": {} }),
        );
        assert_eq!(refused["result"]["isError"], true, "{governed_tool}");
        let message = refused["result"]["content"][0]["text"]
            .as_str()
            .expect("message");
        assert!(message.contains("permission denied"), "{message}");
    }
    let bad_arguments = client.request(
        "tools/call",
        json!({ "name": "search", "arguments": { "query": "x", "limit": "many" } }),
    );
    assert_eq!(bad_arguments["error"]["code"], -32602);

    // A malformed line gets a parse error and the stream keeps working.
    client.send_line("{not json");
    let parse_error = client.read_response();
    assert_eq!(parse_error["id"], Value::Null);
    assert_eq!(parse_error["error"]["code"], -32700);
    let pong = client.request("ping", json!({}));
    assert_eq!(pong["result"], json!({}));

    // Without a running daemon, tools fail cleanly as MCP tool errors.
    let message = client.call_tool_err("health", json!({}));
    assert!(message.contains("daemon"), "{message}");

    assert!(client.close().success(), "mcp exited non-zero");
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn mcp_read_only_tools_against_live_daemon() {
    use std::time::{Duration, Instant};

    let work = workdir("daemon");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(src.join("docs")).expect("src tree");
    std::fs::write(src.join("docs").join("notes.txt"), "hello lake\n").expect("notes");
    std::fs::write(
        src.join("docs").join("large.txt"),
        "abcdefghijklmnopqrstuvwxyz",
    )
    .expect("large");
    std::fs::write(
        src.join("docs").join("data.bin"),
        [0x00_u8, 0x01, 0x02, 0xff, 0x00],
    )
    .expect("binary");
    let big: Vec<u8> = (0..400_000).map(|i| ((i * 31 + 1) % 251) as u8).collect();
    std::fs::write(src.join("docs").join("big.bin"), &big).expect("big");
    std::fs::write(src.join("docs").join("private.secret"), "top secret").expect("secret");
    std::fs::write(src.join("docs").join("debug.log"), "debug lines").expect("log");

    run_bin(&["init"], &vault);
    run_bin(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "docs",
            "--json",
        ],
        &vault,
    );
    // Daemon exclusion rules: global `*.secret`, per-source `*.log`.
    run_bin(
        &[
            "schedule",
            "--source",
            src.to_str().expect("utf8"),
            "--rpo",
            "3600",
        ],
        &vault,
    );
    run_bin(
        &[
            "schedule",
            "--exclude-source",
            src.to_str().expect("utf8"),
            "--exclude",
            "*.log",
        ],
        &vault,
    );
    run_bin(&["schedule", "--exclude", "*.secret"], &vault);

    let mut daemon = Command::new(env!("CARGO_BIN_EXE_limniumd"))
        .args(["--vault", vault.to_str().expect("utf8")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn limniumd");
    let socket = limnium_cli::ipc::socket_path(&vault);
    let deadline = Instant::now() + Duration::from_secs(30);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(50));
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Ping).is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "daemon never answered Ping");
        std::thread::sleep(Duration::from_millis(100));
    }

    // The daemon takes its startup snapshot on launch: wait until it lands
    // so the snapshot list is stable before exercising the tools.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let count = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Snapshots)
            .ok()
            .and_then(|reply| reply.result)
            .and_then(|value| value.as_array().map(Vec::len))
            .unwrap_or(0);
        if count >= 2 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "daemon never took its startup snapshot"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    let mut client = McpClient::start(&vault);
    client.handshake();

    // snapshots: count, tag filter, limit.
    let snaps = client.call_tool_ok("snapshots", json!({}));
    let entries = snaps["snapshots"].as_array().expect("snapshots");
    assert!(entries.len() >= 2, "expected backup + daemon snapshot");
    assert_eq!(snaps["count"], entries.len());
    assert_eq!(entries[0]["tag"], "docs");
    let docs_count = entries
        .iter()
        .filter(|entry| entry["tag"] == "docs")
        .count();
    assert!(docs_count >= 1);
    let seq = entries
        .last()
        .and_then(|entry| entry["seq"].as_u64())
        .expect("latest seq");
    assert!(seq >= 2);
    let tagged = client.call_tool_ok("snapshots", json!({ "tag": "docs" }));
    assert_eq!(tagged["count"], docs_count);
    let none = client.call_tool_ok("snapshots", json!({ "tag": "nope" }));
    assert_eq!(none["count"], 0);
    let capped = client.call_tool_ok("snapshots", json!({ "limit": 1 }));
    assert_eq!(capped["count"], 1);
    assert_eq!(capped["snapshots"][0]["seq"], seq);
    let empty = client.call_tool_ok("snapshots", json!({ "limit": 0 }));
    assert_eq!(empty["count"], 0);

    // health and verify_status.
    let health = client.call_tool_ok("health", json!({}));
    assert_eq!(health["snapshots"], entries.len());
    assert!(health["slabs"].as_u64().expect("slabs") >= 1);
    assert!(health["slab_bytes"].as_u64().expect("slab_bytes") >= 1);
    assert_eq!(health["latest"]["seq"], seq);
    assert_eq!(health["rpo_secs"], 3600);
    assert!(health["dir"].as_str().is_some_and(|dir| !dir.is_empty()));
    let verify = client.call_tool_ok("verify_status", json!({}));
    assert_eq!(verify["rpo_secs"], 3600);
    assert!(verify.as_object().expect("object").contains_key("health"));
    assert!(verify.as_object().expect("object").contains_key("coverage"));

    // anchor_status before any anchor is signed.
    let anchor = client.call_tool_ok("anchor_status", json!({}));
    assert_eq!(anchor["present"], false);

    // list: nested tree by default (latest seq), one level with `path`.
    let tree = client.call_tool_ok("list", json!({}));
    let docs = tree["children"]
        .as_array()
        .expect("children")
        .iter()
        .find(|child| child["label"] == "docs")
        .expect("docs child");
    assert!(docs["children"]
        .as_array()
        .expect("docs children")
        .iter()
        .any(|child| child["label"] == "notes.txt"));
    let level = client.call_tool_ok("list", json!({ "seq": seq, "path": "docs" }));
    assert_eq!(level["seq"], seq);
    assert_eq!(level["path"], "docs");
    let entries: Vec<&str> = level["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .filter_map(|row| row["path"].as_str())
        .collect();
    assert!(entries.contains(&"docs/notes.txt"), "{entries:?}");
    assert!(entries.contains(&"docs/data.bin"), "{entries:?}");

    // versions: one content version run for notes.txt.
    let versions = client.call_tool_ok("versions", json!({ "path": "docs/notes.txt" }));
    assert_eq!(versions["path"], "docs/notes.txt");
    assert!(
        !versions["versions"]
            .as_array()
            .expect("versions")
            .is_empty(),
        "expected at least one version run"
    );

    // read_text: text read, size cap/truncation, binary refusal.
    let notes = client.call_tool_ok("read_text", json!({ "seq": seq, "path": "docs/notes.txt" }));
    assert_eq!(notes["text"], "hello lake\n");
    assert_eq!(notes["size"], 11);
    assert_eq!(notes["returned_bytes"], 11);
    assert_eq!(notes["truncated"], false);
    let cut = client.call_tool_ok(
        "read_text",
        json!({ "seq": seq, "path": "docs/large.txt", "max_bytes": 10 }),
    );
    assert_eq!(cut["text"], "abcdefghij");
    assert_eq!(cut["size"], 26);
    assert_eq!(cut["truncated"], true);
    let binary = client.call_tool_err("read_text", json!({ "seq": seq, "path": "docs/data.bin" }));
    assert!(binary.contains("binary"), "{binary}");
    let missing = client.call_tool_err("read_text", json!({ "seq": seq, "path": "docs/nope.txt" }));
    assert!(!missing.is_empty(), "missing path must report an error");

    // search: hits across the snapshot, and daemon exclusions honored.
    let found = client.call_tool_ok("search", json!({ "query": "notes" }));
    let hits = found["hits"].as_array().expect("hits");
    assert!(hits.iter().any(|hit| hit["path"] == "docs/notes.txt"));
    // Baseline: a raw IPC search (no MCP exclusions) finds the secret.
    let raw = limnium_cli::ipc::call(
        &vault,
        &limnium_cli::ipc::Request::Search {
            query: Box::new(limnium_core::search::SearchQuery {
                query: "secret".to_string(),
                ..limnium_core::search::SearchQuery::default()
            }),
        },
    )
    .expect("ipc search");
    assert!(raw.ok, "{raw:?}");
    let raw_hits = raw.result.expect("raw result")["hits"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(raw_hits
        .iter()
        .any(|hit| hit["path"] == "docs/private.secret"));
    // Through MCP, the daemon's global `*.secret` exclusion applies.
    let secret = client.call_tool_ok("search", json!({ "query": "secret" }));
    assert_eq!(secret["hits"].as_array().expect("hits").len(), 0);
    // The daemon's per-source `*.log` exclusion also applies.
    let raw_log = limnium_cli::ipc::call(
        &vault,
        &limnium_cli::ipc::Request::Search {
            query: Box::new(limnium_core::search::SearchQuery {
                query: "debug".to_string(),
                ..limnium_core::search::SearchQuery::default()
            }),
        },
    )
    .expect("ipc search");
    assert!(
        !raw_log.result.expect("raw log result")["hits"]
            .as_array()
            .expect("hits")
            .is_empty(),
        "raw search must find the log file"
    );
    let log = client.call_tool_ok("search", json!({ "query": "debug" }));
    assert_eq!(log["hits"].as_array().expect("hits").len(), 0);

    // restore_plan: projected cost only, never executes.
    let plan = client.call_tool_ok("restore_plan", json!({ "seq": seq }));
    assert_eq!(plan["snapshot"], seq);
    assert_eq!(plan["executed"], false);
    assert!(plan["slabs"].as_u64().expect("slabs") >= 1);
    assert!(plan["drops"].as_u64().expect("drops") >= 1);
    assert!(plan["estimate"]["total_usd"].is_number());
    assert!(plan["note"]
        .as_str()
        .expect("note")
        .contains("nothing was retrieved"));
    let subtree = client.call_tool_ok(
        "restore_plan",
        json!({ "seq": seq, "path": "docs/big.bin" }),
    );
    assert!(subtree["drops"].as_u64().expect("drops") >= 1);
    assert!(subtree["slabs"].as_u64().expect("slabs") >= 1);
    let inline = client.call_tool_ok(
        "restore_plan",
        json!({ "seq": seq, "path": "docs/notes.txt" }),
    );
    assert_eq!(inline["drops"], 0);
    let bad_seq = client.call_tool_err("restore_plan", json!({ "seq": 99 }));
    assert!(!bad_seq.is_empty(), "unknown seq must report an error");

    assert!(client.close().success(), "mcp exited non-zero");

    let _ = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Shutdown);
    let deadline = Instant::now() + Duration::from_secs(30);
    while socket.exists() {
        assert!(Instant::now() < deadline, "daemon never removed its socket");
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = daemon.wait();
}
