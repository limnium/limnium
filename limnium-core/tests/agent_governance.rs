//! Governed agentic operations (#296): scoped MCP tokens, approvals,
//! hash-chained audit, agent inventory discovery, Agent Guard checkpoints,
//! destructive-change detection, and byte-exact Agent Rewind with a
//! vault-backed undo checkpoint (real filesystem fixtures; no doubles).

#![allow(clippy::too_many_lines, clippy::assert_is_empty)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use limnium_core::agentgov::{
    alert_destructive_change, append_audit, args_digest, create_checkpoint, diff_checkpoint,
    discover_agents, list_checkpoints, load_audit, load_checkpoint, load_registry,
    register_inventory, rewind, verify_audit, ApprovalError, ApprovalStore, CheckpointKind,
    McpTokenScope, McpTokenStore, RewindOutcome, TokenAuthError,
};
use limnium_core::notify::{load_alerts, AlertKind};
use limnium_core::policy::{AgentPolicy, AgentRisk};
use limnium_core::{Vault, VaultError};

type TreeSnapshot = BTreeMap<String, (String, Vec<u8>, u32, Option<String>)>;

const NOW: u64 = 1_700_000_000_000;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-agentgov-test-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, bytes).expect("write");
}

#[cfg(unix)]
fn chmod(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

#[cfg(not(unix))]
fn chmod(_path: &Path, _mode: u32) {}

/// Snapshot of a workspace tree: relative path -> (kind, bytes, mode,
/// symlink target). Used to assert byte-exact rollback.
fn tree_snapshot(root: &Path) -> TreeSnapshot {
    fn walk(root: &Path, relative: &str, out: &mut TreeSnapshot) {
        let dir = if relative.is_empty() {
            root.to_path_buf()
        } else {
            root.join(relative)
        };
        let mut children: Vec<_> = fs::read_dir(&dir)
            .expect("read_dir")
            .filter_map(Result::ok)
            .collect();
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
                let target = fs::read_link(child.path())
                    .expect("readlink")
                    .to_string_lossy()
                    .to_string();
                out.insert(rel, ("symlink".to_string(), Vec::new(), 0, Some(target)));
            } else if meta.file_type().is_dir() {
                let mode = {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt as _;
                        meta.permissions().mode() & 0o7777
                    }
                    #[cfg(not(unix))]
                    {
                        0
                    }
                };
                out.insert(rel.clone(), ("dir".to_string(), Vec::new(), mode, None));
                walk(root, &rel, out);
            } else {
                let mode = {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt as _;
                        meta.permissions().mode() & 0o7777
                    }
                    #[cfg(not(unix))]
                    {
                        0
                    }
                };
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
fn token_scopes_auth_expiry_and_hash_only_storage() {
    let vault = workdir("tokens");
    let mut store = McpTokenStore::load(&vault).expect("load empty");
    assert!(store.is_empty());
    // No tokens configured -> local read-only principal.
    let local = store.resolve(None, NOW).expect("local");
    assert_eq!(local.label, "local");
    assert!(local.can_read());
    assert!(!local.can_write());
    assert!(!local.can_destroy());

    let mut read_scope = McpTokenScope::read_only();
    read_scope.tools = vec!["search".to_string()];
    read_scope.path_prefix = "/docs/".to_string();
    read_scope.snapshots = vec![2, 1, 2];
    let read_secret = store
        .add_token("readonly", read_scope, None, NOW)
        .expect("add readonly");
    assert!(read_secret.starts_with("lmt_"), "{read_secret}");

    let destructive_scope = McpTokenScope {
        destructive: true,
        tools: vec!["restore".to_string()],
        workspaces: vec!["/tmp/work".to_string()],
        ..McpTokenScope::default()
    };
    let destructive_secret = store
        .add_token("operator", destructive_scope, Some(NOW + 1_000), NOW)
        .expect("add operator");

    store.save(&vault).expect("save");
    let raw = fs::read_to_string(vault.join("mcp-tokens.json")).expect("token file");
    assert!(!raw.contains(&read_secret), "secret persisted");
    assert!(!raw.contains(&destructive_secret), "secret persisted");
    assert!(raw.contains("sha256:"), "hash missing");

    let loaded = McpTokenStore::load(&vault).expect("reload");
    let principal = loaded.authorize(&read_secret, NOW).expect("authorize");
    assert_eq!(principal.label, "readonly");
    assert!(principal.can_read());
    assert!(!principal.can_write());
    assert!(!principal.can_destroy());
    assert_eq!(principal.scope.snapshots, vec![1, 2]);
    assert_eq!(principal.scope.normalized_prefix(), "docs");
    assert!(principal.scope.allows_path("docs/a.txt"));
    assert!(!principal.scope.allows_path("other/a.txt"));
    assert!(!principal.scope.allows_path("docs/../secret"));
    assert!(!principal.scope.allows_path("docs2/a.txt"));
    assert!(principal.scope.allows_snapshot(1));
    assert!(!principal.scope.allows_snapshot(3));
    assert!(!principal.scope.allows_tool("restore"));
    assert!(principal.scope.allows_tool("search"));

    let operator = loaded
        .authorize(&destructive_secret, NOW)
        .expect("operator");
    assert!(operator.can_destroy());
    assert!(operator.can_write());
    assert!(operator.can_read());
    assert!(operator.scope.allows_tool("restore"));
    assert!(!operator.scope.allows_tool("rollback"));

    // Wrong secret is unauthorized.
    assert_eq!(
        loaded.authorize("lmt_wrong", NOW),
        Err(TokenAuthError::Unauthorized)
    );
    // Expired token is refused.
    assert_eq!(
        loaded.authorize(&destructive_secret, NOW + 1_000),
        Err(TokenAuthError::Expired)
    );
    // With tokens configured, a missing token resolves anonymous.
    let anonymous = loaded.resolve(None, NOW).expect("anonymous");
    assert!(anonymous.anonymous);
    assert!(!anonymous.can_read());

    let listing = loaded.listing(NOW);
    assert_eq!(listing.len(), 2);
    let serialized = serde_json::to_string(&listing).expect("json");
    assert!(!serialized.contains(&read_secret));
    assert!(!serialized.contains(&destructive_secret));
    assert!(!serialized.contains("token_hash"));

    let mut loaded = loaded;
    assert!(loaded.revoke_token("readonly"));
    assert!(!loaded.revoke_token("readonly"));
    assert_eq!(
        loaded.authorize(&read_secret, NOW),
        Err(TokenAuthError::Unauthorized)
    );
    // Duplicate label and past expiry are refused.
    assert!(loaded
        .add_token("operator", McpTokenScope::read_only(), None, NOW)
        .is_err());
    assert!(loaded
        .add_token("past", McpTokenScope::read_only(), Some(NOW), NOW)
        .is_err());
    let _ = fs::remove_dir_all(&vault);
}

#[test]
fn approvals_bind_principal_tool_arguments_plan_and_are_single_use() {
    let vault = workdir("approvals");
    let mut store = ApprovalStore::load(&vault).expect("empty");
    let args_hash = args_digest(&serde_json::json!({"seq": 1, "to": "/tmp/x"}));
    let record = store
        .create(
            "operator",
            "restore",
            &args_hash,
            Some("plan-a"),
            NOW,
            60_000,
        )
        .expect("create");
    assert!(record.id.starts_with("apr_"));
    assert_eq!(record.expires_ms, NOW + 60_000);
    assert_eq!(store.pending(NOW), 1);
    store.save(&vault).expect("save");
    let raw = fs::read_to_string(vault.join("mcp-approvals.json")).expect("file");
    assert!(raw.contains("plan-a"));
    assert!(!raw.contains("alice@example.com"));

    let mut store = ApprovalStore::load(&vault).expect("reload");
    // Wrong principal/tool/args/plan are rejected without consuming.
    assert_eq!(
        store.consume(
            &record.id,
            "someone",
            "restore",
            &args_hash,
            Some("plan-a"),
            NOW
        ),
        Err(ApprovalError::Mismatch("principal"))
    );
    assert_eq!(
        store.consume(
            &record.id,
            "operator",
            "rollback",
            &args_hash,
            Some("plan-a"),
            NOW
        ),
        Err(ApprovalError::Mismatch("tool"))
    );
    assert_eq!(
        store.consume(
            &record.id,
            "operator",
            "restore",
            "deadbeef",
            Some("plan-a"),
            NOW
        ),
        Err(ApprovalError::Mismatch("arguments"))
    );
    assert_eq!(
        store.consume(
            &record.id,
            "operator",
            "restore",
            &args_hash,
            Some("plan-b"),
            NOW
        ),
        Err(ApprovalError::Mismatch("plan"))
    );
    assert_eq!(
        store.consume(
            "apr_missing",
            "operator",
            "restore",
            &args_hash,
            Some("plan-a"),
            NOW
        ),
        Err(ApprovalError::NotFound)
    );
    // Expired approval refused.
    assert_eq!(
        store.consume(
            &record.id,
            "operator",
            "restore",
            &args_hash,
            Some("plan-a"),
            NOW + 60_000
        ),
        Err(ApprovalError::Expired)
    );
    // Exact match consumes once.
    let consumed = store
        .consume(
            &record.id,
            "operator",
            "restore",
            &args_hash,
            Some("plan-a"),
            NOW + 1,
        )
        .expect("consume");
    assert!(consumed.used);
    assert_eq!(store.pending(NOW + 1), 0);
    assert_eq!(
        store.consume(
            &record.id,
            "operator",
            "restore",
            &args_hash,
            Some("plan-a"),
            NOW + 2
        ),
        Err(ApprovalError::Used)
    );
    // Canonical digest is order-independent.
    assert_eq!(
        args_digest(&serde_json::json!({"b": 2, "a": 1})),
        args_digest(&serde_json::json!({"a": 1, "b": 2}))
    );
    let _ = fs::remove_dir_all(&vault);
}

#[test]
fn audit_chain_appends_verifies_and_detects_tampering() {
    let vault = workdir("audit");
    let first = append_audit(
        &vault,
        "readonly",
        "search",
        "mcp.tools/call",
        &args_digest(&serde_json::json!({"query": "x"})),
        "allowed",
        "ok",
        Some("hits=1"),
        NOW,
    )
    .expect("append 1");
    assert_eq!(first.seq, 1);
    assert_eq!(
        first.prev_hash,
        "0000000000000000000000000000000000000000000000000000000000000000"
    );
    assert_eq!(first.hash.len(), 64);
    let second = append_audit(
        &vault,
        "operator",
        "restore",
        "mcp.tools/call",
        &args_digest(&serde_json::json!({"seq": 1})),
        "approval_required",
        "ok",
        None,
        NOW + 1,
    )
    .expect("append 2");
    assert_eq!(second.seq, 2);
    assert_eq!(second.prev_hash, first.hash);
    let third = append_audit(
        &vault,
        "operator",
        "restore",
        "mcp.tools/call",
        &args_digest(&serde_json::json!({"seq": 1})),
        "executed",
        "ok",
        Some("restored 2 file(s)"),
        NOW + 2,
    )
    .expect("append 3");
    assert_eq!(third.seq, 3);

    let verification = verify_audit(&vault).expect("verify");
    assert!(verification.ok, "{verification:?}");
    assert_eq!(verification.entries, 3);
    assert_eq!(verification.head_hash.as_deref(), Some(third.hash.as_str()));
    let all = load_audit(&vault, None).expect("load");
    assert_eq!(all.len(), 3);
    let tail = load_audit(&vault, Some(2)).expect("load tail");
    assert_eq!(tail.len(), 2);
    assert_eq!(tail[0].seq, 2);

    // No argument values are stored, only digests.
    let raw = fs::read_to_string(vault.join("agent-audit.jsonl")).expect("audit file");
    assert!(!raw.contains("\"query\":\"x\""));
    assert!(raw.contains("args_digest"));

    // Tampering with a record breaks verification.
    let tampered = raw.replacen("allowed", "denied", 1);
    fs::write(vault.join("agent-audit.jsonl"), tampered).expect("tamper");
    let verification = verify_audit(&vault).expect("verify tampered");
    assert!(!verification.ok);
    assert!(verification
        .error
        .as_deref()
        .is_some_and(|error| error.contains("tampered") || error.contains("hash")));
    let _ = fs::remove_dir_all(&vault);
}

#[test]
fn inventory_discovers_agent_configs_classifies_risk_and_never_leaks_secrets() {
    let root = workdir("inventory");
    write_file(
        &root.join("Library/Application Support/Claude/claude_desktop_config.json"),
        br#"{
            "mcpServers": {
                "filesystem": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp/workspace-data"],
                    "env": {"GITHUB_TOKEN": "TOPSECRETVALUE", "REGION": "eu"}
                }
            }
        }"#,
    );
    write_file(
        &root.join(".cursor/mcp.json"),
        br#"{"mcpServers": {"readonly": {"url": "http://localhost:3000"}}}"#,
    );
    write_file(
        &root.join(".vscode/settings.json"),
        br#"{
            "mcp": {"servers": {"vscode-server": {"command": "node", "args": ["server.js"]}}},
            "terminal.integrated.env.linux": {"SHOULDNOTLEAK": "secret"}
        }"#,
    );
    write_file(
        &root.join(".claude/settings.json"),
        br#"{
            "permissions": {"allow": ["Bash(git:*)", "Write"], "deny": ["Read(.env)"]},
            "env": {"OPENAI_API_KEY": "NOPE"}
        }"#,
    );
    write_file(
        &root.join("CLAUDE.md"),
        b"# Agent\nYou may run bash and write files and curl https://example.com\n",
    );
    write_file(
        &root.join(".cursor/rules/style.mdc"),
        b"You may write files and run bash.\n",
    );
    write_file(
        &root.join(".continue/config.json"),
        br#"{"workspacePaths": ["/tmp/custom-ws"], "tools": ["read_file"]}"#,
    );

    let policy = AgentPolicy::default();
    let report = discover_agents(std::slice::from_ref(&root), &[], &policy);
    let serialized = serde_json::to_string(&report).expect("json");
    for secret in ["TOPSECRETVALUE", "SHOULDNOTLEAK", "NOPE"] {
        assert!(
            !serialized.contains(secret),
            "secret value leaked: {secret}"
        );
    }
    let kinds: Vec<&str> = report
        .agents
        .iter()
        .map(|agent| agent.kind.as_str())
        .collect();
    for expected in [
        "claude_desktop",
        "cursor",
        "vscode",
        "claude_settings",
        "prompt",
        "cursor_rules",
        "openai_compatible",
    ] {
        assert!(
            kinds.contains(&expected),
            "missing kind {expected}: {kinds:?}"
        );
    }
    let claude = report
        .agents
        .iter()
        .find(|agent| agent.kind == "claude_desktop")
        .expect("claude desktop");
    assert_eq!(claude.mcp_servers, vec!["filesystem"]);
    assert_eq!(claude.secret_refs, vec!["GITHUB_TOKEN"]);
    assert!(claude.permission.shell);
    assert_eq!(claude.risk, AgentRisk::High);
    assert!(!claude.risk_reasons.is_empty());
    assert!(claude
        .data_access
        .iter()
        .any(|path| path.ends_with("workspace-data")));
    assert!(claude.policy_allowed);

    let cursor = report
        .agents
        .iter()
        .find(|agent| agent.kind == "cursor")
        .expect("cursor");
    assert_eq!(cursor.mcp_servers, vec!["readonly"]);
    assert_eq!(cursor.risk, AgentRisk::Medium);

    let vscode = report
        .agents
        .iter()
        .find(|agent| agent.kind == "vscode")
        .expect("vscode");
    assert_eq!(vscode.mcp_servers, vec!["vscode-server"]);
    assert_eq!(vscode.risk, AgentRisk::High);

    let settings = report
        .agents
        .iter()
        .find(|agent| agent.kind == "claude_settings")
        .expect("claude settings");
    assert!(settings.permission.shell);
    assert!(settings.permission.write);
    assert_eq!(settings.risk, AgentRisk::High);
    assert_eq!(settings.secret_refs, vec!["OPENAI_API_KEY"]);

    let prompt = report
        .agents
        .iter()
        .find(|agent| agent.kind == "prompt")
        .expect("prompt");
    assert!(prompt.permission.shell && prompt.permission.write && prompt.permission.network);
    assert_eq!(prompt.risk, AgentRisk::High);

    let cont = report
        .agents
        .iter()
        .find(|agent| agent.kind == "openai_compatible")
        .expect("continue");
    assert_eq!(cont.risk, AgentRisk::Medium);

    // Policy max_risk=low blocks high/medium agents in the report.
    let strict = AgentPolicy {
        enabled: true,
        max_risk: AgentRisk::Low,
        ..AgentPolicy::default()
    };
    let strict_report = discover_agents(std::slice::from_ref(&root), &[], &strict);
    assert!(strict_report
        .agents
        .iter()
        .all(|agent| !agent.policy_allowed));
    assert!(strict_report.agents.iter().any(|agent| agent
        .risk_reasons
        .iter()
        .any(|reason| reason.contains("max_risk"))));

    // Register persists the redacted inventory in the vault.
    let vault = workdir("inventory-vault");
    let registry = register_inventory(&vault, &report, NOW).expect("register");
    assert_eq!(registry.agents.len(), report.agents.len());
    let loaded = load_registry(&vault)
        .expect("load registry")
        .expect("present");
    assert_eq!(loaded, registry);
    let registry_raw = fs::read_to_string(vault.join("agents/registry.json")).expect("registry");
    for secret in ["TOPSECRETVALUE", "SHOULDNOTLEAK", "NOPE"] {
        assert!(!registry_raw.contains(secret));
    }
    let _ = fs::remove_dir_all(&vault);
    let _ = fs::remove_dir_all(&root);
}

fn build_workspace(root: &Path) {
    write_file(&root.join("notes.txt"), b"alpha\nbeta\n");
    write_file(&root.join("config.json"), b"{\"mode\":\"original\"}\n");
    write_file(&root.join("scripts/run.sh"), b"#!/bin/sh\necho ok\n");
    chmod(&root.join("scripts/run.sh"), 0o755);
    fs::create_dir_all(root.join("sub/empty")).expect("empty dir");
    #[cfg(unix)]
    std::os::unix::fs::symlink("notes.txt", root.join("link")).expect("symlink");
}

#[test]
fn guard_checkpoint_corrupt_detection_rewind_and_undo_are_byte_exact() {
    let base = workdir("rewind");
    let vault = base.join("vault");
    fs::create_dir_all(&vault).expect("vault dir");
    let workspace = base.join("workspace");
    build_workspace(&workspace);
    let original = tree_snapshot(&workspace);

    // Guard checkpoint.
    let checkpoint = create_checkpoint(
        &vault,
        std::slice::from_ref(&workspace),
        Some("test-agent"),
        CheckpointKind::Guard,
        Some("pre-agent"),
        None,
        NOW,
    )
    .expect("guard checkpoint");
    assert!(checkpoint.id.starts_with("chk_"));
    assert_eq!(checkpoint.total_files, 3);
    assert_eq!(checkpoint.kind, CheckpointKind::Guard);
    assert_eq!(checkpoint.agent.as_deref(), Some("test-agent"));
    let summaries = list_checkpoints(&vault).expect("list");
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].id, checkpoint.id);
    assert_eq!(
        load_checkpoint(&vault, &checkpoint.id)
            .expect("load")
            .digest,
        checkpoint.digest
    );

    // Simulated agent corruption: modify, delete, add suspicious files,
    // change mode, add directories.
    write_file(&workspace.join("notes.txt"), b"corrupted by agent\n");
    fs::remove_file(workspace.join("config.json")).expect("delete config");
    write_file(&workspace.join("evil.locked"), b"RANSOMWARE-NOTE\n");
    write_file(&workspace.join("newdir/extra.txt"), b"agent added\n");
    write_file(&workspace.join("sub/added.txt"), b"more\n");
    chmod(&workspace.join("scripts/run.sh"), 0o644);
    let corrupted = tree_snapshot(&workspace);
    assert_ne!(original, corrupted);

    // Destructive diff.
    let plan = diff_checkpoint(&vault, &checkpoint.id, NOW + 1_000).expect("diff");
    assert!(plan.destructive, "{plan:?}");
    assert_eq!(plan.severity, "high");
    assert!(!plan.destructive_reasons.is_empty());
    assert!(plan.requires_confirmation);
    assert!(plan.undo_checkpoint_required);
    assert_eq!(plan.plan_id.len(), 64);
    let ws = &plan.workspaces[0];
    assert!(ws.added.contains(&"evil.locked".to_string()), "{ws:?}");
    assert!(ws.added.contains(&"newdir/extra.txt".to_string()));
    assert!(ws.deleted.contains(&"config.json".to_string()));
    assert!(ws.modified.contains(&"notes.txt".to_string()));
    #[cfg(unix)]
    assert!(ws.modified.contains(&"scripts/run.sh".to_string()));

    // Alerts on destructive change require an enabled policy with alerting.
    let alerts_before = load_alerts(&vault);
    assert!(alerts_before.is_empty());
    fs::write(
        vault.join("policy.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 1,
            "agents": { "enabled": true, "alert_on_destructive": true }
        }))
        .expect("policy"),
    )
    .expect("write policy");
    assert!(alert_destructive_change(&vault, &plan, NOW + 1_000));
    let alerts = load_alerts(&vault);
    assert!(alerts
        .iter()
        .any(|alert| alert.kind == AlertKind::AgentAnomaly));
    assert!(!alerts
        .iter()
        .map(|alert| alert.message.clone())
        .collect::<String>()
        .contains("RANSOMWARE-NOTE"));

    // Dry run (no confirm) does not modify anything.
    match rewind(&vault, &checkpoint.id, None, NOW + 2_000).expect("dry run") {
        RewindOutcome::DryRun(plan) => assert_eq!(plan.plan_id, plan.plan_id),
        RewindOutcome::Executed(_) => panic!("dry run must not execute"),
    }
    assert_eq!(tree_snapshot(&workspace), corrupted);
    // Wrong confirmation is refused without modifying anything.
    let error = rewind(&vault, &checkpoint.id, Some("deadbeef"), NOW + 3_000)
        .expect_err("stale confirmation");
    assert!(matches!(error, VaultError::InvalidInput(_)), "{error}");
    assert_eq!(tree_snapshot(&workspace), corrupted);

    // Confirmed rewind restores the workspace byte-exactly.
    let fresh_plan = diff_checkpoint(&vault, &checkpoint.id, NOW + 3_000).expect("fresh diff");
    assert_eq!(
        fresh_plan.plan_id, plan.plan_id,
        "plan id must be deterministic"
    );
    let report = match rewind(
        &vault,
        &checkpoint.id,
        Some(&fresh_plan.plan_id),
        NOW + 4_000,
    )
    .expect("rewind")
    {
        RewindOutcome::Executed(report) => report,
        RewindOutcome::DryRun(_) => panic!("expected execution"),
    };
    assert!(report.executed);
    assert!(report.verified, "rewind verification failed: {report:?}");
    assert_eq!(
        report.removed_files, 3,
        "evil.locked, newdir/extra.txt, sub/added.txt"
    );
    #[cfg(unix)]
    assert_eq!(
        report.restored_files, 3,
        "notes.txt, config.json, scripts/run.sh"
    );
    #[cfg(not(unix))]
    assert_eq!(report.restored_files, 2, "notes.txt, config.json");
    assert!(!report.undo_checkpoint_id.is_empty());
    assert_eq!(
        tree_snapshot(&workspace),
        original,
        "workspace not byte-exact after rewind"
    );

    // Vault-backed undo of the rollback: rewind the undo checkpoint.
    let undo_plan =
        diff_checkpoint(&vault, &report.undo_checkpoint_id, NOW + 5_000).expect("undo diff");
    let undo_report = match rewind(
        &vault,
        &report.undo_checkpoint_id,
        Some(&undo_plan.plan_id),
        NOW + 6_000,
    )
    .expect("undo rewind")
    {
        RewindOutcome::Executed(report) => report,
        RewindOutcome::DryRun(_) => panic!("expected execution"),
    };
    assert!(undo_report.verified);
    // Undoing the rollback restores the pre-rollback (corrupted) state.
    let undone = tree_snapshot(&workspace);
    for path in [
        "notes.txt",
        "evil.locked",
        "newdir/extra.txt",
        "sub/added.txt",
    ] {
        assert!(undone.contains_key(path), "missing {path} after undo");
    }
    assert!(!undone.contains_key("config.json"));
    assert_eq!(undone["notes.txt"].1, b"corrupted by agent\n");

    // Policy block_destructive refuses execution (and alerts), leaving
    // the workspace untouched.
    fs::write(
        vault.join("policy.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 1,
            "agents": { "enabled": true, "block_destructive": true, "alert_on_destructive": true }
        }))
        .expect("policy"),
    )
    .expect("write policy");
    let blocked_plan = diff_checkpoint(&vault, &checkpoint.id, NOW + 7_000).expect("diff");
    let before = tree_snapshot(&workspace);
    let error = rewind(
        &vault,
        &checkpoint.id,
        Some(&blocked_plan.plan_id),
        NOW + 8_000,
    )
    .expect_err("blocked by policy");
    assert!(matches!(error, VaultError::PolicyRefused(_)), "{error}");
    assert_eq!(tree_snapshot(&workspace), before);
    let alerts = load_alerts(&vault);
    assert!(alerts
        .iter()
        .any(|alert| alert.kind == AlertKind::AgentBlocked));

    // Audit trail verifies and contains checkpoint/rewind records.
    let verification = verify_audit(&vault).expect("verify audit");
    assert!(verification.ok, "{verification:?}");
    let entries = load_audit(&vault, None).expect("audit");
    assert!(entries.iter().any(|entry| entry.action == "agent.guard"));
    assert!(entries.iter().any(|entry| entry.action == "agent.rewind"));
    let serialized = serde_json::to_string(&entries).expect("json");
    assert!(!serialized.contains("corrupted by agent"));
    assert!(!serialized.contains("RANSOMWARE-NOTE"));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn policy_refuses_vault_paths_and_workspace_inside_vault() {
    let base = workdir("vault-path");
    let vault = base.join("vault");
    let mut real_vault = Vault::open(&vault).expect("open vault");
    let src = base.join("src");
    write_file(&src.join("doc.txt"), b"data\n");
    real_vault
        .snapshot(&src, "s", &limnium_core::SnapshotOptions::default())
        .expect("snapshot");

    // Workspace inside the vault directory is refused (WORM / vault
    // integrity protection).
    let inside = vault.join("agents-are-not-workspaces");
    fs::create_dir_all(&inside).expect("inside dir");
    let error = create_checkpoint(
        &vault,
        std::slice::from_ref(&inside),
        None,
        CheckpointKind::Guard,
        None,
        None,
        NOW,
    )
    .expect_err("vault path must be refused");
    assert!(matches!(error, VaultError::PolicyRefused(_)), "{error}");

    // A legal hold on the snapshot source refuses destructive agent
    // actions against that source.
    fs::write(
        vault.join("daemon.json"),
        serde_json::to_string(&serde_json::json!({
            "retention": { "hold": [1] }
        }))
        .expect("daemon config"),
    )
    .expect("write daemon config");
    let error = limnium_core::agentgov::check_agent_action_policy(
        &vault,
        "rewind",
        std::slice::from_ref(&src),
        true,
        NOW,
    )
    .expect_err("legal hold must refuse");
    assert!(matches!(error, VaultError::PolicyRefused(_)), "{error}");
    assert!(error.to_string().contains("legal hold"), "{error}");
    let _ = real_vault;
    let _ = fs::remove_dir_all(&base);
}
