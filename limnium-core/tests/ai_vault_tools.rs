//! Acceptance tests for the vault-backed read-only AI tools (#330):
//! `search_files`, `file_versions`, `snapshot_diff`, `restore_preview`.

use std::fs;
use std::path::{Path, PathBuf};

use limnium_core::ai::{
    execute_ask_vault_tool, execute_ask_vault_tool_with_policy, is_ask_vault_tool,
    AskVaultToolPolicy, ASK_VAULT_TOOL_NAMES,
};
use limnium_core::{SnapshotOptions, Vault};

struct Work {
    path: PathBuf,
}

impl Work {
    fn new(name: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "limnium-ai-vault-tools-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("workdir");
        Self { path }
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, bytes).expect("write");
}

fn blob_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// Build a vault with three snapshots:
/// 1. `docs/plan.txt` (alpha), `notes/todo.txt`, `media/blob.bin` (200 KB)
/// 2. `docs/plan.txt` (beta, changed), `docs/new.txt` (added), `notes/todo.txt`
/// 3. `docs/plan.txt` (gamma, changed), `docs/new.txt`
fn setup(name: &str) -> (Work, PathBuf, PathBuf) {
    let work = Work::new(name);
    let vault_dir = work.path.join("vault");
    let src = work.path.join("src");
    write(&src.join("docs/plan.txt"), b"alpha");
    write(&src.join("notes/todo.txt"), b"todo list");
    write(&src.join("media/blob.bin"), &blob_bytes(7, 200_000));
    {
        let mut vault = Vault::open(&vault_dir).expect("open");
        vault
            .snapshot(&src, "v1", &SnapshotOptions::default())
            .expect("snapshot 1");
    }
    write(&src.join("docs/plan.txt"), b"beta with more bytes");
    write(&src.join("docs/new.txt"), b"new document");
    {
        let mut vault = Vault::open(&vault_dir).expect("open");
        vault
            .snapshot(&src, "v2", &SnapshotOptions::default())
            .expect("snapshot 2");
    }
    write(&src.join("docs/plan.txt"), b"gamma with even more bytes");
    fs::remove_file(src.join("notes/todo.txt")).expect("remove todo");
    {
        let mut vault = Vault::open(&vault_dir).expect("open");
        vault
            .snapshot(&src, "v3", &SnapshotOptions::default())
            .expect("snapshot 3");
    }
    (work, vault_dir, src)
}

fn collect_tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn visit(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .expect("read_dir")
            .map(|entry| entry.expect("entry").path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                visit(root, &path, out);
            } else {
                let relative = path
                    .strip_prefix(root)
                    .expect("relative")
                    .to_string_lossy()
                    .replace('\\', "/");
                // An open Vault holds its advisory lock file exclusively on
                // Windows; lock files are not vault payload state.
                if std::path::Path::new(&relative)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("lock"))
                {
                    continue;
                }
                out.push((relative, fs::read(&path).expect("read file")));
            }
        }
    }
    let mut out = Vec::new();
    visit(root, root, &mut out);
    out
}

fn parse(raw: &str) -> serde_json::Value {
    serde_json::from_str(raw).expect("valid JSON tool payload")
}

#[test]
fn vault_tool_names_are_stable() {
    assert_eq!(
        ASK_VAULT_TOOL_NAMES,
        [
            "search_files",
            "file_versions",
            "snapshot_diff",
            "restore_preview"
        ]
    );
    for name in ASK_VAULT_TOOL_NAMES {
        assert!(is_ask_vault_tool(name));
    }
    assert!(!is_ask_vault_tool("find_snapshots"));
    assert!(!is_ask_vault_tool("delete_everything"));
}

#[test]
#[allow(clippy::too_many_lines)]
fn search_files_is_bounded_deterministic_metadata_only_and_honors_policy() {
    let (_work, vault_dir, _src) = setup("search");
    let mut vault = Vault::open(&vault_dir).expect("open");
    let first = execute_ask_vault_tool(&mut vault, "search_files", r#"{"query":"plan"}"#)
        .expect("search_files");
    let second = execute_ask_vault_tool(&mut vault, "search_files", r#"{"query":"plan"}"#)
        .expect("search_files again");
    assert_eq!(first, second, "search results are deterministic");

    let value = parse(&first);
    assert_eq!(value["query"], "plan");
    let rows = value["rows"].as_array().expect("rows");
    assert!(!rows.is_empty(), "plan history should be found");
    assert!(value["total_hits"].as_u64().unwrap_or(0) >= rows.len() as u64);
    assert_eq!(value["returned"].as_u64(), Some(rows.len() as u64));
    let plan_rows: Vec<&serde_json::Value> = rows
        .iter()
        .filter(|row| row["path"] == "docs/plan.txt")
        .collect();
    let sizes: Vec<u64> = plan_rows
        .iter()
        .map(|row| row["size"].as_u64().expect("size"))
        .collect();
    assert_eq!(sizes, vec![5, 20, 26]);
    let latest = plan_rows[2];
    assert_eq!(latest["name"], "plan.txt");
    assert_eq!(latest["kind"], "file");
    assert_eq!(latest["change"], "changed");
    assert_eq!(latest["previous_size"], 20);
    assert_eq!(latest["delta_bytes"], 6);
    assert_eq!(plan_rows[0]["change"], "added");
    assert!(
        latest.get("snippet").is_none(),
        "no file content ever returned"
    );
    assert!(
        latest.get("classification").is_none(),
        "no classification metadata leak by default"
    );
    for row in rows {
        assert!(row.get("snippet").is_none());
    }

    // Extension and kind filters.
    let txt = parse(
        &execute_ask_vault_tool(
            &mut vault,
            "search_files",
            r#"{"query":"*","extension":"txt","kind":"file"}"#,
        )
        .expect("extension search"),
    );
    for row in txt["rows"].as_array().expect("rows") {
        assert_eq!(row["kind"], "file");
        assert!(row["path"].as_str().is_some_and(|path| {
            std::path::Path::new(path)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("txt"))
        }));
    }

    // Limit is enforced and reported as truncation.
    let limited = parse(
        &execute_ask_vault_tool(&mut vault, "search_files", r#"{"query":"*","limit":1}"#)
            .expect("limited search"),
    );
    assert_eq!(limited["rows"].as_array().expect("rows").len(), 1);
    assert_eq!(limited["returned"], 1);
    assert!(limited["truncated"].as_bool().unwrap_or(false));

    // Configured exclusions and size bounds are honored like the MCP server.
    let policy = AskVaultToolPolicy {
        exclude: vec!["docs/plan.txt".to_string()],
        min_size: None,
        max_size: None,
    };
    let excluded = parse(
        &execute_ask_vault_tool_with_policy(
            &mut vault,
            "search_files",
            r#"{"query":"plan"}"#,
            &policy,
        )
        .expect("excluded search"),
    );
    assert!(
        excluded["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .all(|row| row["path"] != "docs/plan.txt"),
        "excluded path must not appear: {excluded}"
    );
    let too_small = parse(
        &execute_ask_vault_tool_with_policy(
            &mut vault,
            "search_files",
            r#"{"query":"*","min_bytes":5000000}"#,
            &AskVaultToolPolicy {
                min_size: None,
                max_size: None,
                ..AskVaultToolPolicy::default()
            },
        )
        .expect("size search"),
    );
    assert_eq!(too_small["rows"].as_array().expect("rows").len(), 0);

    // Strict validation and deterministic errors.
    for (args, needle) in [
        (r#"{"query":""}"#, "query must not be empty"),
        (
            r#"{"query":"x","limit":0}"#,
            "limit must be between 1 and 25",
        ),
        (
            r#"{"query":"x","limit":26}"#,
            "limit must be between 1 and 25",
        ),
        (r#"{"query":"x","kind":"symlink"}"#, "kind must be"),
        (r#"{"query":"x","bogus":true}"#, "invalid arguments"),
        (r#"{"query":"x","from_seq":"one"}"#, "invalid arguments"),
        (
            r#"{"query":"x","classification":[""]}"#,
            "classification must not be empty",
        ),
    ] {
        let error = execute_ask_vault_tool(&mut vault, "search_files", args)
            .expect_err("invalid arguments rejected");
        assert!(error.contains(needle), "{args}: {error}");
    }
}

#[test]
fn file_versions_returns_latest_bounded_runs_and_unknown_path_errors() {
    let (_work, vault_dir, _src) = setup("versions");
    let mut vault = Vault::open(&vault_dir).expect("open");
    let first = execute_ask_vault_tool(&mut vault, "file_versions", r#"{"path":"docs/plan.txt"}"#)
        .expect("file_versions");
    let second = execute_ask_vault_tool(&mut vault, "file_versions", r#"{"path":"docs/plan.txt"}"#)
        .expect("file_versions again");
    assert_eq!(first, second, "version history is deterministic");

    let value = parse(&first);
    assert_eq!(value["path"], "docs/plan.txt");
    assert_eq!(value["total_versions"], 3);
    assert_eq!(value["returned"], 3);
    assert_eq!(value["truncated"], false);
    let versions = value["versions"].as_array().expect("versions");
    assert_eq!(versions.len(), 3);
    assert_eq!(versions[0]["first_seq"], 1);
    assert_eq!(versions[0]["change"], "added");
    assert_eq!(versions[0]["size"], 5);
    assert_eq!(versions[1]["first_seq"], 2);
    assert_eq!(versions[1]["change"], "changed");
    assert_eq!(versions[1]["size"], 20);
    assert_eq!(versions[2]["first_seq"], 3);
    assert_eq!(versions[2]["change"], "changed");
    assert_eq!(versions[2]["size"], 26);
    assert!(versions[0].get("snippet").is_none());
    assert!(versions.iter().all(|version| version["kind"] == "file"));

    // Bounded: the most recent `limit` runs are returned, oldest first.
    let limited = parse(
        &execute_ask_vault_tool(
            &mut vault,
            "file_versions",
            r#"{"path":"docs/plan.txt","limit":2}"#,
        )
        .expect("limited versions"),
    );
    assert_eq!(limited["total_versions"], 3);
    assert_eq!(limited["returned"], 2);
    assert!(limited["truncated"].as_bool().unwrap_or(false));
    let rows = limited["versions"].as_array().expect("versions");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["first_seq"], 2);
    assert_eq!(rows[1]["first_seq"], 3);

    // Tag filter restricts the scanned snapshots.
    let tagged = parse(
        &execute_ask_vault_tool(
            &mut vault,
            "file_versions",
            r#"{"path":"docs/plan.txt","tag":"v1"}"#,
        )
        .expect("tagged versions"),
    );
    assert_eq!(tagged["total_versions"], 1);
    assert_eq!(tagged["versions"][0]["first_seq"], 1);

    for (args, needle) in [
        (r#"{"path":"docs/missing.txt"}"#, "not found"),
        (r#"{"path":""}"#, "path must not be empty"),
        (
            r#"{"path":"docs/plan.txt","limit":0}"#,
            "limit must be between 1 and 25",
        ),
        (
            r#"{"path":"docs/plan.txt","limit":26}"#,
            "limit must be between 1 and 25",
        ),
        (r#"{"path":"docs/plan.txt","extra":1}"#, "invalid arguments"),
        (
            r#"{"path":"docs/plan.txt","source":""}"#,
            "source must not be empty",
        ),
    ] {
        let error = execute_ask_vault_tool(&mut vault, "file_versions", args)
            .expect_err("deterministic error");
        assert!(error.contains(needle), "{args}: {error}");
    }
}

#[test]
fn snapshot_diff_reports_bounded_changes_and_unknown_snapshots() {
    let (_work, vault_dir, _src) = setup("diff");
    let mut vault = Vault::open(&vault_dir).expect("open");
    let first = execute_ask_vault_tool(&mut vault, "snapshot_diff", r#"{"from_seq":1,"to_seq":3}"#)
        .expect("snapshot_diff");
    let second =
        execute_ask_vault_tool(&mut vault, "snapshot_diff", r#"{"from_seq":1,"to_seq":3}"#)
            .expect("snapshot_diff again");
    assert_eq!(first, second, "diff is deterministic");

    let value = parse(&first);
    assert_eq!(value["from_seq"], 1);
    assert_eq!(value["to_seq"], 3);
    let entries = value["entries"].as_array().expect("entries");
    assert_eq!(value["total_entries"].as_u64(), Some(entries.len() as u64));
    assert_eq!(value["returned"], entries.len());
    assert_eq!(value["truncated"], false);
    let find = |path: &str| {
        entries
            .iter()
            .find(|entry| entry["path"] == path)
            .unwrap_or_else(|| panic!("missing diff entry for {path}: {value}"))
    };
    let plan = find("docs/plan.txt");
    assert_eq!(plan["change"], "changed");
    assert_eq!(plan["old_size"], 5);
    assert_eq!(plan["new_size"], 26);
    assert_eq!(plan["content_changed"], true);
    assert_eq!(plan["delta_bytes"], 21);
    let added = find("docs/new.txt");
    assert_eq!(added["change"], "added");
    assert_eq!(added["old_size"], serde_json::Value::Null);
    assert_eq!(added["new_size"], 12);
    let removed = find("notes/todo.txt");
    assert_eq!(removed["change"], "removed");
    assert_eq!(removed["old_size"], 9);
    assert_eq!(removed["new_size"], serde_json::Value::Null);
    assert!(value["added"].as_u64().unwrap_or(0) >= 1);
    assert!(value["removed"].as_u64().unwrap_or(0) >= 1);
    assert!(value["changed"].as_u64().unwrap_or(0) >= 1);

    // Subtree filter.
    let scoped = parse(
        &execute_ask_vault_tool(
            &mut vault,
            "snapshot_diff",
            r#"{"from_seq":1,"to_seq":3,"path":"docs"}"#,
        )
        .expect("scoped diff"),
    );
    assert!(scoped["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .all(|entry| entry["path"]
            .as_str()
            .is_some_and(|path| path.starts_with("docs/"))));
    assert_eq!(scoped["removed"], 0);

    // Bounded entries while summary counts cover the full diff.
    let limited = parse(
        &execute_ask_vault_tool(
            &mut vault,
            "snapshot_diff",
            r#"{"from_seq":1,"to_seq":3,"limit":1}"#,
        )
        .expect("limited diff"),
    );
    assert_eq!(limited["returned"], 1);
    assert_eq!(limited["entries"].as_array().expect("entries").len(), 1);
    assert!(limited["truncated"].as_bool().unwrap_or(false));
    assert_eq!(limited["total_entries"], value["total_entries"]);

    for (args, needle) in [
        (r#"{"from_seq":1,"to_seq":99}"#, "not found"),
        (
            r#"{"from_seq":1,"to_seq":1}"#,
            "must be different snapshots",
        ),
        (r#"{"from_seq":0,"to_seq":1}"#, "at least 1"),
        (r#"{"from_seq":1,"to_seq":3,"path":"nope"}"#, "not found"),
        (
            r#"{"from_seq":1,"to_seq":3,"path":""}"#,
            "path must not be empty",
        ),
        (
            r#"{"from_seq":1,"to_seq":3,"limit":26}"#,
            "limit must be between 1 and 25",
        ),
        (
            r#"{"from_seq":1,"to_seq":3,"bogus":1}"#,
            "invalid arguments",
        ),
    ] {
        let error = execute_ask_vault_tool(&mut vault, "snapshot_diff", args)
            .expect_err("deterministic error");
        assert!(error.contains(needle), "{args}: {error}");
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn restore_preview_is_read_only_and_reports_cost_and_command() {
    let (_work, vault_dir, _src) = setup("restore");
    let mut vault = Vault::open(&vault_dir).expect("open");
    let before_tree = collect_tree(&vault_dir);
    let before_snapshots: Vec<(u64, String)> = vault
        .snapshots()
        .iter()
        .map(|entry| (entry.seq, entry.root.clone()))
        .collect();

    let first = execute_ask_vault_tool(&mut vault, "restore_preview", r#"{"seq":3}"#)
        .expect("restore preview");
    let second = execute_ask_vault_tool(&mut vault, "restore_preview", r#"{"seq":3}"#)
        .expect("restore preview again");
    assert_eq!(first, second, "restore preview is deterministic");

    let value = parse(&first);
    assert_eq!(value["executed"], false);
    assert_eq!(value["snapshot"], 3);
    assert!(value.get("path").is_none(), "root preview omits path");
    let slabs = value["slabs"].as_u64().expect("slabs");
    let drops = value["drops"].as_u64().expect("drops");
    assert!(slabs >= 1);
    assert!(drops >= 1);
    assert!(value["estimate"]["bytes"].as_u64().is_some());
    assert!(value["estimate"]["lines"].is_array());
    let command = value["planned_command"].as_str().expect("planned command");
    assert!(command.starts_with("limnium --vault \""), "{command}");
    assert!(command.contains(" restore 3 --to <DEST>"), "{command}");
    assert!(value["note"]
        .as_str()
        .is_some_and(|note| note.contains("nothing was retrieved")));

    let scoped = parse(
        &execute_ask_vault_tool(
            &mut vault,
            "restore_preview",
            r#"{"seq":3,"path":"docs/plan.txt"}"#,
        )
        .expect("scoped restore preview"),
    );
    assert_eq!(scoped["executed"], false);
    assert_eq!(scoped["path"], "docs/plan.txt");
    assert!(scoped["drops"].as_u64().expect("drops") <= drops);
    assert!(scoped["slabs"].as_u64().expect("slabs") <= slabs);
    let scoped_command = scoped["planned_command"].as_str().expect("command");
    assert!(
        scoped_command.contains(" --path \"docs/plan.txt\" --to <DEST>"),
        "{scoped_command}"
    );
    let blob = parse(
        &execute_ask_vault_tool(
            &mut vault,
            "restore_preview",
            r#"{"seq":3,"path":"media/blob.bin"}"#,
        )
        .expect("blob restore preview"),
    );
    assert_eq!(blob["executed"], false);
    assert!(blob["slabs"].as_u64().expect("slabs") >= 1);
    assert!(blob["drops"].as_u64().expect("drops") >= 1);
    assert!(blob["estimate"]["bytes"].as_u64().unwrap_or(0) > 0);
    assert!(blob["planned_command"]
        .as_str()
        .is_some_and(|command| command.contains(" --path \"media/blob.bin\" --to <DEST>")));
    // Leading slashes and `./` normalize to the same snapshot path.
    let normalized = parse(
        &execute_ask_vault_tool(
            &mut vault,
            "restore_preview",
            r#"{"seq":3,"path":"/docs/plan.txt"}"#,
        )
        .expect("normalized restore preview"),
    );
    assert_eq!(normalized["path"], "docs/plan.txt");
    assert_eq!(normalized["drops"], scoped["drops"]);

    for (args, needle) in [
        (r#"{"seq":99}"#, "not found"),
        (r#"{"seq":3,"path":"docs/missing.txt"}"#, "not found"),
        (r#"{"seq":0}"#, "at least 1"),
        (r#"{"seq":3,"path":"/"}"#, "path must not be empty"),
        (r#"{"seq":3,"path":""}"#, "path must not be empty"),
        (r#"{"seq":3,"extra":true}"#, "invalid arguments"),
        (r#"{"seq":3,"path":42}"#, "invalid arguments"),
    ] {
        let error = execute_ask_vault_tool(&mut vault, "restore_preview", args)
            .expect_err("deterministic error");
        assert!(error.contains(needle), "{args}: {error}");
    }

    // Unknown tool names never execute anything.
    let error = execute_ask_vault_tool(&mut vault, "delete_everything", "{}")
        .expect_err("unknown vault tool");
    assert!(error.contains("unknown vault tool"), "{error}");

    // No vault mutation: the catalog and every vault file are unchanged.
    let after_snapshots: Vec<(u64, String)> = vault
        .snapshots()
        .iter()
        .map(|entry| (entry.seq, entry.root.clone()))
        .collect();
    assert_eq!(before_snapshots, after_snapshots);
    assert_eq!(before_tree, collect_tree(&vault_dir));
}
