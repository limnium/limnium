//! `limnium dsr` (#295): search/export/delete across snapshots with a
//! hash-chained DSR ledger, metadata-only vs content export, cost/impact
//! preview, legal-hold refusal with decision report, audited override,
//! and refusal on non-per-drop-key vaults.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("limnium-dsr-cli-{}-{name}-{n}", std::process::id()));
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

fn run_raw(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn run(args: &[&str], vault: &Path) -> Output {
    let out = run_raw(args, vault);
    assert!(
        out.status.success(),
        "`limnium {}` failed ({}): {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn json(args: &[&str], vault: &Path) -> serde_json::Value {
    let out = run(args, vault);
    serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
        panic!(
            "`limnium {}` did not print JSON ({error}): {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn fail(args: &[&str], vault: &Path) -> String {
    let out = run_raw(args, vault);
    assert!(
        !out.status.success(),
        "`limnium {}` unexpectedly succeeded",
        args.join(" ")
    );
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn per_drop_vault(work: &Path, vault: &Path, src: &Path) -> PathBuf {
    let identity = work.join("id.json");
    let generated = json(
        &[
            "key",
            "generate",
            "--out",
            identity.to_str().unwrap(),
            "--json",
        ],
        vault,
    );
    let public = generated["public_key"].as_str().expect("public").to_owned();
    std::fs::create_dir_all(src.join("alice")).expect("src");
    std::fs::write(src.join("alice-secret.bin"), noise(41, 60_000)).expect("secret");
    std::fs::write(src.join("alice-notes.txt"), "subject alice notes\n").expect("notes");
    std::fs::write(src.join("bob-secret.bin"), noise(97, 70_000)).expect("bob");
    std::fs::write(src.join("alice/report.txt"), "report for alice\n").expect("report");
    let init = json(
        &["init", "--recipient", &public, "--per-drop-keys", "--json"],
        vault,
    );
    assert_eq!(init["per_drop_keys"], true, "{init}");
    let id_arg = identity.to_str().expect("utf8");
    json(
        &[
            "--identity",
            id_arg,
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "one",
            "--json",
        ],
        vault,
    );
    identity
}

#[test]
#[allow(clippy::too_many_lines)]
fn dsr_search_exports_and_delete_with_hold_refusal_and_override() {
    let work = workdir("full");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    let identity = per_drop_vault(&work, &vault, &src);
    let id_arg = identity.to_str().expect("utf8");

    // Search is recorded in the DSR ledger.
    let search = json(
        &["--identity", id_arg, "dsr", "search", "alice", "--json"],
        &vault,
    );
    assert_eq!(search["version"].as_u64(), Some(1), "{search}");
    assert_eq!(search["audit"]["action"].as_str(), Some("search"));
    assert_eq!(search["audit"]["hash"].as_str().map(str::len), Some(64));
    let hits = search["report"]["hits"].as_array().expect("hits");
    let hit_paths: Vec<String> = hits
        .iter()
        .filter_map(|hit| hit["path"].as_str().map(str::to_string))
        .collect();
    for expected in ["alice-secret.bin", "alice-notes.txt", "alice/report.txt"] {
        assert!(
            hit_paths.iter().any(|path| path == expected),
            "missing {expected} in {hit_paths:?}"
        );
    }
    assert!(
        !hit_paths.iter().any(|path| path.contains("bob")),
        "{hit_paths:?}"
    );

    // Export dry-run: cost/impact preview, writes nothing, no ledger entry.
    let entries_before = json(&["--identity", id_arg, "dsr", "verify", "--json"], &vault)
        ["verification"]["entries"]
        .as_u64()
        .expect("entries");
    assert_eq!(entries_before, 1);
    let out_dir = work.join("export");
    let dry = json(
        &[
            "--identity",
            id_arg,
            "dsr",
            "export",
            "alice",
            "--dest",
            out_dir.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
        &vault,
    );
    assert_eq!(dry["dry_run"].as_bool(), Some(true), "{dry}");
    assert_eq!(dry["executed"].as_bool(), Some(false));
    assert_eq!(dry["files_planned"].as_u64(), Some(3), "{dry}");
    assert_eq!(dry["files_exported"].as_u64(), Some(0));
    assert_eq!(dry["provider_operations"].as_u64(), Some(0));
    assert_eq!(dry["projected_cost_usd"].as_f64(), Some(0.0));
    assert_eq!(dry["local_only"].as_bool(), Some(true));
    assert!(
        dry["logical_bytes"]
            .as_u64()
            .is_some_and(|bytes| bytes > 120_000),
        "{dry}"
    );
    assert!(!out_dir.exists(), "dry-run must not create the destination");
    let entries = json(&["--identity", id_arg, "dsr", "verify", "--json"], &vault)["verification"]
        ["entries"]
        .as_u64()
        .expect("entries");
    assert_eq!(
        entries, entries_before,
        "dry-run must not record a ledger entry"
    );

    // Destination inside the vault is refused.
    let err = fail(
        &[
            "--identity",
            id_arg,
            "dsr",
            "export",
            "alice",
            "--dest",
            vault.join("export-inside").to_str().unwrap(),
            "--json",
        ],
        &vault,
    );
    assert!(err.contains("outside the vault"), "{err}");

    // Content export writes the matched files and the manifest.
    let exported = json(
        &[
            "--identity",
            id_arg,
            "dsr",
            "export",
            "alice",
            "--dest",
            out_dir.to_str().unwrap(),
            "--json",
        ],
        &vault,
    );
    assert_eq!(exported["executed"].as_bool(), Some(true), "{exported}");
    assert_eq!(exported["dry_run"].as_bool(), Some(false));
    assert_eq!(exported["files_exported"].as_u64(), Some(3), "{exported}");
    assert!(exported["bytes_exported"]
        .as_u64()
        .is_some_and(|bytes| bytes > 120_000));
    assert!(exported["ledger_entry_hash"]
        .as_str()
        .is_some_and(|h| h.len() == 64));
    assert_eq!(
        std::fs::read(out_dir.join("alice-notes.txt")).expect("notes"),
        b"subject alice notes\n"
    );
    assert_eq!(
        std::fs::read(out_dir.join("alice/report.txt")).expect("report"),
        b"report for alice\n"
    );
    assert_eq!(
        std::fs::read(out_dir.join("alice-secret.bin")).expect("secret"),
        noise(41, 60_000)
    );
    assert!(out_dir.join("dsr-export-manifest.json").is_file());
    assert!(!out_dir.join("bob-secret.bin").exists());

    // Metadata-only export writes no file contents, only the manifest.
    let meta_dir = work.join("export-meta");
    let meta = json(
        &[
            "--identity",
            id_arg,
            "dsr",
            "export",
            "alice",
            "--dest",
            meta_dir.to_str().unwrap(),
            "--metadata-only",
            "--json",
        ],
        &vault,
    );
    assert_eq!(meta["metadata_only"].as_bool(), Some(true), "{meta}");
    assert_eq!(meta["files_exported"].as_u64(), Some(3));
    assert_eq!(meta["bytes_exported"].as_u64(), Some(0));
    assert!(meta_dir.join("dsr-export-manifest.json").is_file());
    assert!(!meta_dir.join("alice-notes.txt").exists());
    let manifest: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(meta_dir.join("dsr-export-manifest.json")).expect("manifest"),
    )
    .expect("manifest json");
    assert_eq!(manifest["metadata_only"].as_bool(), Some(true));
    let items = manifest["items"].as_array().expect("items");
    assert_eq!(items.len(), 3);
    for item in items {
        assert!(
            item.get("snippet").is_none(),
            "metadata-only must not leak content: {item}"
        );
    }

    // Delete plan (read-only): no ledger entry, no erasure.
    let entries_before_plan = json(&["--identity", id_arg, "dsr", "verify", "--json"], &vault)
        ["verification"]["entries"]
        .as_u64()
        .expect("entries");
    let plan = json(
        &["--identity", id_arg, "dsr", "delete", "alice", "--json"],
        &vault,
    );
    assert_eq!(plan["dry_run"].as_bool(), Some(true), "{plan}");
    assert_eq!(plan["executed"].as_bool(), Some(false));
    let plan_doc = &plan["plan"];
    let plan_id = plan_doc["plan_id"].as_str().expect("plan_id").to_owned();
    assert_eq!(plan_id.len(), 64);
    assert_eq!(plan_doc["per_drop_key_vault"].as_bool(), Some(true));
    assert_eq!(plan_doc["held_snapshots"], serde_json::json!([]));
    assert_eq!(plan_doc["legal_hold_blocked"].as_bool(), Some(false));
    assert_eq!(plan_doc["hold_override_available"].as_bool(), Some(false));
    assert!(
        plan_doc["drops"]
            .as_array()
            .is_some_and(|drops| !drops.is_empty()),
        "{plan}"
    );
    assert_eq!(plan_doc["provider_operations"].as_u64(), Some(0));
    assert_eq!(plan_doc["slab_bytes_freed"].as_u64(), Some(0));
    assert_eq!(plan_doc["local_only"].as_bool(), Some(true));
    let entries = json(&["--identity", id_arg, "dsr", "verify", "--json"], &vault)["verification"]
        ["entries"]
        .as_u64()
        .expect("entries");
    assert_eq!(entries, entries_before_plan, "plan must be read-only");

    // Legal hold blocks the plan; confirmation without override is refused
    // with a decision report and a delete-refused ledger entry.
    json(&["hold", "add", "1", "--json"], &vault);
    let held_plan = json(
        &["--identity", id_arg, "dsr", "delete", "alice", "--json"],
        &vault,
    );
    let held_doc = &held_plan["plan"];
    assert_eq!(
        held_doc["legal_hold_blocked"].as_bool(),
        Some(true),
        "{held_plan}"
    );
    assert_eq!(held_doc["held_snapshots"], serde_json::json!([1]));
    assert_eq!(held_doc["hold_override_available"].as_bool(), Some(true));
    assert!(
        held_doc["blocked_reasons"]
            .as_array()
            .is_some_and(|reasons| reasons
                .iter()
                .any(|reason| reason.as_str().is_some_and(|r| r.contains("legal hold")))),
        "{held_plan}"
    );
    let held_plan_id = held_doc["plan_id"].as_str().expect("plan_id").to_owned();
    assert_ne!(held_plan_id, plan_id, "hold must change the plan id");

    // Mismatched confirmation is an error.
    let mismatch = fail(
        &[
            "--identity",
            id_arg,
            "dsr",
            "delete",
            "alice",
            "--confirm",
            "deadbeef",
            "--json",
        ],
        &vault,
    );
    assert!(mismatch.contains("expected --confirm"), "{mismatch}");

    let refused = json(
        &[
            "--identity",
            id_arg,
            "dsr",
            "delete",
            "alice",
            "--confirm",
            &held_plan_id,
            "--json",
        ],
        &vault,
    );
    assert_eq!(refused["refused"].as_bool(), Some(true), "{refused}");
    assert_eq!(refused["executed"].as_bool(), Some(false));
    assert!(
        refused["refused_reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("legal hold")),
        "{refused}"
    );
    assert!(
        refused["decision_report"]
            .as_array()
            .is_some_and(|lines| lines
                .iter()
                .any(|line| line.as_str().is_some_and(|l| l.contains("REFUSED")))),
        "{refused}"
    );
    assert!(refused["erase"].is_null());
    assert!(refused["ledger_entry_hash"]
        .as_str()
        .is_some_and(|h| h.len() == 64));
    // Data is still readable: nothing was erased.
    let cat = run_raw(
        &["--identity", id_arg, "cat", "1", "alice-secret.bin"],
        &vault,
    );
    assert!(cat.status.success(), "held file must remain readable");
    assert_eq!(cat.stdout.len(), 60_000);
    let summary =
        json(&["--identity", id_arg, "dsr", "verify", "--json"], &vault)["summary"].clone();
    assert_eq!(summary["refused"].as_u64(), Some(1), "{summary}");

    // Override requires a justification.
    let no_justification = fail(
        &[
            "--identity",
            id_arg,
            "dsr",
            "delete",
            "alice",
            "--confirm",
            &held_plan_id,
            "--override-legal-hold",
            "--json",
        ],
        &vault,
    );
    assert!(
        no_justification.contains("--justification"),
        "{no_justification}"
    );

    // Audited override executes cryptographic erasure and records the
    // justification; the legal hold itself remains in place.
    let overridden = json(
        &[
            "--identity",
            id_arg,
            "dsr",
            "delete",
            "alice",
            "--confirm",
            &held_plan_id,
            "--override-legal-hold",
            "--justification",
            "court order 2026-123",
            "--json",
        ],
        &vault,
    );
    assert_eq!(overridden["executed"].as_bool(), Some(true), "{overridden}");
    assert_eq!(overridden["override_used"].as_bool(), Some(true));
    assert_eq!(
        overridden["override_reason"].as_str(),
        Some("court order 2026-123")
    );
    assert_eq!(overridden["refused"].as_bool(), Some(false));
    assert!(
        overridden["erase"]["result"]["erased"]
            .as_array()
            .is_some_and(|erased| !erased.is_empty()),
        "{overridden}"
    );
    assert!(
        overridden["decision_report"]
            .as_array()
            .is_some_and(|lines| lines
                .iter()
                .any(|line| line.as_str().is_some_and(|l| l.contains("EXECUTED")))),
        "{overridden}"
    );
    // The erased drop's file can no longer be decrypted; unrelated data stays.
    let cat_erased = run_raw(
        &["--identity", id_arg, "cat", "1", "alice-secret.bin"],
        &vault,
    );
    assert!(
        !cat_erased.status.success(),
        "erased file must no longer decrypt"
    );
    let cat_bob = run_raw(
        &["--identity", id_arg, "cat", "1", "bob-secret.bin"],
        &vault,
    );
    assert!(
        cat_bob.status.success(),
        "unrelated file must stay readable"
    );
    assert_eq!(cat_bob.stdout, noise(97, 70_000));

    let erasure = json(&["verify-erasure", "--json"], &vault);
    assert_eq!(erasure["clean"].as_bool(), Some(true), "{erasure}");

    // Ledger reflects search, export, delete-refused, and delete.
    let summary =
        json(&["--identity", id_arg, "dsr", "verify", "--json"], &vault)["summary"].clone();
    assert_eq!(summary["searches"].as_u64(), Some(1), "{summary}");
    assert_eq!(summary["exports"].as_u64(), Some(2));
    assert_eq!(summary["refused"].as_u64(), Some(1));
    assert_eq!(summary["deletes"].as_u64(), Some(1));
    assert_eq!(summary["valid"].as_bool(), Some(true));

    // Tampering the DSR ledger is detected.
    let ledger_path = vault.join("dsr-ledger.jsonl");
    let text = std::fs::read_to_string(&ledger_path).expect("ledger");
    let tampered = text.replacen("\"action\":\"search\"", "\"action\":\"export\"", 1);
    assert_ne!(text, tampered);
    std::fs::write(&ledger_path, tampered).expect("tamper");
    let verified = json(&["--identity", id_arg, "dsr", "verify", "--json"], &vault);
    assert_eq!(
        verified["verification"]["valid"].as_bool(),
        Some(false),
        "{verified}"
    );
    assert!(
        verified["verification"]["errors"]
            .as_array()
            .is_some_and(|errors| !errors.is_empty()),
        "{verified}"
    );
}

#[test]
fn dsr_delete_refuses_non_per_drop_key_vault_with_report() {
    let work = workdir("plain");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("alice-secret.bin"), noise(41, 60_000)).expect("secret");
    std::fs::write(src.join("bob-secret.bin"), noise(97, 60_000)).expect("bob");
    run(&["init", "--json"], &vault);
    json(
        &["backup", src.to_str().unwrap(), "--tag", "one", "--json"],
        &vault,
    );

    let plan = json(&["dsr", "delete", "alice", "--json"], &vault);
    let plan_doc = &plan["plan"];
    let plan_id = plan_doc["plan_id"].as_str().expect("plan_id").to_owned();
    assert_eq!(
        plan_doc["per_drop_key_vault"].as_bool(),
        Some(false),
        "{plan}"
    );
    assert_eq!(plan_doc["hold_override_available"].as_bool(), Some(false));
    assert!(
        plan_doc["blocked_reasons"]
            .as_array()
            .is_some_and(|reasons| reasons
                .iter()
                .any(|reason| reason.as_str().is_some_and(|r| r.contains("per-drop key")))),
        "{plan}"
    );

    let refused = json(
        &["dsr", "delete", "alice", "--confirm", &plan_id, "--json"],
        &vault,
    );
    assert_eq!(refused["refused"].as_bool(), Some(true), "{refused}");
    assert_eq!(refused["executed"].as_bool(), Some(false));
    assert!(
        refused["refused_reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("per-drop-key")),
        "{refused}"
    );
    assert!(
        refused["decision_report"]
            .as_array()
            .is_some_and(|lines| !lines.is_empty()),
        "{refused}"
    );
    // Nothing was deleted: the file is still readable.
    let cat = run_raw(&["cat", "1", "alice-secret.bin"], &vault);
    assert!(cat.status.success());
    assert_eq!(cat.stdout, noise(41, 60_000));

    // The override flag cannot bypass a non-per-drop-key refusal.
    let err = fail(
        &[
            "dsr",
            "delete",
            "alice",
            "--confirm",
            &plan_id,
            "--override-legal-hold",
            "--justification",
            "not applicable",
            "--json",
        ],
        &vault,
    );
    assert!(
        err.contains("--override-legal-hold is only valid") || err.contains("cannot be overridden"),
        "{err}"
    );

    let summary = json(&["dsr", "verify", "--json"], &vault)["summary"].clone();
    assert_eq!(summary["refused"].as_u64(), Some(1), "{summary}");
    assert_eq!(summary["deletes"].as_u64(), Some(0));
    assert_eq!(summary["valid"].as_bool(), Some(true));
}
