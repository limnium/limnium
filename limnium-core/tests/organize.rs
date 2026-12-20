//! Organize inventory, plan validation, journaled apply/undo, and
//! mock-model plan tests. Every test uses its own unique temp dir and
//! only cleans up that directory.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::MockAi;
use limnium_core::ai::AiConfig;
use limnium_core::organize::{
    apply_organize_plan, build_organize_plan, inventory_directory, organize_journal_path,
    organize_plan_digest, plan_organize, undo_organize_plan, validate_move_set,
    verify_organize_plan, DirectoryInventory, OrganizeApplyOptions, OrganizeApplyStatus,
    OrganizeJournal, OrganizePlan, OrganizeUndoStatus, ORGANIZE_BACKUP_TAG,
    ORGANIZE_JOURNAL_SCHEMA, ORGANIZE_PLAN_SCHEMA,
};
use limnium_core::Vault;

struct Work {
    path: PathBuf,
}

impl Work {
    fn new(name: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "limnium-organize-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("workdir");
        Self { path }
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, bytes).expect("write");
}

fn canonical(root: &Path) -> PathBuf {
    fs::canonicalize(root).expect("canonicalize root")
}

fn inventory_of(root: &Path) -> DirectoryInventory {
    inventory_directory(root, 100).expect("inventory")
}

fn moves_json(moves: &[(&str, &str)]) -> serde_json::Value {
    serde_json::json!({
        "moves": moves
            .iter()
            .map(|(from, to)| serde_json::json!({
                "from": from,
                "to": to,
                "reason": "test move"
            }))
            .collect::<Vec<_>>()
    })
}

fn plan_for(root: &Path, moves: &[(&str, &str)]) -> OrganizePlan {
    let inventory = inventory_of(root);
    build_organize_plan(root, &inventory, &moves_json(moves)).expect("plan")
}

#[allow(clippy::needless_pass_by_value)]
fn plan_error(root: &Path, inventory: &DirectoryInventory, response: serde_json::Value) -> String {
    build_organize_plan(root, inventory, &response)
        .expect_err("response should be rejected")
        .to_string()
}

fn basic_root(work: &Work, name: &str) -> PathBuf {
    let root = work.join(name);
    write(&root.join("a.txt"), b"alpha");
    write(&root.join("b.txt"), b"beta");
    write(&root.join("notes/b.md"), b"beta notes");
    write(&root.join("docs/existing.txt"), b"existing");
    root
}

fn apply_options<'a>(
    journal_dir: &'a Path,
    confirm: Option<&'a str>,
    no_backup: bool,
) -> OrganizeApplyOptions<'a> {
    OrganizeApplyOptions {
        confirm,
        journal_dir,
        backup_tag: ORGANIZE_BACKUP_TAG,
        no_backup,
        plan_file: None,
    }
}

// ---------------------------------------------------------------------------
// Inventory
// ---------------------------------------------------------------------------

#[test]
fn inventory_is_sorted_bounded_metadata_only_and_skips_symlinks() {
    let work = Work::new("inventory");
    let root = work.join("root");
    write(&root.join("b.txt"), b"bbbb");
    write(&root.join("a/inner.md"), b"# hi");
    write(&root.join("a/deep/x.bin"), b"1234567890");
    #[cfg(unix)]
    {
        let outside = work.join("outside.txt");
        write(&outside, b"outside");
        std::os::unix::fs::symlink(&outside, root.join("link.out")).expect("symlink");
    }
    let inventory = inventory_directory(&root, 100).expect("inventory");
    let paths: Vec<&str> = inventory.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(
        paths,
        vec!["a/deep/x.bin", "a/inner.md", "b.txt"],
        "relative paths sorted deterministically"
    );
    assert!(!inventory.truncated, "all files fit");
    assert_eq!(inventory.root, canonical(&root).display().to_string());
    let sizes: Vec<u64> = inventory.files.iter().map(|f| f.size).collect();
    assert_eq!(sizes, vec![10, 4, 4]);
    assert_eq!(inventory.files[0].extension.as_deref(), Some("bin"));
    assert_eq!(inventory.files[1].extension.as_deref(), Some("md"));
    assert_eq!(inventory.files[2].extension.as_deref(), Some("txt"));
    if cfg!(unix) {
        assert_eq!(
            inventory.skipped_symlinks, 1,
            "symlink counted, not followed"
        );
    }
    // No file contents leak into the serialized inventory.
    let text = serde_json::to_string(&inventory).expect("serialize");
    assert!(!text.contains("# hi"), "contents not serialized");
    assert!(!text.contains("1234567890"), "contents not serialized");

    // Bounded: max_files caps entries and flags truncation deterministically.
    let bounded = inventory_directory(&root, 2).expect("bounded inventory");
    assert_eq!(bounded.files.len(), 2, "capped at max_files");
    assert!(bounded.truncated, "truncation flagged");
    let bounded_again = inventory_directory(&root, 2).expect("bounded again");
    assert_eq!(
        bounded.files, bounded_again.files,
        "bounded selection is deterministic"
    );
    assert!(
        bounded
            .files
            .iter()
            .all(|f| bounded_again.files.contains(f)),
        "same entries selected"
    );
    assert!(
        inventory_directory(&root, 0).is_err(),
        "zero max_files rejected"
    );
    assert!(
        inventory_directory(&root, 1_000_000).is_err(),
        "huge max_files rejected"
    );
}

#[test]
fn inventory_refuses_symlink_and_non_directory_roots() {
    let work = Work::new("inventory-root");
    let file = work.join("file.txt");
    write(&file, b"x");
    assert!(
        inventory_directory(&file, 10).is_err(),
        "file root rejected"
    );
    #[cfg(unix)]
    {
        let dir = work.join("dir");
        fs::create_dir_all(&dir).expect("mkdir");
        let link = work.join("link");
        std::os::unix::fs::symlink(&dir, &link).expect("symlink");
        let err = inventory_directory(&link, 10).expect_err("symlink root refused");
        assert!(err.to_string().contains("symlink"), "{err}");
    }
}

// ---------------------------------------------------------------------------
// Plan build and strict validation
// ---------------------------------------------------------------------------

#[test]
fn plan_build_is_strict_sorted_and_canonical() {
    let work = Work::new("plan-build");
    let root = basic_root(&work, "root");
    let inventory = inventory_of(&root);
    let response = moves_json(&[("b.txt", "archive/b.txt"), ("a.txt", "archive/a.txt")]);
    let plan = build_organize_plan(&root, &inventory, &response).expect("valid plan");
    assert_eq!(plan.schema, ORGANIZE_PLAN_SCHEMA);
    assert_eq!(plan.root, canonical(&root).display().to_string());
    let froms: Vec<&str> = plan.moves.iter().map(|m| m.from.as_str()).collect();
    assert_eq!(froms, vec!["a.txt", "b.txt"], "moves sorted by `from`");
    assert_eq!(plan.total_files, inventory.files.len());
    assert_eq!(plan.plan_id.len(), 16, "16-hex plan id");
    assert!(
        plan.plan_id.chars().all(|c| c.is_ascii_hexdigit()),
        "hex plan id"
    );
    assert_eq!(plan.plan_id, organize_plan_digest(&plan).expect("digest"));
    for item in &plan.moves {
        let expected = limnium_core::organize::file_sha256(&root.join(&item.from))
            .expect("source fingerprint");
        assert_eq!(
            item.source_sha256.as_deref(),
            Some(expected.as_str()),
            "source content fingerprint recorded at plan time for {}",
            item.from
        );
        assert_eq!(expected.len(), 64, "SHA-256 hex digest length");
    }

    // Deterministic plan id: identical response -> identical id.
    let again = build_organize_plan(&root, &inventory, &response).expect("again");
    assert_eq!(plan, again, "plan build is deterministic");
    // A different reason changes the canonical content and the plan id.
    let mut other_response = response.clone();
    other_response["moves"][0]["reason"] = serde_json::json!("a different reason");
    let other = build_organize_plan(&root, &inventory, &other_response).expect("other");
    assert_ne!(plan.plan_id, other.plan_id, "reason is part of the digest");
    // Changed root changes the plan id.
    let other_root = basic_root(&work, "root2");
    let other_root_plan = plan_for(
        &other_root,
        &[("b.txt", "archive/b.txt"), ("a.txt", "archive/a.txt")],
    );
    assert_ne!(
        plan.plan_id, other_root_plan.plan_id,
        "root is part of the digest"
    );

    // Verification accepts the untampered plan and returns the canonical root.
    assert_eq!(
        verify_organize_plan(&plan).expect("verify"),
        canonical(&root)
    );

    // Tampering with any digest-covered field is detected.
    let mut tampered = plan.clone();
    tampered.moves[0].to = "elsewhere/a.txt".to_string();
    let err = verify_organize_plan(&tampered).expect_err("tampered move");
    assert!(err.to_string().contains("integrity check failed"), "{err}");

    let mut tampered_id = plan.clone();
    tampered_id.plan_id = "0000000000000000".to_string();
    assert!(
        verify_organize_plan(&tampered_id).is_err(),
        "wrong plan id rejected"
    );

    // The recorded content fingerprint is part of the digest.
    let mut tampered_hash = plan.clone();
    tampered_hash.moves[0].source_sha256 = Some("0".repeat(64));
    let err = verify_organize_plan(&tampered_hash).expect_err("tampered fingerprint");
    assert!(err.to_string().contains("integrity check failed"), "{err}");

    let mut tampered_root = plan.clone();
    tampered_root.root = format!("{}x", plan.root);
    let err = verify_organize_plan(&tampered_root).expect_err("tampered root");
    assert!(err.to_string().contains("integrity check failed"), "{err}");

    let mut tampered_schema = plan.clone();
    tampered_schema.schema = 99;
    let err = verify_organize_plan(&tampered_schema).expect_err("tampered schema");
    assert!(err.to_string().contains("schema"), "{err}");
}

#[test]
fn plan_build_rejects_unsafe_invalid_and_ambiguous_moves() {
    let work = Work::new("plan-reject");
    let root = basic_root(&work, "root");
    let inventory = inventory_of(&root);
    let one = |from: &str, to: &str| serde_json::json!({"moves": [{"from": from, "to": to, "reason": "r"}]});

    // Malformed response shapes.
    assert!(plan_error(&root, &inventory, serde_json::json!([])).contains("JSON object"));
    assert!(
        plan_error(&root, &inventory, serde_json::json!({"moves": "no"})).contains("`moves` array")
    );
    assert!(plan_error(
        &root,
        &inventory,
        serde_json::json!({"moves": [], "extra": 1})
    )
    .contains("unexpected top-level key"));
    assert!(plan_error(
        &root,
        &inventory,
        serde_json::json!({"moves": [{"from": "a.txt", "to": "x/a.txt"}]})
    )
    .contains("missing `reason`"));
    assert!(plan_error(
        &root,
        &inventory,
        serde_json::json!({"moves": [{"from": "a.txt", "to": "x/a.txt", "reason": "r", "extra": 1}]})
    )
    .contains("unexpected key"));
    let mut empty_reason = one("a.txt", "x/a.txt");
    empty_reason["moves"][0]["reason"] = serde_json::json!("  ");
    assert!(plan_error(&root, &inventory, empty_reason).contains("must not be empty"));

    // Source must be an inventoried regular file; paths must be safe.
    assert!(plan_error(&root, &inventory, one("missing.txt", "x/a.txt"))
        .contains("not in the scanned inventory"));
    assert!(
        plan_error(&root, &inventory, one("/etc/passwd", "x/a.txt")).contains("must be relative")
    );
    assert!(
        plan_error(&root, &inventory, one("../escape.txt", "x/a.txt")).contains("unsafe relative")
    );
    assert!(plan_error(&root, &inventory, one("a.txt", "/abs/a.txt")).contains("must be relative"));
    assert!(
        plan_error(&root, &inventory, one("a.txt", "../escape/a.txt")).contains("unsafe relative")
    );
    assert!(plan_error(&root, &inventory, one("a.txt", "a\\b.txt")).contains("`/` separators"));
    assert!(plan_error(&root, &inventory, one("a.txt", "C:/x.txt")).contains("`:`"));
    assert!(plan_error(&root, &inventory, one("a.txt", "x\0/a.txt")).contains("NUL"));

    // Same / colliding / duplicate / existing destinations.
    assert!(plan_error(&root, &inventory, one("a.txt", "a.txt")).contains("identical"));
    assert!(
        plan_error(&root, &inventory, one("a.txt", "docs/existing.txt")).contains("already exists")
    );
    assert!(plan_error(
        &root,
        &inventory,
        moves_json(&[("a.txt", "new/a.txt"), ("b.txt", "a.txt")])
    )
    .contains("collides with a move source"));
    assert!(plan_error(
        &root,
        &inventory,
        moves_json(&[("a.txt", "same/x.txt"), ("b.txt", "same/x.txt")])
    )
    .contains("more than once"));
    assert!(plan_error(
        &root,
        &inventory,
        moves_json(&[("a.txt", "dup.txt"), ("a.txt", "other.txt")])
    )
    .contains("source `a.txt` more than once"));
    assert!(plan_error(
        &root,
        &inventory,
        moves_json(&[("a.txt", "same/a.txt"), ("b.txt", "same/a.txt/deep.txt")])
    )
    .contains("nested under another move destination"));

    // Static move validation is also usable directly.
    let statically_bad = vec![limnium_core::organize::OrganizeMove {
        from: "a.txt".to_string(),
        to: "a.txt".to_string(),
        reason: "r".to_string(),
        source_sha256: None,
    }];
    assert!(
        validate_move_set(&statically_bad).is_err(),
        "identical source/destination rejected"
    );
}

#[test]
fn plan_build_checks_on_disk_drift_and_symlink_ancestors() {
    let work = Work::new("plan-disk");
    let root = work.join("root");
    write(&root.join("a.txt"), b"alpha");
    write(&root.join("b.txt"), b"beta");
    write(&root.join("realdir/inner.txt"), b"inner");

    // Destination exists on disk but was excluded by the inventory cap.
    let truncated = inventory_directory(&root, 1).expect("truncated inventory");
    assert!(truncated.truncated, "inventory truncated");
    let err = plan_error(&root, &truncated, moves_json(&[("a.txt", "b.txt")]));
    assert!(err.contains("already exists"), "{err}");

    // Source vanished after the inventory pass.
    let inventory = inventory_of(&root);
    fs::remove_file(root.join("a.txt")).expect("remove source");
    let err = plan_error(&root, &inventory, moves_json(&[("a.txt", "new/a.txt")]));
    assert!(err.contains("missing"), "{err}");
    write(&root.join("a.txt"), b"alpha");

    // A symlink ancestor in a destination path is refused (would escape root).
    #[cfg(unix)]
    {
        let outside = work.join("outside");
        fs::create_dir_all(&outside).expect("outside");
        std::os::unix::fs::symlink(&outside, root.join("linkdir")).expect("symlink");
        let err = plan_error(&root, &inventory, moves_json(&[("a.txt", "linkdir/a.txt")]));
        assert!(err.contains("symlink"), "{err}");
        assert!(
            !outside.join("a.txt").exists(),
            "nothing written through the symlink"
        );
    }
}

// ---------------------------------------------------------------------------
// Apply + journal + undo
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines)]
fn apply_takes_backup_writes_journal_and_undo_roundtrips() {
    let work = Work::new("apply-undo");
    let vault_dir = work.join("vault");
    let root = work.join("root");
    write(&root.join("a.txt"), b"alpha");
    write(&root.join("notes/b.md"), b"beta notes");
    write(&root.join("keep.txt"), b"keep me");
    let plan = plan_for(
        &root,
        &[("a.txt", "docs/a.txt"), ("notes/b.md", "docs/notes/b.md")],
    );
    let journal_dir = vault_dir.clone();

    // Confirmation and vault checks happen before anything is touched.
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let err = apply_organize_plan(
        &plan,
        Some(&mut vault),
        &apply_options(&journal_dir, Some("0000000000000000"), false),
    )
    .expect_err("wrong confirm");
    assert!(
        err.to_string().contains("confirmation does not match"),
        "{err}"
    );
    let err = apply_organize_plan(
        &plan,
        Some(&mut vault),
        &apply_options(&journal_dir, None, false),
    )
    .expect_err("missing confirm");
    assert!(err.to_string().contains("without confirmation"), "{err}");
    let err = apply_organize_plan(
        &plan,
        None,
        &apply_options(&journal_dir, Some(&plan.plan_id), false),
    )
    .expect_err("no vault for backup");
    assert!(err.to_string().contains("vault"), "{err}");
    assert!(root.join("a.txt").exists(), "refusals move nothing");
    assert!(vault.snapshots().is_empty(), "refusals take no snapshot");

    let report = apply_organize_plan(
        &plan,
        Some(&mut vault),
        &apply_options(&journal_dir, Some(&plan.plan_id), false),
    )
    .expect("apply");
    assert_eq!(report.status, OrganizeApplyStatus::Applied);
    assert_eq!(report.plan_id, plan.plan_id);
    assert_eq!(report.applied.len(), 2, "two moves applied");
    let applied_froms: Vec<&str> = report.applied.iter().map(|m| m.from.as_str()).collect();
    assert_eq!(
        applied_froms,
        vec!["a.txt", "notes/b.md"],
        "deterministic apply order"
    );
    assert!(
        report.created_dirs.iter().any(|d| d == "docs"),
        "{:?}",
        report.created_dirs
    );
    assert!(
        report.created_dirs.iter().any(|d| d == "docs/notes"),
        "{:?}",
        report.created_dirs
    );
    assert_eq!(
        report.backup_seq,
        Some(1),
        "pre-organize backup snapshot recorded"
    );
    assert_eq!(report.backup_tag.as_deref(), Some("pre-organize"));
    assert!(report.error.is_none(), "no error on success");
    assert!(
        report.undo_command.contains("ai organize undo"),
        "{}",
        report.undo_command
    );
    let journal_path = organize_journal_path(&journal_dir, &plan.plan_id);
    assert_eq!(report.journal_path, journal_path.display().to_string());
    assert!(journal_path.is_file(), "journal written");
    let journal: OrganizeJournal =
        serde_json::from_str(&fs::read_to_string(&journal_path).expect("read journal"))
            .expect("journal json");
    assert_eq!(journal.schema, ORGANIZE_JOURNAL_SCHEMA);
    assert_eq!(journal.plan_id, plan.plan_id);
    assert_eq!(journal.status, "completed");
    assert_eq!(journal.applied.len(), 2);
    assert_eq!(journal.backup_seq, Some(1));
    assert_eq!(journal.planned_moves, plan.moves);
    assert!(journal.created_dirs.iter().any(|d| d == "docs/notes"));

    // Files moved by rename; contents intact; untouched file stays.
    assert!(!root.join("a.txt").exists(), "source moved away");
    assert!(
        !root.join("notes/b.md").exists(),
        "second source moved away"
    );
    assert_eq!(
        fs::read(root.join("docs/a.txt")).expect("moved a"),
        b"alpha"
    );
    assert_eq!(
        fs::read(root.join("docs/notes/b.md")).expect("moved b"),
        b"beta notes"
    );
    assert_eq!(fs::read(root.join("keep.txt")).expect("keep"), b"keep me");
    assert!(
        root.join("notes").is_dir(),
        "existing source directory preserved"
    );

    // The vault backup snapshot covers the original tree.
    let snapshots = vault.snapshots().to_vec();
    assert_eq!(snapshots.len(), 1, "one backup snapshot");
    assert_eq!(snapshots[0].seq, 1);
    assert_eq!(snapshots[0].tag, "pre-organize");
    assert_eq!(snapshots[0].source, canonical(&root).display().to_string());

    // Re-applying while a completed journal exists is refused.
    let err = apply_organize_plan(
        &plan,
        Some(&mut vault),
        &apply_options(&journal_dir, Some(&plan.plan_id), false),
    )
    .expect_err("journal already exists");
    assert!(err.to_string().contains("journal already exists"), "{err}");
    drop(vault);

    // Undo reverses moves in reverse order and removes created empty dirs.
    let undo = undo_organize_plan(&plan, &journal_dir).expect("undo");
    assert_eq!(undo.status, OrganizeUndoStatus::Undone);
    assert_eq!(undo.reversed.len(), 2, "both moves reversed");
    assert_eq!(
        undo.reversed[0].from, "notes/b.md",
        "reverse application order"
    );
    assert_eq!(undo.reversed[1].from, "a.txt");
    assert!(undo.error.is_none());
    assert!(
        undo.removed_dirs.iter().any(|d| d == "docs/notes"),
        "{:?}",
        undo.removed_dirs
    );
    assert!(
        undo.removed_dirs.iter().any(|d| d == "docs"),
        "{:?}",
        undo.removed_dirs
    );
    assert!(!root.join("docs").exists(), "created directories removed");
    assert_eq!(fs::read(root.join("a.txt")).expect("restored a"), b"alpha");
    assert_eq!(
        fs::read(root.join("notes/b.md")).expect("restored b"),
        b"beta notes"
    );
    assert!(
        root.join("notes").is_dir(),
        "pre-existing directory not removed"
    );
    let journal: OrganizeJournal =
        serde_json::from_str(&fs::read_to_string(&journal_path).expect("read journal"))
            .expect("journal json");
    assert_eq!(journal.status, "undone");
    assert!(journal.applied.is_empty(), "no applied moves remain");
    assert!(journal.created_dirs.is_empty(), "no created dirs remain");

    // Undo is idempotent once undone.
    let again = undo_organize_plan(&plan, &journal_dir).expect("undo again");
    assert_eq!(again.status, OrganizeUndoStatus::Undone);
    assert!(again.reversed.is_empty(), "nothing left to reverse");
    assert!(
        again
            .notes
            .iter()
            .any(|note| note.contains("already marked undone")),
        "{:?}",
        again.notes
    );

    // Re-apply after an undo is allowed (fresh journal) and takes a new backup.
    let mut vault = Vault::open(&vault_dir).expect("reopen vault");
    let reapplied = apply_organize_plan(
        &plan,
        Some(&mut vault),
        &apply_options(&journal_dir, Some(&plan.plan_id), false),
    )
    .expect("re-apply");
    assert_eq!(reapplied.status, OrganizeApplyStatus::Applied);
    assert_eq!(reapplied.backup_seq, Some(2), "fresh backup snapshot");
    assert!(root.join("docs/a.txt").exists(), "files moved again");
    let undo2 = undo_organize_plan(&plan, &journal_dir).expect("undo2");
    assert_eq!(undo2.status, OrganizeUndoStatus::Undone);
    assert_eq!(
        fs::read(root.join("a.txt")).expect("restored again"),
        b"alpha"
    );
}

#[test]
fn apply_without_backup_warns_and_undo_uses_only_the_journal() {
    let work = Work::new("no-backup");
    let root = work.join("root");
    write(&root.join("a.txt"), b"alpha");
    let plan = plan_for(&root, &[("a.txt", "moved/a.txt")]);
    let journal_dir = work.join("vault").join("nested");
    let report = apply_organize_plan(
        &plan,
        None,
        &apply_options(&journal_dir, Some(&plan.plan_id), true),
    )
    .expect("no-backup apply");
    assert_eq!(report.status, OrganizeApplyStatus::Applied);
    assert!(report.backup_seq.is_none(), "no backup snapshot");
    assert!(report.backup_tag.is_none(), "no backup tag");
    assert!(
        report.notes.iter().any(|note| note.contains("--no-backup")),
        "warning recorded: {:?}",
        report.notes
    );
    assert!(root.join("moved/a.txt").exists(), "file moved");
    assert!(
        organize_journal_path(&journal_dir, &plan.plan_id).is_file(),
        "journal written"
    );

    let undo = undo_organize_plan(&plan, &journal_dir).expect("undo");
    assert_eq!(undo.status, OrganizeUndoStatus::Undone);
    assert_eq!(undo.reversed.len(), 1);
    assert!(root.join("a.txt").is_file(), "file restored from journal");
    assert!(!root.join("moved").exists(), "created dir removed");
}

#[test]
fn apply_refuses_drift_tampering_and_unsafe_states() {
    let work = Work::new("apply-refuse");

    // Tampered plan content with the original plan id.
    let root = basic_root(&work, "tamper");
    let plan = plan_for(&root, &[("a.txt", "archive/a.txt")]);
    let mut tampered = plan.clone();
    tampered.moves[0].to = "archive/evil.txt".to_string();
    let journal_dir = work.join("vault");
    let err = apply_organize_plan(
        &tampered,
        None,
        &apply_options(&journal_dir, Some(&plan.plan_id), true),
    )
    .expect_err("tampered plan");
    assert!(err.to_string().contains("integrity check failed"), "{err}");
    assert!(
        root.join("a.txt").is_file(),
        "tampered plan touched nothing"
    );

    // Destination appears after the plan was built.
    let root = basic_root(&work, "dest");
    let plan = plan_for(&root, &[("a.txt", "archive/a.txt")]);
    write(&root.join("archive/a.txt"), b"squatter");
    let err = apply_organize_plan(
        &plan,
        None,
        &apply_options(&journal_dir, Some(&plan.plan_id), true),
    )
    .expect_err("destination appeared");
    assert!(err.to_string().contains("already exists"), "{err}");
    assert!(root.join("a.txt").is_file(), "source untouched");
    assert_eq!(
        fs::read(root.join("archive/a.txt")).expect("squatter"),
        b"squatter"
    );

    // Source removed after the plan was built.
    let root = basic_root(&work, "gone");
    let plan = plan_for(&root, &[("a.txt", "archive/a.txt")]);
    fs::remove_file(root.join("a.txt")).expect("remove source");
    let err = apply_organize_plan(
        &plan,
        None,
        &apply_options(&journal_dir, Some(&plan.plan_id), true),
    )
    .expect_err("source missing");
    assert!(err.to_string().contains("missing"), "{err}");
    assert!(
        !root.join("archive").exists(),
        "no directory created on refusal"
    );

    // Source replaced by a directory.
    let root = basic_root(&work, "dir-source");
    let plan = plan_for(&root, &[("a.txt", "archive/a.txt")]);
    fs::remove_file(root.join("a.txt")).expect("remove source");
    fs::create_dir(root.join("a.txt")).expect("replace with dir");
    let err = apply_organize_plan(
        &plan,
        None,
        &apply_options(&journal_dir, Some(&plan.plan_id), true),
    )
    .expect_err("source is a directory");
    assert!(err.to_string().contains("not a regular file"), "{err}");

    // Destination ancestor replaced by a file.
    let root = basic_root(&work, "parent-file");
    let plan = plan_for(&root, &[("a.txt", "newdir/a.txt")]);
    write(&root.join("newdir"), b"blocker");
    let err = apply_organize_plan(
        &plan,
        None,
        &apply_options(&journal_dir, Some(&plan.plan_id), true),
    )
    .expect_err("destination parent is a file");
    assert!(err.to_string().contains("not a directory"), "{err}");
    assert!(root.join("a.txt").is_file(), "source untouched");

    // Symlink source replacement (unix): never followed.
    #[cfg(unix)]
    {
        let root = basic_root(&work, "symlink-source");
        let plan = plan_for(&root, &[("a.txt", "archive/a.txt")]);
        let outside = work.join("outside.txt");
        write(&outside, b"outside");
        fs::remove_file(root.join("a.txt")).expect("remove source");
        std::os::unix::fs::symlink(&outside, root.join("a.txt")).expect("symlink");
        let err = apply_organize_plan(
            &plan,
            None,
            &apply_options(&journal_dir, Some(&plan.plan_id), true),
        )
        .expect_err("symlink source");
        assert!(err.to_string().contains("symlink"), "{err}");
        assert_eq!(fs::read(&outside).expect("outside"), b"outside");
    }

    // Root removed after the plan was built.
    let root = basic_root(&work, "root-gone");
    let plan = plan_for(&root, &[("a.txt", "archive/a.txt")]);
    fs::remove_dir_all(&root).expect("remove root");
    let err = apply_organize_plan(
        &plan,
        None,
        &apply_options(&journal_dir, Some(&plan.plan_id), true),
    )
    .expect_err("root gone");
    assert!(err.to_string().contains("organize root"), "{err}");
}

#[test]
fn apply_refuses_changed_source_content_and_accepts_legacy_plans_without_fingerprint() {
    let work = Work::new("content-hash");
    let journal_dir = work.join("vault");

    // Unchanged content passes; modified content is refused before any move.
    let root = work.join("root");
    write(&root.join("a.txt"), b"alpha");
    write(&root.join("b.txt"), b"beta");
    let plan = plan_for(&root, &[("a.txt", "archive/a.txt")]);
    assert!(
        plan.moves[0].source_sha256.is_some(),
        "plan records the source fingerprint"
    );
    write(&root.join("a.txt"), b"alpha modified after the plan");
    let err = apply_organize_plan(
        &plan,
        None,
        &apply_options(&journal_dir, Some(&plan.plan_id), true),
    )
    .expect_err("modified source must be refused");
    let message = err.to_string();
    assert!(
        message.contains("content changed") && message.contains("fingerprint"),
        "{message}"
    );
    assert!(root.join("a.txt").is_file(), "refusal moved nothing");
    assert!(
        !root.join("archive/a.txt").exists(),
        "no destination created on refusal"
    );
    assert!(
        !organize_journal_path(&journal_dir, &plan.plan_id).exists(),
        "no journal written on refusal"
    );
    // Restoring the original content lets the same plan apply.
    write(&root.join("a.txt"), b"alpha");
    let applied = apply_organize_plan(
        &plan,
        None,
        &apply_options(&journal_dir, Some(&plan.plan_id), true),
    )
    .expect("unchanged content applies");
    assert_eq!(applied.status, OrganizeApplyStatus::Applied);
    assert_eq!(
        fs::read(root.join("archive/a.txt")).expect("moved"),
        b"alpha"
    );

    // Older plans without fingerprints deserialize (serde default) and keep
    // the existence/type/absence checks only.
    let legacy_root = work.join("legacy");
    write(&legacy_root.join("b.txt"), b"beta");
    let mut legacy = plan_for(&legacy_root, &[("b.txt", "archive/b.txt")]);
    for item in &mut legacy.moves {
        item.source_sha256 = None;
    }
    legacy.plan_id = organize_plan_digest(&legacy).expect("legacy digest");
    let legacy_json = serde_json::to_string_pretty(&legacy).expect("serialize legacy plan");
    assert!(
        !legacy_json.contains("source_sha256"),
        "None fingerprints serialize omitted: {legacy_json}"
    );
    let parsed: OrganizePlan = serde_json::from_str(&legacy_json).expect("legacy plan loads");
    assert_eq!(parsed, legacy);
    assert!(
        verify_organize_plan(&parsed).is_ok(),
        "legacy digest verifies"
    );
    write(&legacy_root.join("b.txt"), b"changed after a legacy plan");
    let legacy_journal = work.join("legacy-vault");
    let legacy_applied = apply_organize_plan(
        &parsed,
        None,
        &apply_options(&legacy_journal, Some(&parsed.plan_id), true),
    )
    .expect("legacy plan applies with metadata checks");
    assert_eq!(legacy_applied.status, OrganizeApplyStatus::Applied);
    assert_eq!(
        fs::read(legacy_root.join("archive/b.txt")).expect("legacy moved"),
        b"changed after a legacy plan"
    );
}

#[test]
fn undo_conflict_never_overwrites_or_deletes_user_data() {
    let work = Work::new("undo-conflict");
    let root = work.join("root");
    write(&root.join("a.txt"), b"alpha");
    let plan = plan_for(&root, &[("a.txt", "moved/a.txt")]);
    let journal_dir = work.join("vault");
    let applied = apply_organize_plan(
        &plan,
        None,
        &apply_options(&journal_dir, Some(&plan.plan_id), true),
    )
    .expect("apply");
    assert_eq!(applied.status, OrganizeApplyStatus::Applied);

    // The original path becomes occupied after the apply.
    write(&root.join("a.txt"), b"new user data");
    let conflict = undo_organize_plan(&plan, &journal_dir).expect("undo conflict report");
    assert_eq!(conflict.status, OrganizeUndoStatus::Conflict);
    assert!(conflict.reversed.is_empty(), "nothing reversed on conflict");
    assert_eq!(conflict.remaining.len(), 1, "move still applied");
    let error = conflict.error.as_deref().unwrap_or("");
    assert!(error.contains("occupied"), "{error}");
    assert_eq!(
        fs::read(root.join("a.txt")).expect("occupied path"),
        b"new user data"
    );
    assert_eq!(
        fs::read(root.join("moved/a.txt")).expect("moved file"),
        b"alpha"
    );
    let journal: OrganizeJournal = serde_json::from_str(
        &fs::read_to_string(organize_journal_path(&journal_dir, &plan.plan_id)).expect("journal"),
    )
    .expect("json");
    assert_eq!(journal.status, "conflict");
    assert_eq!(
        journal.applied.len(),
        1,
        "journal keeps the unresolved move"
    );

    // Once the conflict is resolved, rerunning undo succeeds.
    fs::remove_file(root.join("a.txt")).expect("remove conflict file");
    let undone = undo_organize_plan(&plan, &journal_dir).expect("retry undo");
    assert_eq!(undone.status, OrganizeUndoStatus::Undone);
    assert_eq!(undone.reversed.len(), 1);
    assert_eq!(fs::read(root.join("a.txt")).expect("restored"), b"alpha");
    assert!(!root.join("moved").exists(), "created dir removed");

    // Missing moved path is a conflict too.
    let root = work.join("root2");
    write(&root.join("b.txt"), b"beta");
    let plan = plan_for(&root, &[("b.txt", "moved/b.txt")]);
    apply_organize_plan(
        &plan,
        None,
        &apply_options(&journal_dir, Some(&plan.plan_id), true),
    )
    .expect("apply2");
    fs::remove_file(root.join("moved/b.txt")).expect("moved file disappeared");
    let conflict = undo_organize_plan(&plan, &journal_dir).expect("conflict report");
    assert_eq!(conflict.status, OrganizeUndoStatus::Conflict);
    assert!(
        conflict.error.as_deref().unwrap_or("").contains("missing"),
        "{:?}",
        conflict.error
    );
    assert!(!root.join("b.txt").exists(), "no file invented on conflict");
}

#[test]
fn undo_rejects_tampered_or_missing_journals() {
    let work = Work::new("undo-tamper");
    let root = work.join("root");
    write(&root.join("a.txt"), b"alpha");
    let plan = plan_for(&root, &[("a.txt", "moved/a.txt")]);
    let journal_dir = work.join("vault");

    // No journal yet.
    let err = undo_organize_plan(&plan, &journal_dir).expect_err("missing journal");
    assert!(err.to_string().contains("organize journal"), "{err}");

    apply_organize_plan(
        &plan,
        None,
        &apply_options(&journal_dir, Some(&plan.plan_id), true),
    )
    .expect("apply");
    let journal_path = organize_journal_path(&journal_dir, &plan.plan_id);

    // Tamper: journal records a move not present in the plan.
    let original = fs::read_to_string(&journal_path).expect("read");
    let mut value: serde_json::Value = serde_json::from_str(&original).expect("json");
    value["applied"][0]["to"] = serde_json::json!("evil.txt");
    fs::write(
        &journal_path,
        serde_json::to_string_pretty(&value).expect("ser"),
    )
    .expect("write");
    let err = undo_organize_plan(&plan, &journal_dir).expect_err("tampered applied");
    assert!(err.to_string().contains("not in the plan"), "{err}");
    assert!(
        root.join("moved/a.txt").is_file(),
        "tampered journal touched nothing"
    );

    // Tamper: planned moves differ from the plan.
    let mut value: serde_json::Value = serde_json::from_str(&original).expect("json");
    value["planned_moves"][0]["to"] = serde_json::json!("other.txt");
    fs::write(
        &journal_path,
        serde_json::to_string_pretty(&value).expect("ser"),
    )
    .expect("write");
    let err = undo_organize_plan(&plan, &journal_dir).expect_err("tampered planned");
    assert!(
        err.to_string().contains("planned moves do not match"),
        "{err}"
    );

    // Tamper: journal plan id belongs to a different plan.
    let mut value: serde_json::Value = serde_json::from_str(&original).expect("json");
    value["plan_id"] = serde_json::json!("deadbeefdeadbeef");
    fs::write(
        &journal_path,
        serde_json::to_string_pretty(&value).expect("ser"),
    )
    .expect("write");
    let err = undo_organize_plan(&plan, &journal_dir).expect_err("tampered plan id");
    assert!(err.to_string().contains("plan_id"), "{err}");

    // Restoring the original journal allows a clean undo.
    fs::write(&journal_path, &original).expect("restore journal");
    let undo = undo_organize_plan(&plan, &journal_dir).expect("undo after restore");
    assert_eq!(undo.status, OrganizeUndoStatus::Undone);
    assert_eq!(fs::read(root.join("a.txt")).expect("restored"), b"alpha");
}

// ---------------------------------------------------------------------------
// End-to-end plan with the mock model
// ---------------------------------------------------------------------------

#[test]
fn plan_organize_dry_run_real_call_and_invalid_model_response() {
    let work = Work::new("plan-ai");
    let root = work.join("root");
    write(&root.join("a.txt"), b"SECRET-FILE-CONTENT-MARKER alpha");
    write(&root.join("notes/b.md"), b"beta notes");
    let mock = MockAi::start();
    let config = AiConfig {
        endpoint: mock.endpoint().to_string(),
        model: "test-model".to_string(),
        input_cost_per_million_usd: Some(1.0),
        output_cost_per_million_usd: Some(2.0),
        ..AiConfig::default()
    };

    let dry = plan_organize(&config, &root, 50, true).expect("dry run");
    assert!(dry.dry_run && !dry.sent, "dry run");
    assert!(dry.preview.is_some(), "preview present");
    assert!(dry.plan.is_none(), "dry run builds no plan");
    assert_eq!(dry.files_in_inventory, 2);
    assert_eq!(dry.moves_proposed, 0);
    assert_eq!(mock.request_count(), 0, "dry run makes zero network calls");

    let response = serde_json::json!({
        "moves": [
            {"from": "a.txt", "to": "docs/a.txt", "reason": "collect documents"},
            {"from": "notes/b.md", "to": "docs/notes/b.md", "reason": "collect notes"}
        ]
    });
    mock.set_content(&response.to_string());
    let live = plan_organize(&config, &root, 50, false).expect("live plan");
    assert!(live.sent && !live.dry_run, "sent");
    assert_eq!(live.moves_proposed, 2);
    assert_eq!(live.usage.total_tokens, Some(18));
    assert!(live.estimated_cost_usd.is_some(), "cost estimated");
    let plan = live.plan.as_ref().expect("plan present");
    assert_eq!(plan.plan_id.len(), 16);
    let froms: Vec<&str> = plan.moves.iter().map(|m| m.from.as_str()).collect();
    assert_eq!(froms, vec!["a.txt", "notes/b.md"], "moves sorted");
    assert!(root.join("a.txt").is_file(), "plan never touches files");
    assert_eq!(mock.request_count(), 1);
    let request = mock.requests().remove(0);
    assert!(
        request.body_text.contains("a.txt"),
        "inventory path in prompt"
    );
    assert!(
        !request.body_text.contains("SECRET-FILE-CONTENT-MARKER"),
        "file contents never reach the model"
    );

    // Invalid model response (escaping path) is rejected with a clear error.
    mock.set_content(
        &serde_json::json!({"moves": [{"from": "a.txt", "to": "../escape.txt", "reason": "bad"}]})
            .to_string(),
    );
    let err = plan_organize(&config, &root, 50, false).expect_err("escaping move rejected");
    let text = err.to_string();
    assert!(
        text.contains("unsafe relative") || text.contains("relative"),
        "{text}"
    );
    assert!(
        root.join("a.txt").is_file(),
        "rejected response touches nothing"
    );

    // Model inventing a source path is rejected.
    mock.set_content(
        &serde_json::json!({"moves": [{"from": "ghost.txt", "to": "docs/ghost.txt", "reason": "bad"}]})
            .to_string(),
    );
    let err = plan_organize(&config, &root, 50, false).expect_err("unknown source rejected");
    assert!(
        err.to_string().contains("not in the scanned inventory"),
        "{err}"
    );

    // Empty inventory sends nothing.
    let empty_root = work.join("empty");
    fs::create_dir_all(&empty_root).expect("empty root");
    let before = mock.request_count();
    let empty = plan_organize(&config, &empty_root, 50, false).expect("empty plan");
    assert!(!empty.sent, "empty inventory sends nothing");
    assert!(empty.plan.is_none(), "no plan");
    assert_eq!(
        mock.request_count(),
        before,
        "no request for an empty inventory"
    );
    assert!(
        empty
            .notes
            .iter()
            .any(|note| note.contains("no regular files")),
        "{:?}",
        empty.notes
    );

    // Invalid max_files is rejected.
    assert!(
        plan_organize(&config, &root, 0, true).is_err(),
        "zero max_files rejected"
    );
    // Invalid config is rejected before network.
    let bad_config = AiConfig::default();
    assert!(
        plan_organize(&bad_config, &root, 50, true).is_err(),
        "unconfigured AI rejected"
    );
}
