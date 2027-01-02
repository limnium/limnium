//! End-to-end CLI coverage for `limnium migrate plan|verify` (#342).

#![allow(clippy::too_many_lines)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Work {
    path: PathBuf,
}

impl Work {
    fn new(name: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "limnium-cli-migrate-{}-{name}-{n}",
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

fn run_in(vault: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .env_remove("LIMNIUM_LOCALE")
        .env_remove("LIMNIUM_VAULT")
        .env_remove("LIMNIUM_IDENTITY")
        .arg("--vault")
        .arg(vault)
        .args(args)
        .output()
        .expect("spawn limnium")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_ok(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "{what} failed: stdout={} stderr={}",
        stdout(output),
        stderr(output)
    );
}

fn json_stdout(output: &Output) -> serde_json::Value {
    serde_json::from_str(&stdout(output))
        .unwrap_or_else(|error| panic!("invalid JSON ({error}): {}", stdout(output)))
}

#[test]
fn migrate_plan_and_verify_roundtrip() {
    let work = Work::new("roundtrip");
    let vault = work.path.join("vault");
    let source = work.path.join("source");
    write(&source.join("Documents/report.txt"), b"report data");
    write(&source.join("Desktop/note.txt"), b"desktop note");
    write(&source.join("project/node_modules/pkg.js"), b"module");
    write(&source.join("Library/Mail/Inbox.mbox"), b"mail");
    write(&source.join(".ssh/id_ed25519"), b"secret key");
    write(&source.join("Documents/.env"), b"TOKEN=secret");

    assert_ok(&run_in(&vault, &["--json", "init"]), "init");
    assert_ok(
        &run_in(
            &vault,
            &[
                "--json",
                "backup",
                source.to_str().expect("utf8"),
                "--tag",
                "mac2021",
            ],
        ),
        "backup",
    );

    let plan_file = work.path.join("plan.json");
    let plan_out = run_in(
        &vault,
        &[
            "--json",
            "migrate",
            "plan",
            "--snapshot",
            "1",
            "--out",
            plan_file.to_str().expect("utf8"),
        ],
    );
    assert_ok(&plan_out, "migrate plan");
    let plan_json = json_stdout(&plan_out);
    assert_eq!(plan_json["version"], 1);
    assert_eq!(plan_json["sources"][0]["seq"], 1);
    let restore_paths: Vec<&str> = plan_json["restore"]
        .as_array()
        .expect("restore")
        .iter()
        .filter_map(|entry| entry["path"].as_str())
        .collect();
    assert!(restore_paths.contains(&"Documents/report.txt"));
    assert!(restore_paths.contains(&"Desktop/note.txt"));
    assert!(!restore_paths.iter().any(|p| p.contains("node_modules")));
    assert!(!restore_paths.iter().any(|p| p.starts_with("Library/")));
    let secret_paths: Vec<&str> = plan_json["secrets"]
        .as_array()
        .expect("secrets")
        .iter()
        .filter_map(|entry| entry["path"].as_str())
        .collect();
    assert!(secret_paths.contains(&".ssh/id_ed25519"));
    assert!(secret_paths.contains(&"Documents/.env"));
    assert!(plan_json["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .any(|warning| warning.as_str().is_some_and(|text| text.contains("native"))));
    assert_eq!(
        plan_json["plan_path"].as_str(),
        Some(plan_file.to_string_lossy().as_ref())
    );
    let saved: limnium_core::MigrationPlan =
        serde_json::from_str(&fs::read_to_string(&plan_file).expect("plan file"))
            .expect("plan json");
    assert_eq!(saved.sources[0].seq, 1);

    // Human output is readable guidance.
    let human = run_in(&vault, &["migrate", "plan", "--snapshot", "1"]);
    assert_ok(&human, "human plan");
    let human_text = stdout(&human);
    assert!(human_text.contains("migration plan:"), "{human_text}");
    assert!(human_text.contains("secrets checklist:"), "{human_text}");

    // Restore the snapshot into a target and verify the plan against it.
    let target = work.path.join("target");
    assert_ok(
        &run_in(
            &vault,
            &[
                "--json",
                "restore",
                "1",
                "--to",
                target.to_str().expect("utf8"),
            ],
        ),
        "restore",
    );
    let verify = run_in(
        &vault,
        &[
            "--json",
            "migrate",
            "verify",
            "--plan",
            plan_file.to_str().expect("utf8"),
            "--target",
            target.to_str().expect("utf8"),
            "--hash-sample",
            "16",
        ],
    );
    assert_ok(&verify, "migrate verify");
    let report = json_stdout(&verify);
    assert_eq!(report["ok"], true);
    assert_eq!(report["missing"].as_array().map_or(0, Vec::len), 0);
    assert!(report["files_ok"].as_u64().unwrap_or(0) >= 2);
    assert!(report["hashed_files"].as_u64().unwrap_or(0) >= 2);
    assert!(report["secrets_present"]
        .as_array()
        .expect("secrets_present")
        .iter()
        .any(|path| path == ".ssh/id_ed25519"));

    // Removing a restored file fails verification with a nonzero exit.
    fs::remove_file(target.join("Desktop/note.txt")).expect("remove");
    let broken = run_in(
        &vault,
        &[
            "--json",
            "migrate",
            "verify",
            "--plan",
            plan_file.to_str().expect("utf8"),
            "--target",
            target.to_str().expect("utf8"),
        ],
    );
    assert!(!broken.status.success(), "missing file must fail verify");
    let report = json_stdout(&broken);
    assert_eq!(report["ok"], false);
    assert!(report["missing"]
        .as_array()
        .expect("missing")
        .iter()
        .any(|path| path == "Desktop/note.txt"));
}
