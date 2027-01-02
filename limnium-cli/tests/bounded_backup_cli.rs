//! End-to-end CLI coverage for bounded-memory batch backups (#344):
//! automatic multi-snapshot splitting with full path preservation,
//! batch manifest output, and a Unix peak-RSS regression bound.

use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::io::{BufRead as _, BufReader, Read as _};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Stdio;
use std::process::{Command, Output};

struct Work {
    path: PathBuf,
}

impl Work {
    fn new(name: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "limnium-cli-bounded-backup-{}-{name}-{n}",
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

fn payload(seed: u64, len: usize) -> Vec<u8> {
    fn mix(mut z: u64) -> u64 {
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    let mut state = mix(seed ^ 0xD1B5_4A32_D192_ED03);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_B1C5);
        out.extend_from_slice(&mix(state).to_le_bytes());
    }
    out.truncate(len);
    out
}

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, bytes).expect("write");
}

fn run_in(vault: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_limnium"));
    cmd.env_remove("LIMNIUM_LOCALE")
        .env_remove("LIMNIUM_VAULT")
        .env_remove("LIMNIUM_IDENTITY")
        .arg("--vault")
        .arg(vault)
        .args(args);
    cmd.output().expect("spawn limnium")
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

fn collect_files(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).expect("metadata");
            if meta.is_dir() {
                walk(root, &path, out);
            } else if meta.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .expect("relative")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&path).expect("read"));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn backup_auto_batches_large_source_and_restores_full_union() {
    let work = Work::new("auto-batches");
    let vault = work.path.join("vault");
    let source = work.path.join("source");
    for dir in ["A", "B", "C"] {
        for i in 0..4u64 {
            write(
                &source.join(dir).join(format!("file{i}.bin")),
                &payload(i + 100 * u64::from(dir.as_bytes()[0]), 1024 * 1024),
            );
        }
    }
    assert_ok(&run_in(&vault, &["--json", "init"]), "init");
    // Calibrated safe logical target = (270 - 256) MiB / 2 = 7 MiB;
    // each 4 MiB directory fits one batch, but two directories (8 MiB
    // logical, 16 MiB + per-file overhead working set) do not, so the
    // 12 MiB source splits into three batches.
    let backup = run_in(
        &vault,
        &[
            "--json",
            "backup",
            source.to_str().expect("utf8"),
            "--tag",
            "movies",
            "--profile",
            "max-speed",
            "--memory-budget",
            "270MiB",
        ],
    );
    assert_ok(&backup, "batched backup");
    assert!(
        stderr(&backup).contains("batch 1/3:"),
        "progress output: {}",
        stderr(&backup)
    );
    let report = json_stdout(&backup);
    assert_eq!(report["batched"], true);
    assert_eq!(report["status"], "complete");
    assert_eq!(report["resumed"], false);
    assert_eq!(report["tag"], "movies");
    assert_eq!(report["snapshots"].as_array().map_or(0, Vec::len), 3);
    let final_seq = report["final_seq"].as_u64().expect("final seq");
    let batches = report["batches"].as_array().expect("batches");
    assert_eq!(batches.len(), 3);
    assert_eq!(batches[0]["tag"], "movies-part1");
    assert_eq!(batches[1]["tag"], "movies-part2");
    assert_eq!(batches[2]["tag"], "movies");
    assert_eq!(batches[2]["seq"].as_u64(), Some(final_seq));
    assert_eq!(report["total_files"], 12);
    for batch in batches {
        assert!(batch["seq"].as_u64().is_some());
        assert!(
            batch["worst_case_memory_bytes"]
                .as_u64()
                .unwrap_or(u64::MAX)
                <= 270 * 1024 * 1024
        );
    }
    let manifest_path = report["manifest_path"].as_str().expect("manifest path");
    let manifest: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(manifest_path).expect("manifest file"))
            .expect("manifest json");
    assert_eq!(manifest["status"], "complete");
    assert_eq!(manifest["batches"].as_array().map_or(0, Vec::len), 3);
    assert_eq!(manifest["final_seq"].as_u64(), Some(final_seq));
    assert!(manifest["staging_root"].is_null(), "staging cleaned");
    let listed = run_in(&vault, &["--json", "snapshots"]);
    assert_ok(&listed, "snapshots");
    assert_eq!(json_stdout(&listed).as_array().map_or(0, Vec::len), 3);

    // Restoring the final complete snapshot yields the whole source
    // tree; earlier batches are carried forward into it.
    let mut vault_handle = limnium_core::Vault::open(&vault).expect("open vault");
    let out = work.path.join("restore-final");
    vault_handle
        .restore(final_seq, None, &out, false)
        .expect("restore final batch");
    assert_eq!(collect_files(&out), collect_files(&source));
    // The first checkpoint contains only its batch prefix.
    let first_seq = batches[0]["seq"].as_u64().expect("first seq");
    let first_out = work.path.join("restore-first");
    vault_handle
        .restore(first_seq, None, &first_out, false)
        .expect("restore first checkpoint");
    assert_eq!(collect_files(&first_out).len(), 4);
    drop(vault_handle);

    let human = run_in(
        &vault,
        &["backup", source.to_str().expect("utf8"), "--tag", "human"],
    );
    assert_ok(&human, "small single backup human");
    // 12 MiB fits the default ~4 GiB target in one ordinary snapshot
    // (sequence 4 after the three batch checkpoints).
    assert!(stdout(&human).contains("snapshot #4"), "{}", stdout(&human));
}

#[cfg(unix)]
fn parse_peak_rss(stderr: &str) -> Option<u64> {
    for line in stderr.lines() {
        if cfg!(target_os = "macos") && line.contains("maximum resident set size") {
            return line.split_whitespace().next()?.parse().ok();
        }
        if !cfg!(target_os = "macos") && line.contains("Maximum resident set size") {
            let value = line.rsplit(':').next()?.trim().parse::<u64>().ok()?;
            return value.checked_mul(1024);
        }
    }
    None
}

#[cfg(unix)]
#[test]
fn batch_backup_peak_rss_stays_bounded_on_large_source() {
    if !Path::new("/usr/bin/time").exists() {
        return;
    }
    let work = Work::new("rss-bound");
    let vault = work.path.join("vault");
    let source = work.path.join("source");
    // 18 directories x 4 files x 4 MiB = 288 MiB logical, larger than
    // the 280 MiB memory budget (so a single-snapshot write could not
    // fit the budget at all). Calibrated safe logical target =
    // (280 - 256) MiB / 2 = 12 MiB, so 4 MiB files are packed two per
    // batch (8 MiB logical, 16 MiB + overhead worst case); a
    // single-snapshot in-memory write would hold > 288 MiB. The
    // regression uses the same 64 KiB chunking as the 2021 MBP Movies
    // backup that exceeded 30 GiB RSS.
    for dir_index in 0..18u64 {
        let dir = format!("dir{dir_index:02}");
        for file_index in 0..4u64 {
            let content = payload(dir_index * 10 + file_index, 4 * 1024 * 1024);
            write(
                &source.join(&dir).join(format!("file{file_index}.bin")),
                &content,
            );
        }
    }
    let source_bytes: u64 = 288 * 1024 * 1024;
    let budget_bytes: u64 = 280 * 1024 * 1024;
    assert_ok(&run_in(&vault, &["--json", "init"]), "init");
    let flag = if cfg!(target_os = "macos") {
        "-l"
    } else {
        "-v"
    };
    let output = Command::new("/usr/bin/time")
        .env("LC_ALL", "C")
        .arg(flag)
        .arg(env!("CARGO_BIN_EXE_limnium"))
        .arg("--vault")
        .arg(&vault)
        .args([
            "--json",
            "backup",
            source.to_str().expect("utf8"),
            "--tag",
            "rss",
            "--profile",
            "max-speed",
            "--chunk-kb",
            "64",
            "--memory-budget",
            "280MiB",
        ])
        .output()
        .expect("spawn timed limnium");
    assert!(
        output.status.success(),
        "timed backup failed: stdout={} stderr={}",
        stdout(&output),
        stderr(&output)
    );
    let report = json_stdout(&output);
    assert_eq!(report["batched"], true, "{report}");
    let batches = report["batches"].as_array().expect("batches");
    assert!(
        batches.len() >= 32,
        "expected at least 32 bounded batches, got {}",
        batches.len()
    );
    for batch in batches {
        assert!(
            batch["worst_case_memory_bytes"]
                .as_u64()
                .unwrap_or(u64::MAX)
                <= budget_bytes,
            "batch exceeds memory budget: {batch}"
        );
        assert!(
            batch["logical_bytes"].as_u64().unwrap_or(u64::MAX) <= 20 * 1024 * 1024,
            "batch exceeds target size: {batch}"
        );
    }
    let peak = parse_peak_rss(&stderr(&output)).expect("parse peak RSS from /usr/bin/time");
    eprintln!(
        "bounded backup peak RSS {peak} bytes for {source_bytes}-byte source under {budget_bytes}-byte budget"
    );
    assert!(
        peak < budget_bytes,
        "peak RSS {peak} bytes must stay under the {budget_bytes}-byte memory budget (source {source_bytes} bytes)"
    );
    assert!(
        source_bytes > budget_bytes,
        "test source must be larger than the budget to prove bounding"
    );
}

#[cfg(unix)]
fn assert_tree_matches(source: &Path, restored: &Path) {
    fn walk(source: &Path, restored: &Path, dir: &Path) {
        let entries = fs::read_dir(dir).expect("read restored dir");
        for entry in entries.flatten() {
            let rel = entry
                .path()
                .strip_prefix(restored)
                .expect("relative")
                .to_path_buf();
            let out_path = entry.path();
            let src_path = source.join(&rel);
            let meta = fs::symlink_metadata(&out_path).expect("restored metadata");
            if meta.is_dir() {
                walk(source, restored, &out_path);
            } else if meta.is_file() {
                let src_meta = fs::metadata(&src_path).expect("source metadata");
                assert_eq!(
                    meta.len(),
                    src_meta.len(),
                    "size mismatch for {}",
                    rel.display()
                );
                assert_eq!(
                    fs::read(&out_path).expect("read restored"),
                    fs::read(&src_path).expect("read source"),
                    "content mismatch for {}",
                    rel.display()
                );
            }
        }
    }
    walk(source, restored, restored);
}

#[test]
fn oversized_single_file_is_refused_before_writing_anything() {
    let work = Work::new("refuse-oversized");
    let vault = work.path.join("vault");
    let source = work.path.join("source");
    write(&source.join("huge.bin"), &payload(1, 4 * 1024 * 1024));
    assert_ok(&run_in(&vault, &["--json", "init"]), "init");
    // 257 MiB budget - 256 MiB fixed overhead leaves < 512 KiB safe
    // logical bytes; the 4 MiB file cannot fit any batch.
    let backup = run_in(
        &vault,
        &[
            "--json",
            "backup",
            source.to_str().expect("utf8"),
            "--tag",
            "huge",
            "--profile",
            "max-speed",
            "--chunk-kb",
            "64",
            "--memory-budget",
            "257MiB",
        ],
    );
    assert!(
        !backup.status.success(),
        "oversized file must be refused: stdout={} stderr={}",
        stdout(&backup),
        stderr(&backup)
    );
    let combined = format!("{}{}", stdout(&backup), stderr(&backup));
    assert!(combined.contains("huge.bin"), "{combined}");
    assert!(combined.contains("--memory-budget"), "{combined}");
    let listed = run_in(&vault, &["--json", "snapshots"]);
    assert_ok(&listed, "snapshots");
    assert_eq!(json_stdout(&listed).as_array().map_or(0, Vec::len), 0);
    let slabs: Vec<PathBuf> = fs::read_dir(&vault)
        .expect("vault dir")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("bin") || ext == "tmp")
        })
        .collect();
    assert!(
        slabs.is_empty(),
        "refusal wrote slabs/temp files: {slabs:?}"
    );
    let staging: Vec<PathBuf> = fs::read_dir(&work.path)
        .expect("work dir")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_dir()
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(".limnium-batch-stage-"))
        })
        .collect();
    assert!(staging.is_empty(), "refusal left staging dirs: {staging:?}");
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn interrupted_backup_resumes_cleans_orphans_and_completes() {
    let work = Work::new("interrupt-resume");
    let vault = work.path.join("vault");
    let source = work.path.join("source");
    // 16 directories x 4 files x 4 MiB = 256 MiB: 32 bounded batches.
    for dir_index in 0..16u64 {
        let dir = format!("dir{dir_index:02}");
        for file_index in 0..4u64 {
            let content = payload(dir_index * 10 + file_index, 4 * 1024 * 1024);
            write(
                &source.join(&dir).join(format!("file{file_index}.bin")),
                &content,
            );
        }
    }
    assert_ok(&run_in(&vault, &["--json", "init"]), "init");
    let source_arg = source.to_str().expect("utf8");
    let args = [
        "--json",
        "backup",
        source_arg,
        "--tag",
        "interrupted",
        "--profile",
        "max-speed",
        "--chunk-kb",
        "64",
        "--memory-budget",
        "280MiB",
    ];
    let mut command = Command::new(env!("CARGO_BIN_EXE_limnium"));
    command
        .env_remove("LIMNIUM_LOCALE")
        .env_remove("LIMNIUM_VAULT")
        .env_remove("LIMNIUM_IDENTITY")
        .arg("--vault")
        .arg(&vault)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn limnium");
    let stderr = child.stderr.take().expect("stderr pipe");
    let mut reader = BufReader::new(stderr);
    let mut first_line = String::new();
    let mut saw_progress = false;
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line).expect("read progress");
        if read == 0 {
            break;
        }
        if line.starts_with("batch ") {
            first_line = line;
            saw_progress = true;
            break;
        }
    }
    assert!(
        saw_progress,
        "backup exited before emitting batch progress: {first_line}"
    );
    // Kill the process mid-run (SIGKILL on Unix): committed batches and
    // the staging mirror survive, the rest of the run does not.
    let _ = child.kill();
    let status = child.wait().expect("wait killed child");
    assert!(!status.success(), "killed backup must not succeed");
    let mut remaining = String::new();
    let _ = reader.read_to_string(&mut remaining);

    let manifest_dir = vault.join("batches");
    let manifest_path = fs::read_dir(&manifest_dir)
        .expect("batches dir")
        .flatten()
        .map(|entry| entry.path())
        .find(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
        .expect("batch manifest exists");
    let manifest: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).expect("read manifest"))
            .expect("manifest json");
    assert_ne!(manifest["status"], "complete", "{manifest}");
    let staging_root = manifest["staging_root"].as_str().expect("staging root");
    assert!(Path::new(staging_root).is_dir(), "staging kept for resume");
    let committed_before = manifest["batches"]
        .as_array()
        .expect("batches")
        .iter()
        .filter(|batch| batch["status"] == "committed")
        .count();
    assert!(committed_before >= 1, "{manifest}");

    // Plant leftovers from the killed write plus a synthetic orphan
    // slab/temp pair; the resumed run must sweep all of them.
    let fake_slab = vault.join("slab-7777-cafebabe.bin");
    let fake_temp = vault.join(".slab-7777-cafebabe.bin.9-0-1.tmp");
    fs::write(&fake_slab, b"orphan slab from killed run").expect("fake slab");
    fs::write(&fake_temp, b"orphan temp from killed run").expect("fake temp");

    let resumed = run_in(&vault, &args);
    assert_ok(&resumed, "resumed backup");
    let report = json_stdout(&resumed);
    assert_eq!(report["batched"], true, "{report}");
    assert_eq!(report["resumed"], true, "{report}");
    assert_eq!(report["status"], "complete", "{report}");
    let batches = report["batches"].as_array().expect("batches");
    assert_eq!(batches.len(), 32, "{report}");
    assert_eq!(report["snapshots"].as_array().map_or(0, Vec::len), 32);
    assert!(batches.iter().all(|batch| batch["status"] == "committed"));
    let final_seq = report["final_seq"].as_u64().expect("final seq");
    assert!(!fake_slab.exists(), "orphan slab swept on resume");
    assert!(!fake_temp.exists(), "orphan temp swept on resume");
    assert!(
        !Path::new(staging_root).exists(),
        "staging removed after completion"
    );
    let out = work.path.join("restored");
    let mut vault_handle = limnium_core::Vault::open(&vault).expect("open vault");
    let restore = vault_handle
        .restore(final_seq, None, &out, false)
        .expect("restore final");
    assert_eq!(restore.files, 64);
    drop(vault_handle);
    assert_tree_matches(&source, &out);
}
