//! Cost-aware scrub/verify CLI + daemon behaviour (#6).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
#[cfg(unix)]
use std::time::{Duration, Instant};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("limnium-sc-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct BinGuard(PathBuf);

impl Drop for BinGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_bin(args: &[&str], vault: &Path) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_limnium"));
    cmd.args(args).env("LIMNIUM_VAULT", vault);
    let out = cmd.output().expect("spawn limnium");
    assert!(
        out.status.success(),
        "`limnium {}` (bin {}) failed ({}): stderr={} stdout={}",
        args.join(" "),
        env!("CARGO_BIN_EXE_limnium"),
        out.status,
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    out
}

fn run_json(args: &[&str], vault: &Path) -> serde_json::Value {
    let out = run_bin(args, vault);
    let text = String::from_utf8_lossy(out.stdout.as_slice()).to_string();
    serde_json::from_str(text.trim())
        .unwrap_or_else(|e| panic!("json from `{args:?}`: {e}: {text}"))
}

fn payload(len: usize, seed: u8) -> Vec<u8> {
    let mut state = 0x9E37_79B9_7F4A_7C15u64
        ^ (seed as u64)
            .wrapping_mul(0xBF58_476D_1CE4_E5B9)
            .wrapping_add(0x94D0_49BB_1331_11EB);
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xff) as u8
        })
        .collect()
}

fn slab_files(vault_dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(vault_dir)
        .expect("read vault dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension().is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("bin") || ext.eq_ignore_ascii_case("slab")
                })
        })
        .collect()
}

fn backup_source(work: &Path, vault: &Path, name: &str, files: &[u8]) {
    let src = work.join(name);
    std::fs::create_dir_all(&src).expect("src");
    for (i, seed) in files.iter().enumerate() {
        std::fs::write(src.join(format!("f{i}.bin")), payload(160_000, *seed)).expect("write");
    }
    run_bin(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            name,
            "--chunk-kb",
            "32",
        ],
        vault,
    );
}

#[test]
fn cli_scrub_hashes_zero_reads_and_catches_corruption() {
    let work = workdir("hashes");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    backup_source(&work, &vault, "src", &[2, 5, 9]);

    let report = run_json(&["verify", "--scrub", "hashes", "--json"], &vault);
    assert_eq!(report["mode"], "hashes", "mode echoed: {report}");
    assert_eq!(report["manifests_checked"], 1);
    assert_eq!(report["slabs_read"], 0, "hashes mode must not read slabs");
    assert_eq!(report["retrieval_bytes"], 0);
    assert_eq!(
        report["failed"].as_array().map(Vec::len),
        Some(0),
        "clean manifest must pass: {report}"
    );

    let out = run_bin(&["verify", "--scrub", "hashes"], &vault);
    let text = String::from_utf8_lossy(out.stdout.as_slice()).to_string();
    assert!(text.contains("0 failed"), "human hashes output: {text}");

    // Simulate an all-cold / unmounted vault: remove every slab byte.
    let slabs = slab_files(&vault);
    assert!(!slabs.is_empty(), "vault must have slabs");
    for slab in &slabs {
        std::fs::remove_file(slab).expect("remove slab");
    }
    let report = run_json(&["verify", "--scrub", "hashes", "--json"], &vault);
    assert_eq!(
        report["failed"].as_array().map(Vec::len),
        Some(0),
        "hashes mode performs zero slab GETs: {report}"
    );
    assert_eq!(report["slabs_read"], 0);

    // Corrupt a manifest: hashes mode must catch it.
    let snapshot_name = {
        let report = run_json(&["snapshots", "--json"], &vault);
        report[0]["manifest"]
            .as_str()
            .expect("manifest name")
            .to_string()
    };
    let manifest_path = vault.join("snapshots").join(snapshot_name);
    let bytes = std::fs::read(&manifest_path).expect("manifest");
    // Truncation corrupts the manifest structure deterministically and
    // exercises the graceful parse-error path without depending on which
    // byte a midpoint flip lands on across platforms/encodings.
    let corrupted = &bytes[..bytes.len() / 2];
    std::fs::write(&manifest_path, corrupted).expect("corrupt manifest");
    let report = run_json(&["verify", "--scrub", "hashes", "--json"], &vault);
    assert!(
        report["failed"].as_array().is_some_and(|f| !f.is_empty()),
        "corrupt manifest must be caught in hashes mode: {report}"
    );
}

#[test]
fn cli_scrub_sample_percent_ledger_and_dry_run() {
    let work = workdir("sample");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    backup_source(&work, &vault, "src", &[1, 3, 4, 6]);

    let report = run_json(
        &[
            "verify",
            "--scrub",
            "sample",
            "--percent",
            "1",
            "--seed",
            "7",
            "--json",
        ],
        &vault,
    );
    assert_eq!(report["mode"], "sample", "{report}");
    assert_eq!(report["sampled"], true);
    assert_eq!(
        report["failed"].as_array().map(Vec::len),
        Some(0),
        "clean sample: {report}"
    );
    assert!(
        report["verified"].as_u64().unwrap_or(0) >= 1,
        "sample verifies at least one drop: {report}"
    );
    assert!(
        report["drops"].as_array().is_some_and(|d| !d.is_empty()),
        "sample reports the sampled prefixes: {report}"
    );
    assert!(
        report["coverage"]
            .as_f64()
            .is_some_and(|c| (0.0..=1.0).contains(&c)),
        "coverage figure present: {report}"
    );

    // The verified-at journal exists and carries drops + slabs.
    let journal: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("verified.json")).expect("verified journal"),
    )
    .expect("journal json");
    assert!(
        journal["drops"].as_object().is_some_and(|m| !m.is_empty()),
        "per-drop verified-at recorded: {journal}"
    );
    assert!(
        journal["slabs"].as_object().is_some_and(|m| !m.is_empty()),
        "per-slab verified-at recorded: {journal}"
    );
    let journal_before = std::fs::read_to_string(vault.join("verified.json")).expect("journal");
    let health_before = std::fs::read_to_string(vault.join("health.json")).expect("health");

    // Dry-run projects the bill without slab reads or state writes.
    let dry = run_json(
        &[
            "verify",
            "--scrub",
            "full",
            "--dry-run",
            "--max-retrieval-gb",
            "1",
            "--json",
        ],
        &vault,
    );
    assert_eq!(dry["dry_run"], true, "{dry}");
    assert_eq!(dry["slabs_read"], 0, "dry-run reads no slabs: {dry}");
    assert_eq!(dry["verified"], 0);
    assert_eq!(dry["projected_cost_usd"], 0.0, "local vault costs 0: {dry}");
    assert_eq!(dry["local_only"], true, "{dry}");
    assert!(
        dry["retrieval_gb"].as_f64().unwrap_or(f64::MAX) <= 1.0,
        "dry-run respects the cap: {dry}"
    );
    assert_eq!(
        std::fs::read_to_string(vault.join("verified.json")).expect("journal"),
        journal_before,
        "dry-run must not write the verified-at journal"
    );
    assert_eq!(
        std::fs::read_to_string(vault.join("health.json")).expect("health"),
        health_before,
        "dry-run must not write health.json"
    );

    // Legacy `--sample N` still works on the unchanged path.
    let legacy = run_json(&["verify", "--sample", "2", "--json"], &vault);
    assert!(
        legacy["verified"].as_u64().unwrap_or(0) >= 1,
        "legacy sample verify: {legacy}"
    );
    assert_eq!(legacy["failed"].as_array().map(Vec::len), Some(0));

    let out = run_bin(&["verify", "--scrub", "sample", "--percent", "50"], &vault);
    let text = String::from_utf8_lossy(out.stdout.as_slice()).to_string();
    assert!(text.contains("0 failed"), "human sample output: {text}");
    assert!(text.contains("retrieval"), "human bill line: {text}");
}

#[test]
fn cli_scrub_retrieval_cap_is_never_exceeded() {
    let work = workdir("cap");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    // One source, two snapshots: the latest snapshot carries a.bin's
    // drops from slab 1 and adds b.bin's drops in slab 2.
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("a.bin"), payload(160_000, 2)).expect("write a");
    run_bin(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "a",
            "--chunk-kb",
            "32",
        ],
        &vault,
    );
    std::fs::write(src.join("b.bin"), payload(160_000, 7)).expect("write b");
    run_bin(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "b",
            "--chunk-kb",
            "32",
        ],
        &vault,
    );

    let full = run_json(
        &["verify", "--scrub", "full", "--dry-run", "--json"],
        &vault,
    );
    let total_gb = full["retrieval_gb"].as_f64().expect("retrieval_gb");
    assert!(total_gb > 0.0, "projection has bytes: {full}");
    let cap_gb = total_gb / 2.0;
    let cap = format!("{cap_gb:.12}");
    let report = run_json(
        &[
            "verify",
            "--scrub",
            "full",
            "--max-retrieval-gb",
            &cap,
            "--json",
        ],
        &vault,
    );
    let got_gb = report["retrieval_gb"].as_f64().expect("retrieval_gb");
    assert!(
        got_gb <= cap_gb + 1e-12,
        "retrieval cap exceeded: {got_gb} > {cap_gb}: {report}"
    );
    assert!(
        report["deferred_budget"].as_u64().unwrap_or(0) >= 1,
        "cap defers drops: {report}"
    );
    assert!(
        report["verified"].as_u64().unwrap_or(0) >= 1,
        "some drops fit under half the vault: {report}"
    );
}

#[cfg(unix)]
#[test]
fn daemon_scrub_modes_over_ipc() {
    let work = workdir("d");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("a.bin"), payload(120_000, 3)).expect("write");
    run_bin(&["init"], &vault);
    run_bin(&["backup", src.to_str().expect("utf8"), "--json"], &vault);

    let mut daemon = Command::new(env!("CARGO_BIN_EXE_limniumd"));
    let mut child = daemon
        .args([
            "--vault",
            vault.to_str().expect("utf8"),
            "--source",
            src.to_str().expect("utf8"),
            "--rpo",
            "3600",
        ])
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("spawn limniumd");
    let deadline = Instant::now() + Duration::from_secs(15);
    let socket = limnium_cli::ipc::socket_path(&vault);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(100));
    }

    let hashes = limnium_cli::ipc::call(
        &vault,
        &limnium_cli::ipc::Request::Verify {
            sample: None,
            seed: 42,
            frames: false,
            scrub: Some("hashes".to_string()),
            percent: None,
            max_retrieval_gb: None,
            dry_run: false,
            repair: false,
        },
    )
    .expect("hashes over IPC");
    assert!(hashes.ok, "daemon hashes verify: {hashes:?}");
    let value = hashes.result.expect("hashes result");
    assert_eq!(value["mode"], "hashes", "{value}");
    assert_eq!(value["slabs_read"], 0, "{value}");
    assert_eq!(value["failed"].as_array().map(Vec::len), Some(0), "{value}");

    let sample = limnium_cli::ipc::call(
        &vault,
        &limnium_cli::ipc::Request::Verify {
            sample: None,
            seed: 9,
            frames: false,
            scrub: Some("sample".to_string()),
            percent: Some(100.0),
            max_retrieval_gb: None,
            dry_run: false,
            repair: false,
        },
    )
    .expect("sample over IPC");
    assert!(sample.ok, "daemon sample verify: {sample:?}");
    let value = sample.result.expect("sample result");
    assert_eq!(value["mode"], "sample", "{value}");
    assert!(
        value["verified"].as_u64().unwrap_or(0) >= 1,
        "sample verifies drops: {value}"
    );

    let status = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Status)
        .expect("status over IPC");
    assert!(status.ok, "status: {status:?}");
    let status = status.result.expect("status result");
    assert_eq!(
        status["health"]["scrub_mode"], "sample",
        "status reflects the last scrub mode: {status}"
    );

    let _ = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Shutdown);
    let _ = child.wait();
}

#[test]
fn cli_verify_deep_repair_emits_engine_deep_report() {
    let work = workdir("deep");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    backup_source(&work, &vault, "src", &[2, 5]);

    run_bin(&["parity", "create", "--k", "4", "--m", "2"], &vault);
    let mut slabs = slab_files(&vault);
    slabs.sort();
    let target = slabs.first().expect("vault slab");
    let original = std::fs::read(target).expect("read slab");
    let mut damaged = original.clone();
    let mid = damaged.len() / 2;
    damaged[mid] ^= 0xFF;
    std::fs::write(target, &damaged).expect("corrupt slab");

    // Read-only deep verify: detected, planned, slab untouched, engine
    // report shape present.
    let report = run_json(&["verify", "--deep", "--json"], &vault);
    assert_eq!(report["mode"], "full", "{report}");
    let deep = &report["deep"];
    assert_eq!(deep["version"], 1, "{report}");
    assert_eq!(deep["mode"], "full", "{report}");
    assert_eq!(deep["read_only"], true, "{report}");
    assert_eq!(deep["slabs_repaired"], 0, "{report}");
    assert_eq!(deep["slabs_unrepairable"], 0, "{report}");
    assert_eq!(deep["issues"].as_array().map(Vec::len), Some(1), "{report}");
    assert_eq!(deep["issues"][0]["problem"], "corrupt", "{report}");
    assert_eq!(deep["issues"][0]["status"], "planned", "{report}");
    assert_eq!(
        std::fs::read(target).expect("slab"),
        damaged,
        "read-only deep verify must not write"
    );
    assert!(
        report["failed"].as_array().is_some_and(|f| !f.is_empty()),
        "bitrot reported: {report}"
    );

    // Deep repair: engine rebuilds the slab byte-identically.
    let fixed = run_json(&["verify", "--deep", "--repair", "--json"], &vault);
    let deep = &fixed["deep"];
    assert_eq!(deep["read_only"], false, "{fixed}");
    assert_eq!(deep["slabs_repaired"], 1, "{fixed}");
    assert_eq!(deep["slabs_unrepairable"], 0, "{fixed}");
    assert_eq!(deep["issues"][0]["status"], "repaired", "{fixed}");
    assert_eq!(
        std::fs::read(target).expect("repaired slab"),
        original,
        "repaired slab is byte-identical"
    );
    assert_eq!(fixed["repaired"]["repaired"], 1, "{fixed}");
    assert_eq!(
        fixed["repaired"]["failed"].as_array().map(Vec::len),
        Some(0),
        "{fixed}"
    );

    // Deterministic sampled deep pass reports engine sampled mode.
    let sampled = run_json(
        &[
            "verify", "--deep", "--sample", "1", "--seed", "42", "--json",
        ],
        &vault,
    );
    let deep = &sampled["deep"];
    assert_eq!(deep["mode"], "sampled", "{sampled}");
    assert_eq!(deep["sample_seed"], 42, "{sampled}");
    assert_eq!(deep["sample_count"], 1, "{sampled}");
    assert_eq!(deep["drops_verified"], 1, "{sampled}");
    assert_eq!(
        deep["issues"].as_array().map(Vec::len),
        Some(0),
        "{sampled}"
    );

    // Human output mentions the deep summary.
    let out = run_bin(&["verify", "--deep"], &vault);
    let text = String::from_utf8_lossy(out.stdout.as_slice()).to_string();
    assert!(text.contains("deep:"), "human deep output: {text}");
}
