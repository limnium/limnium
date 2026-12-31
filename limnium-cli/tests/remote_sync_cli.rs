//! CLI acceptance for #271: network-first `sync` reads through the
//! engine remote locator transport over provider mirrors — failover,
//! disk cache, fetch budgets, `--json` attempts/classes, config/CLI
//! controls, logs, and alert-center records.

#[path = "../../limnium-core/tests/common/mod.rs"]
mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::MockWebDav;
use limnium_core::provider_route::{ProviderConfig, ProviderEndpoint, ProviderTransport};
use limnium_core::webdav_client::{WebDavCredentialRef, WebDavTransport};

const USER_ENV: &str = "LIMNIUM_CLI_TEST_REMOTE_DAV_USER";
const PASS_ENV: &str = "LIMNIUM_CLI_TEST_REMOTE_DAV_PASS";
const PASS_VALUE: &str = "cli-remote-secret-value";

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let dir = base.join(format!(
        "limnium-cli-remote-{}-{name}-{n}",
        std::process::id()
    ));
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

fn run_cli(args: &[&str], vault: &Path, envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_limnium"));
    cmd.args(args).env("LIMNIUM_VAULT", vault);
    for (key, value) in envs {
        cmd.env(key, value);
    }
    cmd.output().expect("spawn limnium")
}

fn run_ok(args: &[&str], vault: &Path, envs: &[(&str, &str)]) -> Output {
    let out = run_cli(args, vault, envs);
    assert!(
        out.status.success(),
        "`limnium {}` failed ({}):\nstdout: {}\nstderr: {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    out
}

fn json_output(out: &Output) -> serde_json::Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
        panic!(
            "expected JSON output ({error}): {}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn run_json(args: &[&str], vault: &Path, envs: &[(&str, &str)]) -> serde_json::Value {
    json_output(&run_ok(args, vault, envs))
}

fn payload(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn envs() -> [(&'static str, &'static str); 2] {
    [(USER_ENV, "davuser"), (PASS_ENV, PASS_VALUE)]
}

fn webdav_endpoint(id: &str, mock: &MockWebDav) -> ProviderEndpoint {
    ProviderEndpoint {
        id: id.to_string(),
        transport: ProviderTransport::WebDav(WebDavTransport {
            endpoint: mock.endpoint().to_string(),
            prefix: "slabs/".to_string(),
            credentials: WebDavCredentialRef {
                username_env: USER_ENV.to_string(),
                password_env: PASS_ENV.to_string(),
                credentials_file: None,
                profile: None,
            },
            max_attempts: 1,
            retry_delay_ms: 0,
        }),
        latency_ms: 0,
        storage_class: None,
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_sync_remote_failover_cache_budget_config_and_alerts() {
    let work = workdir("remote");
    let _guard = Guard(work.clone());
    let primary = MockWebDav::start_with_auth("davuser", PASS_VALUE);
    let mirror = MockWebDav::start_with_auth("davuser", PASS_VALUE);
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let big1 = payload(320_000, 3);
    let big2 = payload(300_000, 7);
    std::fs::write(src.join("big.bin"), &big1).expect("big1");
    std::fs::write(src.join("note.txt"), b"first snapshot").expect("note1");

    let envs = envs();
    run_json(&["init", "--json"], &vault, &envs);
    run_json(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "one",
            "--json",
        ],
        &vault,
        &envs,
    );
    std::fs::write(src.join("big.bin"), &big2).expect("big2");
    std::fs::write(src.join("note.txt"), b"second snapshot").expect("note2");
    run_json(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "two",
            "--json",
        ],
        &vault,
        &envs,
    );

    // Two WebDAV mirrors; one request per HTTP call so the engine's
    // retry bound is exercised directly.
    let config = ProviderConfig {
        providers: vec![
            webdav_endpoint("primary", &primary),
            webdav_endpoint("mirror", &mirror),
        ],
        allow_archive: false,
        limits: limnium_core::RateLimitConfig::default(),
    };
    config.save(&vault).expect("providers.json");
    let placed = run_json(
        &[
            "provider",
            "place",
            "--providers",
            "primary,mirror",
            "--json",
        ],
        &vault,
        &envs,
    );
    assert!(
        placed["slabs"].as_u64().unwrap_or(0) > 0,
        "slabs placed: {placed}"
    );
    assert!(!primary.object_keys().is_empty(), "primary uploaded");
    assert!(!mirror.object_keys().is_empty(), "mirror uploaded");

    // Manifest-only peer: remove every local slab sidecar.
    let mut removed = 0usize;
    for entry in std::fs::read_dir(&vault).expect("vault dir").flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("slab-")
            && Path::new(&name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("bin"))
        {
            std::fs::remove_file(entry.path()).expect("remove local slab");
            removed += 1;
        }
    }
    assert!(removed > 0, "local slab sidecars removed");

    // --- 1. Failing primary: failover to the mirror; JSON records the
    //        attempts and classes, stderr logs them, alerts record them.
    primary.fail_next(500, 100_000);
    let dest_failover = work.join("dest-failover");
    let out = run_ok(
        &[
            "sync",
            "--from",
            "1",
            "--to",
            "2",
            dest_failover.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &envs,
    );
    let value = json_output(&out);
    assert_eq!(
        std::fs::read(dest_failover.join("big.bin")).expect("big"),
        big2
    );
    assert_eq!(
        std::fs::read(dest_failover.join("note.txt")).expect("note"),
        b"second snapshot"
    );
    let remote = &value["remote"];
    assert_eq!(remote["failover"], true, "{remote}");
    assert!(remote["final_error_class"].is_null(), "{remote}");
    let attempts = remote["locator_attempts"].as_array().expect("attempts");
    let failed: Vec<&serde_json::Value> = attempts
        .iter()
        .filter(|attempt| attempt["ok"] != true)
        .collect();
    assert!(!failed.is_empty(), "{remote}");
    let mut failed_locators = BTreeSet::new();
    for attempt in &failed {
        assert_eq!(attempt["class"], "unavailable", "{attempt}");
        let locator = attempt["locator"].as_str().expect("locator");
        assert!(locator.starts_with("provider:primary/"), "{locator}");
        failed_locators.insert(locator.to_string());
    }
    assert_eq!(
        failed.len(),
        failed_locators.len() * 2,
        "default max_attempts_per_locator=2 retries the primary once per slab read: {remote}"
    );
    assert!(
        attempts.iter().any(|attempt| {
            attempt["ok"] == true
                && attempt["locator"]
                    .as_str()
                    .is_some_and(|locator| locator.starts_with("provider:mirror/"))
        }),
        "{remote}"
    );
    assert_eq!(
        remote["locator_classes"]["unavailable"].as_u64(),
        Some(failed.len() as u64),
        "{remote}"
    );
    assert!(remote["bytes_fetched"].as_u64().unwrap_or(0) > 0);
    assert_eq!(remote["cache_max_bytes"], 67_108_864u64, "{remote}");
    assert_eq!(remote["max_attempts_per_locator"], 2, "{remote}");
    assert_eq!(remote["remote_prefetch_frames"], 0, "{remote}");
    assert_eq!(remote["max_fetch_bytes"], 67_108_864u64, "{remote}");
    assert_eq!(remote["max_total_bytes"], 1_073_741_824u64, "{remote}");
    assert_eq!(
        remote["cache_dir"],
        vault.join("hydration/remote").to_string_lossy().as_ref(),
        "{remote}"
    );
    assert!(primary.request_count("GET") > 0, "primary was tried");
    assert!(mirror.request_count("GET") > 0, "mirror served the read");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("[unavailable]"), "{stderr}");
    assert!(
        stderr.contains("failed over to provider:mirror/"),
        "{stderr}"
    );

    let alerts = run_json(&["alerts", "list", "--json"], &vault, &envs);
    let list = alerts["alerts"].as_array().expect("alerts");
    let alert = list
        .iter()
        .find(|alert| alert["kind"] == "remote_read_failure")
        .expect("remote read alert");
    assert_eq!(alert["details"]["class"], "unavailable", "{alert}");
    assert_eq!(alert["details"]["failover"], true, "{alert}");
    assert_eq!(alert["details"]["snapshot"], 2, "{alert}");

    // --- 2. Repeat read: the disk cache serves every range with zero
    //        provider requests.
    primary.reset_requests();
    mirror.reset_requests();
    let cache_dir = vault.join("hydration/remote");
    assert!(
        std::fs::read_dir(&cache_dir)
            .expect("cache dir")
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().ends_with(".rmc")),
        "cache entries written"
    );
    let dest_cached = work.join("dest-cached");
    let out = run_ok(
        &[
            "sync",
            "--from",
            "1",
            "--to",
            "2",
            dest_cached.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &envs,
    );
    let value = json_output(&out);
    assert_eq!(
        std::fs::read(dest_cached.join("big.bin")).expect("big"),
        big2
    );
    let remote = &value["remote"];
    assert_eq!(
        remote["locator_attempts"].as_array().map(Vec::len),
        Some(0),
        "{remote}"
    );
    assert_eq!(remote["bytes_fetched"], 0, "{remote}");
    assert_eq!(remote["failover"], false, "{remote}");
    assert!(
        primary.requests().is_empty(),
        "zero primary requests on cache hit: {:?}",
        primary.requests()
    );
    assert!(
        mirror.requests().is_empty(),
        "zero mirror requests on cache hit: {:?}",
        mirror.requests()
    );

    // --- 3. Budget refusal: over-budget read fails closed with
    //        budget_exhausted and zero transport requests.
    let dest_budget = work.join("dest-budget");
    let budget_cache = work.join("cache-budget");
    let out = run_cli(
        &[
            "sync",
            "--from",
            "1",
            "--to",
            "2",
            dest_budget.to_str().expect("utf8"),
            "--json",
            "--max-total-bytes",
            "1KiB",
            "--cache-dir",
            budget_cache.to_str().expect("utf8"),
        ],
        &vault,
        &envs,
    );
    assert!(!out.status.success(), "budget refusal must exit non-zero");
    let value = json_output(&out);
    assert_eq!(value["ok"], false, "{value}");
    assert_eq!(value["error_class"], "budget_exhausted", "{value}");
    let remote = &value["remote"];
    assert_eq!(remote["final_error_class"], "budget_exhausted", "{remote}");
    assert_eq!(remote["max_total_bytes"], 1024, "{remote}");
    assert!(
        remote["locator_classes"]["budget_exhausted"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "{remote}"
    );
    assert_eq!(
        remote["locator_attempts"].as_array().map(Vec::len),
        Some(0),
        "{remote}"
    );
    assert!(
        primary.requests().is_empty(),
        "budget refusal precedes transport"
    );
    assert!(
        mirror.requests().is_empty(),
        "budget refusal precedes transport"
    );
    let alerts = run_json(&["alerts", "list", "--json"], &vault, &envs);
    let list = alerts["alerts"].as_array().expect("alerts");
    assert!(
        list.iter().any(|alert| {
            alert["kind"] == "remote_read_failure"
                && alert["details"]["class"] == "budget_exhausted"
        }),
        "{alerts}"
    );

    // --- 4. Config file controls + CLI override.
    std::fs::write(
        vault.join("vault.toml"),
        "[remote]\n\
         cache_dir = \"remote-cache\"\n\
         cache_max_bytes = 1048576\n\
         remote_prefetch_frames = 3\n\
         max_attempts_per_locator = 1\n\
         max_fetch_bytes = 2097152\n\
         max_total_bytes = 16777216\n",
    )
    .expect("vault.toml");
    let dest_cfg = work.join("dest-config");
    let out = run_ok(
        &[
            "sync",
            "--from",
            "1",
            "--to",
            "2",
            dest_cfg.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &envs,
    );
    let value = json_output(&out);
    let remote = &value["remote"];
    assert_eq!(remote["cache_max_bytes"], 1_048_576u64, "{remote}");
    assert_eq!(remote["remote_prefetch_frames"], 3, "{remote}");
    assert_eq!(remote["max_attempts_per_locator"], 1, "{remote}");
    assert_eq!(remote["max_fetch_bytes"], 2_097_152u64, "{remote}");
    assert_eq!(remote["max_total_bytes"], 16_777_216u64, "{remote}");
    assert_eq!(
        remote["cache_dir"],
        vault.join("remote-cache").to_string_lossy().as_ref(),
        "{remote}"
    );
    assert_eq!(std::fs::read(dest_cfg.join("big.bin")).expect("big"), big2);
    let attempts = remote["locator_attempts"].as_array().expect("attempts");
    let failed: Vec<&serde_json::Value> = attempts
        .iter()
        .filter(|attempt| attempt["ok"] != true)
        .collect();
    let mut failed_locators = BTreeSet::new();
    for attempt in &failed {
        failed_locators.insert(attempt["locator"].as_str().expect("locator").to_string());
    }
    assert_eq!(
        failed.len(),
        failed_locators.len(),
        "max_attempts_per_locator=1 retries nothing: {remote}"
    );

    // CLI flags override the config file for this invocation.
    let cache_override = work.join("cache-override");
    let dest_override = work.join("dest-override");
    let out = run_ok(
        &[
            "sync",
            "--from",
            "1",
            "--to",
            "2",
            dest_override.to_str().expect("utf8"),
            "--json",
            "--cache-dir",
            cache_override.to_str().expect("utf8"),
            "--cache-max-bytes",
            "2MiB",
            "--remote-prefetch-frames",
            "1",
            "--max-attempts-per-locator",
            "2",
            "--max-fetch-bytes",
            "1MiB",
            "--max-total-bytes",
            "32MiB",
        ],
        &vault,
        &envs,
    );
    let value = json_output(&out);
    let remote = &value["remote"];
    assert_eq!(remote["cache_max_bytes"], 2_097_152u64, "{remote}");
    assert_eq!(remote["remote_prefetch_frames"], 1, "{remote}");
    assert_eq!(remote["max_attempts_per_locator"], 2, "{remote}");
    assert_eq!(remote["max_fetch_bytes"], 1_048_576u64, "{remote}");
    assert_eq!(remote["max_total_bytes"], 33_554_432u64, "{remote}");
    assert_eq!(
        remote["cache_dir"],
        cache_override.to_string_lossy().as_ref(),
        "{remote}"
    );

    // --no-cache disables the disk cache for the run.
    let dest_nocache = work.join("dest-nocache");
    let out = run_ok(
        &[
            "sync",
            "--from",
            "1",
            "--to",
            "2",
            dest_nocache.to_str().expect("utf8"),
            "--json",
            "--no-cache",
        ],
        &vault,
        &envs,
    );
    let value = json_output(&out);
    assert!(
        value["remote"]["cache_dir"].is_null(),
        "{}",
        value["remote"]
    );
    assert_eq!(
        std::fs::read(dest_nocache.join("big.bin")).expect("big"),
        big2
    );
}
