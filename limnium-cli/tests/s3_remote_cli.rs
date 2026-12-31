//! CLI acceptance for #281: `limnium sync --json` over `s3://` remote
//! locators with the engine `S3Locator` and `SigV4` signing — signed
//! reads against an in-process mock S3, session tokens, JSON locator
//! attempts/classes, cache and budget behaviour, credentials files,
//! config/flag overrides, the public anonymous path, and no secret
//! leakage in output.

#[path = "../../limnium-core/tests/common/mod.rs"]
mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::{MockS3, MockSigV4};
use limnium_core::Vault;

const ACCESS_KEY: &str = "AKIACLIS3ACCESS0001";
const SECRET_KEY: &str = "cli-s3-secret-access-key-0001";
const SESSION_TOKEN: &str = "cli-s3-session-token-0001";
const REGION: &str = "us-east-1";
const BUCKET: &str = "cli-private-bucket";

const AWS_ENV: [&str; 9] = [
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AWS_ENDPOINT_URL_S3",
    "AWS_ENDPOINT_URL",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_PROFILE",
];

struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_cli(args: &[&str], vault: &Path, envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_limnium"));
    cmd.args(args).env("LIMNIUM_VAULT", vault);
    for key in AWS_ENV {
        cmd.env_remove(key);
    }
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

struct Fixture {
    work: PathBuf,
    vault: PathBuf,
    mock: MockS3,
    big2: Vec<u8>,
}

fn expectation(region: &str, session_token: Option<&str>) -> MockSigV4 {
    MockSigV4 {
        access_key: ACCESS_KEY.to_string(),
        secret_key: SECRET_KEY.to_string(),
        region: region.to_string(),
        session_token: session_token.map(str::to_string),
    }
}

/// Create a two-snapshot vault with the CLI, move every slab to the
/// mock S3 (no local `file:` sidecar in the index), and return it.
fn fixture(name: &str, private: Option<MockSigV4>, failover: bool) -> Fixture {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let work = base.join(format!("limnium-cli-s3-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).expect("workdir");
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let mock = MockS3::start();
    if let Some(expectation) = private {
        mock.require_sigv4(expectation);
    }
    let big1 = payload(320_000, 3);
    let big2 = payload(300_000, 7);
    std::fs::write(src.join("big.bin"), &big1).expect("big1");
    std::fs::write(src.join("note.txt"), b"first snapshot").expect("note1");
    run_json(&["init", "--json"], &vault, &[]);
    run_json(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "one",
            "--json",
        ],
        &vault,
        &[],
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
        &[],
    );

    let mut handle = Vault::open(&vault).expect("open vault");
    let records: Vec<_> = handle
        .slab_locators()
        .into_iter()
        .map(|(slab_id, locators, _)| (slab_id, locators))
        .collect();
    assert!(!records.is_empty(), "vault has slabs");
    for (slab_id, locators) in records {
        let local = locators
            .iter()
            .find_map(|uri| uri.strip_prefix("file:"))
            .expect("local slab sidecar locator")
            .to_string();
        let bytes = std::fs::read(vault.join(&local)).expect("read local slab");
        let key = format!("slabs/{local}");
        mock.put_object(BUCKET, &key, &bytes);
        let mut s3_locators = Vec::new();
        if failover {
            s3_locators.push(format!("s3://missing-bucket/{key}"));
        }
        s3_locators.push(format!("s3://{BUCKET}/{key}"));
        handle
            .set_slab_placement(&slab_id, s3_locators, None)
            .expect("point slab at mock S3");
    }
    drop(handle);

    Fixture {
        work,
        vault,
        mock,
        big2,
    }
}

fn assert_no_secret(out: &Output) {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for secret in [SECRET_KEY, SESSION_TOKEN] {
        assert!(!stdout.contains(secret), "secret leaked to stdout");
        assert!(!stderr.contains(secret), "secret leaked to stderr");
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_sync_signed_s3_records_json_attempts_cache_and_budget() {
    let f = fixture(
        "signed",
        Some(expectation(REGION, Some(SESSION_TOKEN))),
        false,
    );
    let _guard = Guard(f.work.clone());
    let endpoint = f.mock.endpoint().to_string();
    let envs: [(&str, &str); 5] = [
        ("AWS_ACCESS_KEY_ID", ACCESS_KEY),
        ("AWS_SECRET_ACCESS_KEY", SECRET_KEY),
        ("AWS_SESSION_TOKEN", SESSION_TOKEN),
        ("AWS_REGION", REGION),
        ("AWS_ENDPOINT_URL_S3", endpoint.as_str()),
    ];

    // --- 1. Signed read: JSON records attempts/classes and no secrets.
    let dest = f.work.join("dest");
    let out = run_ok(
        &[
            "sync",
            "--from",
            "1",
            "--to",
            "2",
            dest.to_str().expect("utf8"),
            "--json",
        ],
        &f.vault,
        &envs,
    );
    assert_no_secret(&out);
    let value = json_output(&out);
    assert_eq!(std::fs::read(dest.join("big.bin")).expect("big"), f.big2);
    assert_eq!(
        std::fs::read(dest.join("note.txt")).expect("note"),
        b"second snapshot"
    );
    let remote = &value["remote"];
    assert_eq!(remote["s3_signed"], true, "{remote}");
    assert_eq!(remote["s3_region"], REGION, "{remote}");
    assert_eq!(remote["s3_endpoint"], endpoint, "{remote}");
    assert!(remote["final_error_class"].is_null(), "{remote}");
    assert_eq!(remote["failover"], false, "{remote}");
    assert_eq!(
        remote["cache_dir"],
        f.vault.join("hydration/remote").to_string_lossy().as_ref(),
        "{remote}"
    );
    let attempts = remote["locator_attempts"].as_array().expect("attempts");
    assert!(!attempts.is_empty(), "{remote}");
    assert!(
        attempts.iter().all(|attempt| attempt["ok"] == true
            && attempt["class"] == "ok"
            && attempt["locator"]
                .as_str()
                .is_some_and(|locator| locator.starts_with("s3://cli-private-bucket/"))),
        "{remote}"
    );
    assert_eq!(
        remote["locator_classes"]["ok"].as_u64(),
        Some(attempts.len() as u64),
        "{remote}"
    );
    assert!(remote["bytes_fetched"].as_u64().unwrap_or(0) > 0);
    let requests = f.mock.requests();
    assert!(!requests.is_empty());
    assert!(requests.iter().all(|request| request
        .authorization
        .as_deref()
        .is_some_and(|auth| auth.starts_with("AWS4-HMAC-SHA256 "))));
    assert!(requests
        .iter()
        .all(|request| request.header("x-amz-security-token") == Some(SESSION_TOKEN)));
    assert!(requests.iter().all(|request| request.range.is_some()));

    // --- 2. Repeat read: disk cache serves everything, zero requests.
    f.mock.reset_requests();
    let dest_cached = f.work.join("dest-cached");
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
        &f.vault,
        &envs,
    );
    assert_no_secret(&out);
    let value = json_output(&out);
    let remote = &value["remote"];
    assert_eq!(
        remote["locator_attempts"].as_array().map(Vec::len),
        Some(0),
        "{remote}"
    );
    assert_eq!(remote["bytes_fetched"], 0, "{remote}");
    assert!(
        f.mock.requests().is_empty(),
        "cache hit makes zero mock S3 requests"
    );
    assert_eq!(
        std::fs::read(dest_cached.join("big.bin")).expect("big"),
        f.big2
    );

    // --- 3. Budget refusal: budget_exhausted, zero transport calls,
    //        alert record.
    let dest_budget = f.work.join("dest-budget");
    let budget_cache = f.work.join("cache-budget");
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
        &f.vault,
        &envs,
    );
    assert!(!out.status.success(), "budget refusal must exit non-zero");
    assert_no_secret(&out);
    let value = json_output(&out);
    assert_eq!(value["ok"], false, "{value}");
    assert_eq!(value["error_class"], "budget_exhausted", "{value}");
    let remote = &value["remote"];
    assert_eq!(remote["final_error_class"], "budget_exhausted", "{remote}");
    assert_eq!(
        remote["locator_attempts"].as_array().map(Vec::len),
        Some(0),
        "{remote}"
    );
    assert!(
        remote["locator_classes"]["budget_exhausted"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "{remote}"
    );
    assert!(
        f.mock.requests().is_empty(),
        "budget refusal precedes transport"
    );
    let alerts = run_json(&["alerts", "list", "--json"], &f.vault, &[]);
    let list = alerts["alerts"].as_array().expect("alerts");
    assert!(
        list.iter().any(|alert| {
            alert["kind"] == "remote_read_failure"
                && alert["details"]["class"] == "budget_exhausted"
        }),
        "{alerts}"
    );
}

#[test]
fn cli_sync_s3_failover_records_attempts_and_classes() {
    let f = fixture("failover", Some(expectation(REGION, None)), true);
    let _guard = Guard(f.work.clone());
    let endpoint = f.mock.endpoint().to_string();
    let envs: [(&str, &str); 4] = [
        ("AWS_ACCESS_KEY_ID", ACCESS_KEY),
        ("AWS_SECRET_ACCESS_KEY", SECRET_KEY),
        ("AWS_REGION", REGION),
        ("AWS_ENDPOINT_URL_S3", endpoint.as_str()),
    ];
    let dest = f.work.join("dest");
    let out = run_ok(
        &[
            "sync",
            "--from",
            "1",
            "--to",
            "2",
            dest.to_str().expect("utf8"),
            "--json",
            "--no-cache",
        ],
        &f.vault,
        &envs,
    );
    assert_no_secret(&out);
    let value = json_output(&out);
    assert_eq!(std::fs::read(dest.join("big.bin")).expect("big"), f.big2);
    let remote = &value["remote"];
    assert_eq!(remote["failover"], true, "{remote}");
    assert!(remote["final_error_class"].is_null(), "{remote}");
    let attempts = remote["locator_attempts"].as_array().expect("attempts");
    assert!(
        attempts.iter().any(|attempt| attempt["ok"] != true
            && attempt["class"] == "not_found"
            && attempt["locator"]
                .as_str()
                .is_some_and(|locator| locator.starts_with("s3://missing-bucket/"))),
        "{remote}"
    );
    assert!(
        attempts.iter().any(|attempt| attempt["ok"] == true
            && attempt["locator"]
                .as_str()
                .is_some_and(|locator| locator.starts_with("s3://cli-private-bucket/"))),
        "{remote}"
    );
    assert!(
        remote["locator_classes"]["not_found"].as_u64().unwrap_or(0) >= 1,
        "{remote}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("[not_found]"), "{stderr}");
    assert!(
        stderr.contains("failed over to s3://"),
        "failover logged: {stderr}"
    );
    let alerts = run_json(&["alerts", "list", "--json"], &f.vault, &[]);
    let list = alerts["alerts"].as_array().expect("alerts");
    assert!(
        list.iter().any(|alert| {
            alert["kind"] == "remote_read_failure" && alert["details"]["class"] == "not_found"
        }),
        "{alerts}"
    );
}

#[test]
fn cli_sync_config_and_flags_supply_credentials_and_region_without_env() {
    let f = fixture(
        "config-flags",
        Some(expectation("eu-west-1", Some(SESSION_TOKEN))),
        false,
    );
    let _guard = Guard(f.work.clone());
    let endpoint = f.mock.endpoint().to_string();
    let creds_path = f.work.join("aws-credentials");
    std::fs::write(
        &creds_path,
        format!(
            "[backup]\n\
             aws_access_key_id = {ACCESS_KEY}\n\
             aws_secret_access_key = {SECRET_KEY}\n\
             aws_session_token = {SESSION_TOKEN}\n"
        ),
    )
    .expect("credentials file");

    // --- vault.toml [remote] supplies endpoint, region, and the
    //     credentials-file path/profile; no AWS_* env is set.
    std::fs::write(
        f.vault.join("vault.toml"),
        format!(
            "[remote]\n\
             s3_endpoint = \"{endpoint}\"\n\
             s3_region = \"eu-west-1\"\n\
             s3_credentials_file = \"{}\"\n\
             s3_profile = \"backup\"\n",
            creds_path.display()
        ),
    )
    .expect("vault.toml");
    let dest = f.work.join("dest-config");
    let out = run_ok(
        &[
            "sync",
            "--from",
            "1",
            "--to",
            "2",
            dest.to_str().expect("utf8"),
            "--json",
            "--no-cache",
        ],
        &f.vault,
        &[],
    );
    assert_no_secret(&out);
    let value = json_output(&out);
    assert_eq!(std::fs::read(dest.join("big.bin")).expect("big"), f.big2);
    let remote = &value["remote"];
    assert_eq!(remote["s3_signed"], true, "{remote}");
    assert_eq!(remote["s3_region"], "eu-west-1", "{remote}");
    assert_eq!(remote["s3_endpoint"], endpoint, "{remote}");
    assert!(f.mock.requests().iter().all(|request| {
        request.authorization.is_some()
            && request.header("x-amz-security-token") == Some(SESSION_TOKEN)
    }));

    // --- CLI flags override the config file (wrong region in config,
    //     overridden to the right one; endpoint/file/profile flags).
    std::fs::write(
        f.vault.join("vault.toml"),
        "[remote]\ns3_region = \"us-east-1\"\n",
    )
    .expect("vault.toml override");
    f.mock.reset_requests();
    let dest_flags = f.work.join("dest-flags");
    let out = run_ok(
        &[
            "sync",
            "--from",
            "1",
            "--to",
            "2",
            dest_flags.to_str().expect("utf8"),
            "--json",
            "--no-cache",
            "--s3-region",
            "eu-west-1",
            "--s3-endpoint",
            endpoint.as_str(),
            "--s3-credentials-file",
            creds_path.to_str().expect("utf8"),
            "--s3-credentials-profile",
            "backup",
        ],
        &f.vault,
        &[],
    );
    assert_no_secret(&out);
    let value = json_output(&out);
    assert_eq!(
        std::fs::read(dest_flags.join("big.bin")).expect("big"),
        f.big2
    );
    let remote = &value["remote"];
    assert_eq!(remote["s3_signed"], true, "{remote}");
    assert_eq!(remote["s3_region"], "eu-west-1", "{remote}");
    assert_eq!(remote["s3_endpoint"], endpoint, "{remote}");
    assert!(!f.mock.requests().is_empty());
}

#[test]
fn cli_sync_missing_credentials_and_public_anonymous_path() {
    // --- Private bucket, no credentials: helpful error, no secrets.
    {
        let f = fixture("missing-creds", Some(expectation(REGION, None)), false);
        let _guard = Guard(f.work.clone());
        let endpoint = f.mock.endpoint().to_string();
        let envs = [("AWS_ENDPOINT_URL_S3", endpoint.as_str())];
        let dest = f.work.join("dest");
        let out = run_cli(
            &[
                "sync",
                "--from",
                "1",
                "--to",
                "2",
                dest.to_str().expect("utf8"),
                "--json",
                "--no-cache",
            ],
            &f.vault,
            &envs,
        );
        assert!(!out.status.success(), "private bucket needs credentials");
        assert_no_secret(&out);
        let value = json_output(&out);
        assert_eq!(value["ok"], false, "{value}");
        assert_eq!(value["error_class"], "corrupt", "{value}");
        let error = value["error"].as_str().expect("error text");
        assert!(error.contains("no AWS credentials"), "{error}");
        assert!(error.contains("AWS_ACCESS_KEY_ID"), "{error}");
        assert!(error.contains("s3_credentials_file"), "{error}");
        let remote = &value["remote"];
        assert_eq!(remote["s3_signed"], false, "{remote}");
        assert_eq!(remote["final_error_class"], "corrupt", "{remote}");
        assert!(
            remote["locator_attempts"]
                .as_array()
                .expect("attempts")
                .iter()
                .all(|attempt| attempt["class"] == "corrupt"),
            "{remote}"
        );
        let requests = f.mock.requests();
        assert!(!requests.is_empty());
        assert!(requests
            .iter()
            .all(|request| request.authorization.is_none()));
    }

    // --- Public bucket, no credentials: unsigned anonymous read works.
    {
        let f = fixture("public", None, false);
        let _guard = Guard(f.work.clone());
        let endpoint = f.mock.endpoint().to_string();
        let envs = [("AWS_ENDPOINT_URL_S3", endpoint.as_str())];
        let dest = f.work.join("dest");
        let out = run_ok(
            &[
                "sync",
                "--from",
                "1",
                "--to",
                "2",
                dest.to_str().expect("utf8"),
                "--json",
                "--no-cache",
            ],
            &f.vault,
            &envs,
        );
        let value = json_output(&out);
        assert_eq!(std::fs::read(dest.join("big.bin")).expect("big"), f.big2);
        let remote = &value["remote"];
        assert_eq!(remote["s3_signed"], false, "{remote}");
        assert!(remote["final_error_class"].is_null(), "{remote}");
        let requests = f.mock.requests();
        assert!(!requests.is_empty());
        assert!(
            requests
                .iter()
                .all(|request| request.authorization.is_none()
                    && request.header("x-amz-security-token").is_none()),
            "public path stays unsigned"
        );
    }
}
