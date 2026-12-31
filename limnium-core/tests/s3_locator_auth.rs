//! Remote reads over `s3://` locators with the engine `S3Locator` and
//! AWS `SigV4` signing (#281): signed range GETs against an in-process
//! mock S3 that validates the signature, session tokens, public-bucket
//! anonymous reads, missing-credential errors, credential files,
//! failover across `s3://` replicas, fetch budgets and the disk cache.

mod common;

use std::io::Read as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use common::{MockS3, MockSigV4};
use limnifs_core::fetch::{classify_locator_error, Locator as _, RemoteErrorClass};
use limnifs_core::read::{ImageReader, ReadConfig, RemoteFetchBudget, RemoteLocatorEndpoints};
use limnium_core::provider_route::ProviderRouter;
use limnium_core::remote_read::{
    remote_multi_locator, snapshot_remote_manifest, RemoteReadConfig, RemoteReadReport,
    RemoteReader,
};
use limnium_core::{SnapshotOptions, Vault};

const ACCESS_KEY: &str = "AKIATESTACCESSKEY0001";
const SECRET_KEY: &str = "test-secret-access-key-value-0001";
const SESSION_TOKEN: &str = "test-session-token-value-0001";
const REGION: &str = "us-east-1";
const BUCKET: &str = "private-bucket";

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

static ENV_LOCK: Mutex<()> = Mutex::new(());

/// Serialises tests that mutate the standard `AWS_*` environment
/// variables and restores them on drop.
struct EnvGuard {
    _lock: MutexGuard<'static, ()>,
    saved: Vec<(&'static str, Option<String>)>,
}

impl EnvGuard {
    fn clean() -> Self {
        let lock = ENV_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let saved = AWS_ENV
            .iter()
            .map(|key| (*key, std::env::var(key).ok()))
            .collect();
        for key in AWS_ENV {
            std::env::remove_var(key);
        }
        Self { _lock: lock, saved }
    }

    fn set(key: &str, value: &str) {
        std::env::set_var(key, value);
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, value) in &self.saved {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
    }
}

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-s3-locator-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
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

fn expectation(session_token: Option<&str>) -> MockSigV4 {
    MockSigV4 {
        access_key: ACCESS_KEY.to_string(),
        secret_key: SECRET_KEY.to_string(),
        region: REGION.to_string(),
        session_token: session_token.map(str::to_string),
    }
}

struct Fixture {
    work: PathBuf,
    vault_dir: PathBuf,
    mock: MockS3,
    snapshot2: Vec<u8>,
}

/// Build a two-snapshot vault whose slabs live only as `s3://` locators
/// on the in-process mock (no local `file:` sidecars in the index).
/// `private` installs `SigV4` validation on the mock; `failover_prefix`
/// prepends a missing-bucket `s3://` replica to every slab's locators.
fn fixture(name: &str, private: Option<MockSigV4>, failover_prefix: bool) -> Fixture {
    let work = workdir(name);
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&vault_dir).expect("vault dir");
    std::fs::create_dir_all(&src).expect("src");
    let mock = MockS3::start();
    if let Some(expectation) = private {
        mock.require_sigv4(expectation);
    }

    let big = payload(320_000, 0x1111_2222_3333_4444);
    std::fs::write(src.join("big.bin"), &big).expect("big");
    std::fs::write(src.join("note.txt"), b"first snapshot").expect("note");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    vault
        .snapshot(&src, "one", &SnapshotOptions::default())
        .expect("snapshot 1");
    let second = payload(300_000, 0x5555_6666_7777_8888);
    std::fs::write(src.join("big.bin"), &second).expect("big 2");
    std::fs::write(src.join("note.txt"), b"second snapshot").expect("note 2");
    vault
        .snapshot(&src, "two", &SnapshotOptions::default())
        .expect("snapshot 2");

    let records: Vec<(limnifs_format::SlabId, Vec<String>)> = vault
        .slab_locators()
        .into_iter()
        .map(|(slab_id, locators, _)| (slab_id, locators))
        .collect();
    assert!(!records.is_empty(), "vault has slabs");
    for (slab_id, locators) in records {
        let local = locators
            .iter()
            .find_map(|uri| limnifs_core::locator::local_sidecar_name(uri).ok())
            .expect("local slab sidecar locator")
            .to_string();
        let bytes = std::fs::read(vault_dir.join(&local)).expect("read local slab");
        let key = format!("slabs/{local}");
        mock.put_object(BUCKET, &key, &bytes);
        let mut s3_locators = Vec::new();
        if failover_prefix {
            s3_locators.push(format!("s3://missing-bucket/{key}"));
        }
        s3_locators.push(format!("s3://{BUCKET}/{key}"));
        vault
            .set_slab_placement(&slab_id, s3_locators, None)
            .expect("point slab at mock S3");
    }

    Fixture {
        work,
        vault_dir,
        mock,
        snapshot2: second,
    }
}

fn config(work: &std::path::Path, cache: &str) -> RemoteReadConfig {
    RemoteReadConfig {
        cache_dir: Some(work.join(cache)),
        ..RemoteReadConfig::default()
    }
}

fn assert_attempt_classes(report: &RemoteReadReport) {
    assert!(
        !report.locator_attempts.is_empty(),
        "expected recorded locator attempts: {report:?}"
    );
    for attempt in &report.locator_attempts {
        let expected = if attempt.ok {
            "ok"
        } else {
            attempt.class.as_str()
        };
        assert_eq!(attempt.class, expected, "{attempt:?}");
        if !attempt.ok {
            assert_eq!(attempt.bytes, 0, "{attempt:?}");
            assert!(attempt.error.is_some(), "{attempt:?}");
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn signed_range_reads_use_env_credentials_cache_and_budget() {
    let _env = EnvGuard::clean();
    EnvGuard::set("AWS_ACCESS_KEY_ID", ACCESS_KEY);
    EnvGuard::set("AWS_SECRET_ACCESS_KEY", SECRET_KEY);
    EnvGuard::set("AWS_REGION", REGION);
    let f = fixture("signed-env", Some(expectation(None)), false);
    let mut vault = Vault::open(&f.vault_dir).expect("open");

    // 1. Signed range GETs against the SigV4-validating mock succeed,
    //    respecting the disk cache and byte budget.
    let mut cfg = config(&f.work, "cache");
    cfg.s3_endpoint = Some(f.mock.endpoint().to_string());
    let reader = RemoteReader::new(cfg.clone());
    let dest = f.work.join("dest");
    let report = reader
        .sync(&mut vault, 1, 2, &dest, false)
        .expect("signed read through s3 locator");
    assert_eq!(
        std::fs::read(dest.join("big.bin")).expect("big"),
        f.snapshot2
    );
    assert_eq!(
        std::fs::read(dest.join("note.txt")).expect("note"),
        b"second snapshot"
    );
    let remote = report.remote.clone();
    assert_attempt_classes(&remote);
    assert!(remote.s3_signed, "{remote:?}");
    assert_eq!(remote.s3_region.as_deref(), Some(REGION), "{remote:?}");
    assert_eq!(
        remote.s3_endpoint.as_deref(),
        Some(f.mock.endpoint()),
        "{remote:?}"
    );
    assert!(remote.final_error_class.is_none(), "{remote:?}");
    assert!(
        remote
            .locator_attempts
            .iter()
            .all(|attempt| attempt.ok && attempt.locator.starts_with("s3://private-bucket/")),
        "{remote:?}"
    );
    assert!(remote.bytes_fetched > 0, "{remote:?}");
    let requests = f.mock.requests();
    assert!(!requests.is_empty(), "mock saw signed requests");
    assert!(
        requests.iter().all(|request| request
            .authorization
            .as_deref()
            .is_some_and(|auth| auth.starts_with("AWS4-HMAC-SHA256 "))),
        "every request carries SigV4 Authorization"
    );
    assert!(
        requests
            .iter()
            .all(|request| request.header("x-amz-security-token").is_none()),
        "no session token header without AWS_SESSION_TOKEN"
    );
    assert!(
        requests.iter().all(|request| request.range.is_some()),
        "slab reads are ranged GETs"
    );

    // 2. Repeat read: everything comes from the disk cache with zero
    //    mock requests and zero bytes fetched.
    f.mock.reset_requests();
    let reader = RemoteReader::new(cfg);
    let dest_cached = f.work.join("dest-cached");
    let report = reader
        .sync(&mut vault, 1, 2, &dest_cached, false)
        .expect("cached read");
    assert_eq!(
        std::fs::read(dest_cached.join("big.bin")).expect("big"),
        f.snapshot2
    );
    let remote = report.remote;
    assert!(remote.locator_attempts.is_empty(), "{remote:?}");
    assert_eq!(remote.bytes_fetched, 0, "{remote:?}");
    assert!(
        f.mock.requests().is_empty(),
        "cache hit makes zero mock S3 requests"
    );

    // 3. Budget refusal happens before any transport call.
    let tight = RemoteReadConfig {
        max_total_bytes: 1024,
        s3_endpoint: Some(f.mock.endpoint().to_string()),
        ..config(&f.work, "cache-budget")
    };
    let reader = RemoteReader::new(tight);
    let dest_budget = f.work.join("dest-budget");
    let error = reader
        .sync(&mut vault, 1, 2, &dest_budget, false)
        .expect_err("over-budget read fails closed");
    assert!(error.to_string().contains("budget"), "{error}");
    let remote = reader.report();
    assert_eq!(
        remote.final_error_class.as_deref(),
        Some("budget_exhausted")
    );
    assert!(
        remote
            .locator_classes
            .get("budget_exhausted")
            .copied()
            .unwrap_or(0)
            >= 1,
        "{:?}",
        remote.locator_classes
    );
    assert!(
        f.mock.requests().is_empty(),
        "budget refusal precedes transport"
    );
}

#[test]
fn session_token_header_is_sent_and_signed() {
    let _env = EnvGuard::clean();
    EnvGuard::set("AWS_ACCESS_KEY_ID", ACCESS_KEY);
    EnvGuard::set("AWS_SECRET_ACCESS_KEY", SECRET_KEY);
    EnvGuard::set("AWS_SESSION_TOKEN", SESSION_TOKEN);
    EnvGuard::set("AWS_REGION", REGION);
    let f = fixture(
        "session-token",
        Some(expectation(Some(SESSION_TOKEN))),
        false,
    );
    let mut vault = Vault::open(&f.vault_dir).expect("open");
    let mut cfg = config(&f.work, "cache");
    cfg.s3_endpoint = Some(f.mock.endpoint().to_string());
    let reader = RemoteReader::new(cfg);
    let dest = f.work.join("dest");
    reader
        .sync(&mut vault, 1, 2, &dest, false)
        .expect("signed read with session token");
    assert_eq!(
        std::fs::read(dest.join("big.bin")).expect("big"),
        f.snapshot2
    );
    let requests = f.mock.requests();
    assert!(!requests.is_empty());
    for request in &requests {
        assert_eq!(
            request.header("x-amz-security-token"),
            Some(SESSION_TOKEN),
            "STS token header on the wire"
        );
        let auth = request.authorization.as_deref().expect("authorization");
        assert!(
            auth.contains("x-amz-security-token"),
            "session token is a signed header: {auth}"
        );
    }
    assert!(reader.report().s3_signed);
}

#[test]
fn rejected_signature_errors_cleanly_without_leaking_secrets() {
    let _env = EnvGuard::clean();
    EnvGuard::set("AWS_ACCESS_KEY_ID", ACCESS_KEY);
    EnvGuard::set("AWS_SECRET_ACCESS_KEY", "wrong-secret-value-9999");
    EnvGuard::set("AWS_REGION", REGION);
    let f = fixture("rejected", Some(expectation(None)), false);
    let mut vault = Vault::open(&f.vault_dir).expect("open");
    let mut cfg = config(&f.work, "cache");
    cfg.s3_endpoint = Some(f.mock.endpoint().to_string());
    let reader = RemoteReader::new(cfg);
    let dest = f.work.join("dest");
    let error = reader
        .sync(&mut vault, 1, 2, &dest, false)
        .expect_err("rejected signature fails the read");
    let remote = reader.report();
    assert_attempt_classes(&remote);
    assert_eq!(remote.final_error_class.as_deref(), Some("corrupt"));
    assert_eq!(
        remote.locator_classes.get("corrupt").copied(),
        Some(
            remote
                .locator_attempts
                .iter()
                .filter(|attempt| !attempt.ok)
                .count() as u64
        ),
        "{remote:?}"
    );
    let text = error.to_string();
    assert!(text.contains("signing was rejected"), "{text}");
    assert!(text.contains("AWS_ACCESS_KEY_ID"), "{text}");
    assert!(!text.contains("wrong-secret-value-9999"), "{text}");
    assert!(!text.contains(SECRET_KEY), "{text}");
    let json = serde_json::to_string(&remote).expect("report json");
    assert!(!json.contains("wrong-secret-value-9999"), "{json}");
    assert!(!json.contains(SECRET_KEY), "{json}");
    assert!(
        remote
            .locator_attempts
            .iter()
            .any(|attempt| attempt.locator.starts_with("s3://private-bucket/")),
        "{remote:?}"
    );
    // The mock saw signed requests and rejected every one (403).
    let requests = f.mock.requests();
    assert!(!requests.is_empty());
    assert!(requests
        .iter()
        .all(|request| request.authorization.is_some()));
}

#[test]
fn missing_credentials_on_private_bucket_gives_helpful_error() {
    let _env = EnvGuard::clean();
    let f = fixture("missing-creds", Some(expectation(None)), false);
    let mut vault = Vault::open(&f.vault_dir).expect("open");
    let mut cfg = config(&f.work, "cache");
    cfg.s3_endpoint = Some(f.mock.endpoint().to_string());
    let reader = RemoteReader::new(cfg);
    let dest = f.work.join("dest");
    let error = reader
        .sync(&mut vault, 1, 2, &dest, false)
        .expect_err("private bucket needs credentials");
    let remote = reader.report();
    assert_attempt_classes(&remote);
    assert_eq!(remote.final_error_class.as_deref(), Some("corrupt"));
    assert!(!remote.s3_signed, "{remote:?}");
    let text = error.to_string();
    assert!(text.contains("no AWS credentials"), "{text}");
    assert!(text.contains("AWS_ACCESS_KEY_ID"), "{text}");
    assert!(text.contains("AWS_SECRET_ACCESS_KEY"), "{text}");
    assert!(text.contains("s3_credentials_file"), "{text}");
    // Unsigned request was sent and rejected by the private mock.
    let requests = f.mock.requests();
    assert!(!requests.is_empty());
    assert!(requests
        .iter()
        .all(|request| request.authorization.is_none()));
    let json = serde_json::to_string(&remote).expect("report json");
    assert!(!json.contains(SECRET_KEY), "{json}");
}

#[test]
fn public_bucket_anonymous_path_remains_unsigned() {
    let _env = EnvGuard::clean();
    let f = fixture("public-anon", None, false);
    let mut vault = Vault::open(&f.vault_dir).expect("open");
    let mut cfg = config(&f.work, "cache");
    cfg.s3_endpoint = Some(f.mock.endpoint().to_string());
    let reader = RemoteReader::new(cfg);
    let dest = f.work.join("dest");
    let report = reader
        .sync(&mut vault, 1, 2, &dest, false)
        .expect("anonymous public-bucket read");
    assert_eq!(
        std::fs::read(dest.join("big.bin")).expect("big"),
        f.snapshot2
    );
    let remote = report.remote;
    assert_attempt_classes(&remote);
    assert!(!remote.s3_signed, "{remote:?}");
    assert!(remote.final_error_class.is_none(), "{remote:?}");
    assert!(
        remote
            .locator_attempts
            .iter()
            .all(|attempt| attempt.ok && attempt.locator.starts_with("s3://")),
        "{remote:?}"
    );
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

#[test]
fn rejected_first_replica_fails_over_to_signed_s3_replica() {
    let _env = EnvGuard::clean();
    EnvGuard::set("AWS_ACCESS_KEY_ID", ACCESS_KEY);
    EnvGuard::set("AWS_SECRET_ACCESS_KEY", SECRET_KEY);
    EnvGuard::set("AWS_REGION", REGION);
    let f = fixture("s3-failover", Some(expectation(None)), true);
    let mut vault = Vault::open(&f.vault_dir).expect("open");
    let mut cfg = config(&f.work, "cache");
    cfg.s3_endpoint = Some(f.mock.endpoint().to_string());
    let reader = RemoteReader::new(cfg);
    let dest = f.work.join("dest");
    let report = reader
        .sync(&mut vault, 1, 2, &dest, false)
        .expect("signed failover succeeds");
    assert_eq!(
        std::fs::read(dest.join("big.bin")).expect("big"),
        f.snapshot2
    );
    let remote = report.remote;
    assert_attempt_classes(&remote);
    assert!(remote.failover, "{remote:?}");
    assert!(remote.final_error_class.is_none(), "{remote:?}");
    assert!(
        remote.locator_attempts.iter().any(|attempt| {
            !attempt.ok
                && attempt.class == "not_found"
                && attempt.locator.starts_with("s3://missing-bucket/")
        }),
        "{remote:?}"
    );
    assert!(
        remote
            .locator_attempts
            .iter()
            .any(|attempt| { attempt.ok && attempt.locator.starts_with("s3://private-bucket/") }),
        "{remote:?}"
    );
    let requests = f.mock.requests();
    assert!(requests
        .iter()
        .any(|request| request.path.starts_with("/missing-bucket/")));
    assert!(requests
        .iter()
        .any(|request| request.path.starts_with("/private-bucket/")));
    assert!(requests
        .iter()
        .all(|request| request.authorization.is_some()));
}

#[test]
#[allow(clippy::too_many_lines)]
fn credentials_file_profile_and_env_indirection_sign_reads() {
    let _env = EnvGuard::clean();
    let f = fixture(
        "creds-file",
        Some(MockSigV4 {
            access_key: ACCESS_KEY.to_string(),
            secret_key: SECRET_KEY.to_string(),
            region: "eu-central-1".to_string(),
            session_token: Some(SESSION_TOKEN.to_string()),
        }),
        false,
    );
    let mut vault = Vault::open(&f.vault_dir).expect("open");
    let creds_path = f.work.join("credentials");
    std::fs::write(
        &creds_path,
        format!(
            "[default]\n\
             aws_access_key_id = {ACCESS_KEY}\n\
             aws_secret_access_key = {SECRET_KEY}\n\
             aws_session_token = {SESSION_TOKEN}\n"
        ),
    )
    .expect("credentials file");

    // Explicit config: credentials file + profile + region override
    // (no AWS_* credentials or region in the environment).
    let cfg = RemoteReadConfig {
        cache_dir: Some(f.work.join("cache-file")),
        s3_region: Some("eu-central-1".to_string()),
        s3_endpoint: Some(f.mock.endpoint().to_string()),
        s3_credentials_file: Some(creds_path.clone()),
        s3_profile: Some("default".to_string()),
        ..RemoteReadConfig::default()
    };
    let reader = RemoteReader::new(cfg);
    let dest = f.work.join("dest-file");
    let report = reader
        .sync(&mut vault, 1, 2, &dest, false)
        .expect("signed read from credentials file");
    assert_eq!(
        std::fs::read(dest.join("big.bin")).expect("big"),
        f.snapshot2
    );
    let remote = report.remote;
    assert_attempt_classes(&remote);
    assert!(remote.s3_signed, "{remote:?}");
    assert_eq!(
        remote.s3_region.as_deref(),
        Some("eu-central-1"),
        "{remote:?}"
    );
    assert!(remote.final_error_class.is_none(), "{remote:?}");
    let requests = f.mock.requests();
    assert!(!requests.is_empty());
    assert!(requests
        .iter()
        .all(|request| request.header("x-amz-security-token") == Some(SESSION_TOKEN)));

    // Environment indirection: AWS_SHARED_CREDENTIALS_FILE + AWS_PROFILE
    // + AWS_REGION with no config overrides.
    EnvGuard::set(
        "AWS_SHARED_CREDENTIALS_FILE",
        creds_path.to_str().expect("utf8"),
    );
    EnvGuard::set("AWS_PROFILE", "default");
    EnvGuard::set("AWS_REGION", "eu-central-1");
    f.mock.reset_requests();
    let cfg = RemoteReadConfig {
        cache_dir: Some(f.work.join("cache-env-file")),
        s3_endpoint: Some(f.mock.endpoint().to_string()),
        ..RemoteReadConfig::default()
    };
    let reader = RemoteReader::new(cfg);
    let dest_env = f.work.join("dest-env-file");
    let report = reader
        .sync(&mut vault, 1, 2, &dest_env, false)
        .expect("signed read from AWS_SHARED_CREDENTIALS_FILE");
    assert_eq!(
        std::fs::read(dest_env.join("big.bin")).expect("big"),
        f.snapshot2
    );
    let remote = report.remote;
    assert!(remote.s3_signed, "{remote:?}");
    assert_eq!(
        remote.s3_region.as_deref(),
        Some("eu-central-1"),
        "{remote:?}"
    );
    assert!(!f.mock.requests().is_empty());
}

#[test]
fn endpoint_env_and_region_override_precedence() {
    let _env = EnvGuard::clean();
    EnvGuard::set("AWS_ACCESS_KEY_ID", ACCESS_KEY);
    EnvGuard::set("AWS_SECRET_ACCESS_KEY", SECRET_KEY);
    EnvGuard::set("AWS_DEFAULT_REGION", REGION);
    let f = fixture("endpoint-env", Some(expectation(None)), false);
    EnvGuard::set("AWS_ENDPOINT_URL_S3", f.mock.endpoint());
    let mut vault = Vault::open(&f.vault_dir).expect("open");
    let cfg = RemoteReadConfig {
        cache_dir: Some(f.work.join("cache-env")),
        ..RemoteReadConfig::default()
    };
    let reader = RemoteReader::new(cfg);
    let dest = f.work.join("dest");
    let report = reader
        .sync(&mut vault, 1, 2, &dest, false)
        .expect("AWS_ENDPOINT_URL_S3 + AWS_DEFAULT_REGION sign the read");
    assert_eq!(
        std::fs::read(dest.join("big.bin")).expect("big"),
        f.snapshot2
    );
    let remote = report.remote;
    assert!(remote.s3_signed, "{remote:?}");
    assert_eq!(remote.s3_region.as_deref(), Some(REGION), "{remote:?}");
    assert_eq!(
        remote.s3_endpoint.as_deref(),
        Some(f.mock.endpoint()),
        "{remote:?}"
    );

    // Config overrides win over the environment endpoint.
    EnvGuard::set("AWS_ENDPOINT_URL_S3", "http://127.0.0.1:1");
    f.mock.reset_requests();
    let cfg = RemoteReadConfig {
        cache_dir: Some(f.work.join("cache-override")),
        s3_endpoint: Some(f.mock.endpoint().to_string()),
        ..RemoteReadConfig::default()
    };
    let reader = RemoteReader::new(cfg);
    let dest_override = f.work.join("dest-override");
    reader
        .sync(&mut vault, 1, 2, &dest_override, false)
        .expect("config endpoint override wins");
    assert_eq!(
        std::fs::read(dest_override.join("big.bin")).expect("big"),
        f.snapshot2
    );
    assert!(!f.mock.requests().is_empty());
}

#[test]
fn partial_env_credentials_fail_clearly_only_for_s3() {
    let _env = EnvGuard::clean();
    EnvGuard::set("AWS_ACCESS_KEY_ID", ACCESS_KEY);
    EnvGuard::set("AWS_REGION", REGION);
    let f = fixture("partial-env", Some(expectation(None)), false);
    let mut vault = Vault::open(&f.vault_dir).expect("open");
    let multi = remote_multi_locator(
        &RemoteReadConfig {
            s3_endpoint: Some(f.mock.endpoint().to_string()),
            ..RemoteReadConfig::default()
        },
        vault.registry().provider_router().clone(),
    );
    assert!(multi.supports_scheme("provider"));
    assert!(multi.supports_scheme("http"));
    assert!(multi.supports_scheme("s3"));
    let error = multi
        .fetch_range("s3://private-bucket/slabs/missing.bin", 0, 16)
        .expect_err("partial AWS credentials are a configuration error");
    let text = error.to_string();
    assert!(text.contains("AWS_SECRET_ACCESS_KEY"), "{text}");
    assert!(!text.contains(ACCESS_KEY), "{text}");
    assert_eq!(
        classify_locator_error(&error),
        RemoteErrorClass::Unavailable,
        "{error}"
    );
    assert!(
        f.mock.requests().is_empty(),
        "no request is sent when the signing configuration is incomplete"
    );

    // The same error surfaces through a full remote read's report.
    let cfg = RemoteReadConfig {
        cache_dir: Some(f.work.join("cache-partial")),
        s3_endpoint: Some(f.mock.endpoint().to_string()),
        ..RemoteReadConfig::default()
    };
    let reader = RemoteReader::new(cfg);
    let dest = f.work.join("dest-partial");
    let error = reader
        .sync(&mut vault, 1, 2, &dest, false)
        .expect_err("partial credentials fail the read");
    let remote = reader.report();
    assert_eq!(
        remote.final_error_class.as_deref(),
        Some("unavailable"),
        "{remote:?}"
    );
    assert!(
        error.to_string().contains("AWS_SECRET_ACCESS_KEY")
            || remote.locator_attempts.iter().any(|attempt| attempt
                .error
                .as_deref()
                .is_some_and(|detail| detail.contains("AWS_SECRET_ACCESS_KEY"))),
        "helpful missing-variable error surfaced: {error}"
    );
    let json = serde_json::to_string(&remote).expect("report json");
    assert!(!json.contains(ACCESS_KEY), "{json}");
    assert!(!json.contains(SECRET_KEY), "{json}");
}

#[test]
fn endpoint_with_embedded_credentials_is_refused_without_echoing() {
    let _env = EnvGuard::clean();
    EnvGuard::set("AWS_ACCESS_KEY_ID", ACCESS_KEY);
    EnvGuard::set("AWS_SECRET_ACCESS_KEY", SECRET_KEY);
    EnvGuard::set("AWS_REGION", REGION);
    EnvGuard::set(
        "AWS_ENDPOINT_URL_S3",
        "https://user:supersecret@127.0.0.1:1",
    );
    let multi = remote_multi_locator(
        &RemoteReadConfig::default(),
        ProviderRouter::new(limnium_core::cost::PriceBook::default_2026()),
    );
    let error = multi
        .fetch_range("s3://bucket/key", 0, 1)
        .expect_err("credential-bearing endpoint is refused");
    let text = error.to_string();
    assert!(text.contains("must not embed credentials"), "{text}");
    assert!(!text.contains("supersecret"), "{text}");
    assert!(!text.contains(ACCESS_KEY), "{text}");
    assert_eq!(
        classify_locator_error(&error),
        RemoteErrorClass::Unavailable
    );
}

#[test]
fn manifest_only_image_reader_reads_signed_s3_locators() {
    let _env = EnvGuard::clean();
    EnvGuard::set("AWS_ACCESS_KEY_ID", ACCESS_KEY);
    EnvGuard::set("AWS_SECRET_ACCESS_KEY", SECRET_KEY);
    EnvGuard::set("AWS_REGION", REGION);
    let f = fixture("image-reader-s3", Some(expectation(None)), false);
    let mut vault = Vault::open(&f.vault_dir).expect("open");
    let manifest = snapshot_remote_manifest(&mut vault, 2).expect("synthetic manifest");
    let peer = f.work.join("manifest-only-peer");
    std::fs::create_dir_all(&peer).expect("peer dir");
    let manifest_path = peer.join("image.lim");
    std::fs::write(&manifest_path, &manifest).expect("write manifest");

    let locator = Arc::new(remote_multi_locator(
        &RemoteReadConfig {
            s3_endpoint: Some(f.mock.endpoint().to_string()),
            ..RemoteReadConfig::default()
        },
        vault.registry().provider_router().clone(),
    ));
    let image = ImageReader::open_manifest_only_with_locator(
        &manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
        &RemoteLocatorEndpoints::default(),
        locator,
    )
    .expect("engine opens synthetic manifest through signed S3 locator");
    let mut bytes = Vec::new();
    image
        .file("/big.bin")
        .expect("big.bin inode")
        .read_to_end(&mut bytes)
        .expect("read big.bin through signed S3 locator");
    assert_eq!(bytes, f.snapshot2);
    let requests = f.mock.requests();
    assert!(!requests.is_empty());
    assert!(requests.iter().all(|request| request
        .authorization
        .as_deref()
        .is_some_and(|auth| auth.starts_with("AWS4-HMAC-SHA256 "))));
}
