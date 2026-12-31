//! CLI/daemon GCS and Azure provider onboarding tests (#206):
//! `provider setup`/add/test/bootstrap/sync against the in-process GCS
//! JSON API and Azure Blob mocks, credential-reference redaction,
//! manifest-only restore round-trips, and honest cold-tier pricing.

#![allow(clippy::too_many_lines)]

#[path = "../../limnium-core/tests/common/mod.rs"]
mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::{MockAzure, MockGcs};

const GCS_KEY: &str =
    include_str!("../../limnium-core/tests/fixtures/gcs/test-service-account.pem");
const GCS_PUB: &str =
    include_str!("../../limnium-core/tests/fixtures/gcs/test-service-account.pub.pem");
const GCS_EMAIL: &str = "limnium-cli@example.iam.gserviceaccount.com";

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let dir = base.join(format!("limnium-cloud-{}-{name}-{n}", std::process::id()));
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

fn run_cli(args: &[&str], vault: &Path) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_limnium"));
    cmd.args(args).env("LIMNIUM_VAULT", vault);
    cmd.output().expect("spawn limnium")
}

fn run_ok(args: &[&str], vault: &Path) -> Output {
    let out = run_cli(args, vault);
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
    serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).expect("json output")
}

fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 37 + seed as usize * 11 + 5) % 251) as u8)
        .collect()
}

fn assert_no_secret_leaked(work: &Path, stdout: &str, needles: &[&str]) {
    for needle in needles {
        assert!(!stdout.contains(needle), "stdout leaked secret: {stdout}");
        for file in ["providers.json", "daemon.json", "provider-usage.json"] {
            let path = work.join("vault").join(file);
            if path.exists() {
                let text = std::fs::read_to_string(&path).expect("read config");
                assert!(!text.contains(needle), "{file} leaked secret: {text}");
            }
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_gcs_provider_setup_syncs_restores_and_redacts() {
    let work = workdir("gcs");
    let _guard = BinGuard(work.clone());
    let mock = MockGcs::start();
    mock.require_service_account(GCS_EMAIL, Some(GCS_PUB));
    let credentials = work.join("service-account.json");
    std::fs::write(
        &credentials,
        serde_json::json!({
            "type": "service_account",
            "project_id": "limnium-test",
            "private_key": GCS_KEY,
            "client_email": GCS_EMAIL,
            "token_uri": mock.token_url(),
        })
        .to_string(),
    )
    .expect("write credentials");
    let credential_ref = format!("file:{}", credentials.display());

    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let original = payload(400_000, 5);
    std::fs::write(src.join("data.bin"), &original).expect("write");

    run_ok(&["init"], &vault);
    run_ok(
        &["backup", src.to_str().expect("utf8"), "--tag", "day1"],
        &vault,
    );

    let out = run_ok(
        &[
            "provider",
            "setup",
            "--id",
            "gcs-coldline",
            "--gcs-endpoint",
            mock.endpoint(),
            "--gcs-bucket",
            "limnium-test",
            "--gcs-prefix",
            "slabs/",
            "--gcs-project",
            "limnium-test",
            "--gcs-storage-class",
            "COLDLINE",
            "--gcs-credentials-ref",
            &credential_ref,
            "--gcs-token-url",
            &mock.token_url(),
            "--gcs-max-attempts",
            "2",
            "--gcs-retry-delay-ms",
            "0",
            "--create-bucket",
            "--write-probe",
            "--allow-archive",
            "--schedule",
            "--json",
        ],
        &vault,
    );
    let value = json_output(&out);
    assert_eq!(
        value["provider"]["transport"]["gcs"]["endpoint"],
        mock.endpoint()
    );
    assert_eq!(
        value["provider"]["transport"]["gcs"]["bucket"],
        "limnium-test"
    );
    assert_eq!(
        value["provider"]["transport"]["gcs"]["credentials"]["credentials_ref"],
        credential_ref
    );
    assert_eq!(value["bootstrap"]["transport"], "gcs", "{value}");
    assert_eq!(value["bootstrap"]["bucket_created"], true, "{value}");
    assert_eq!(value["bootstrap"]["layout_ok"], true, "{value}");
    assert_eq!(value["test"]["transport"], "gcs", "{value}");
    assert_eq!(value["test"]["ok"], true, "{value}");
    assert_eq!(value["test"]["warnings"], serde_json::json!([]), "{value}");
    assert_eq!(value["sync"]["complete"], true, "{value}");
    let written = value["sync"]["replicas_written"].as_u64().expect("written");
    assert!(written >= 1, "{value}");
    assert_eq!(value["scheduled"], true, "{value}");
    assert_no_secret_leaked(
        &work,
        &String::from_utf8_lossy(&out.stdout),
        &["BEGIN PRIVATE KEY"],
    );

    let providers_text =
        std::fs::read_to_string(vault.join("providers.json")).expect("providers.json");
    assert!(providers_text.contains("\"gcs\""), "{providers_text}");
    assert!(
        providers_text.contains("credentials_ref"),
        "{providers_text}"
    );
    let daemon: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("daemon json");
    assert_eq!(daemon["cloud_sync"]["enabled"], true, "{daemon}");
    assert_eq!(
        daemon["cloud_sync"]["providers"][0], "gcs-coldline",
        "{daemon}"
    );

    // Only slab objects landed under the GCS prefix with the configured
    // native storage class.
    let keys = mock.object_keys("limnium-test");
    assert_eq!(keys.len() as u64, written);
    for key in &keys {
        assert!(
            key.starts_with("slabs/")
                && Path::new(key)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("bin")),
            "{key}"
        );
        let lowered = key.to_ascii_lowercase();
        assert!(!lowered.contains("manifest"), "{key}");
        assert!(!lowered.contains("index"), "{key}");
        assert_eq!(
            mock.object_storage_class("limnium-test", key).as_deref(),
            Some("COLDLINE")
        );
    }

    // Provider list shows the endpoint and upload counters.
    let listed = json_output(&run_ok(&["provider", "list", "--json"], &vault));
    assert_eq!(
        listed["providers"][0]["transport"]["gcs"]["bucket"],
        "limnium-test"
    );
    assert_eq!(
        listed["stats"]["gcs-coldline"]["objects_written"], written,
        "{listed}"
    );
    let human = String::from_utf8_lossy(&run_ok(&["provider", "list"], &vault).stdout).into_owned();
    assert!(human.contains("gcs "), "{human}");
    assert!(human.contains("slabs/"), "{human}");

    // Restore is served by the GCS replica and is byte-exact.
    let before = mock.requests().len();
    let dest = work.join("restored");
    run_ok(
        &[
            "restore",
            "1",
            "--to",
            dest.to_str().expect("utf8"),
            "--overwrite",
        ],
        &vault,
    );
    assert_eq!(
        std::fs::read(dest.join("data.bin")).expect("restored data.bin"),
        original
    );
    let hits = mock.requests().len() - before;
    assert!(hits > 0, "restore read slab bytes from GCS");

    // Remove the provider endpoint.
    let removed = json_output(&run_ok(
        &["provider", "remove", "--id", "gcs-coldline", "--json"],
        &vault,
    ));
    assert!(
        removed["providers"].as_array().is_some_and(Vec::is_empty),
        "{removed}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_azure_provider_setup_syncs_restores_and_redacts() {
    let work = workdir("azure");
    let _guard = BinGuard(work.clone());
    let mock = MockAzure::start();
    let secret = "cli-azure-secret-value";
    mock.require_oauth("cli-client", secret);
    let secret_file = work.join("azure-secret");
    std::fs::write(&secret_file, secret).expect("write secret");
    let secret_ref = format!("file:{}", secret_file.display());

    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let original = payload(350_000, 7);
    std::fs::write(src.join("data.bin"), &original).expect("write");

    run_ok(&["init"], &vault);
    run_ok(
        &["backup", src.to_str().expect("utf8"), "--tag", "day1"],
        &vault,
    );

    let out = run_ok(
        &[
            "provider",
            "setup",
            "--id",
            "azure-cool",
            "--azure-account",
            "devstoreaccount1",
            "--azure-container",
            "limnium-test",
            "--azure-endpoint",
            mock.endpoint(),
            "--azure-prefix",
            "slabs/",
            "--azure-storage-class",
            "Cool",
            "--azure-auth",
            "oauth2",
            "--azure-tenant-id",
            "test-tenant",
            "--azure-client-id",
            "cli-client",
            "--azure-client-secret-ref",
            &secret_ref,
            "--azure-token-url",
            &mock.token_url(),
            "--azure-max-attempts",
            "2",
            "--azure-retry-delay-ms",
            "0",
            "--create-bucket",
            "--write-probe",
            "--schedule",
            "--json",
        ],
        &vault,
    );
    let value = json_output(&out);
    assert_eq!(
        value["provider"]["transport"]["azure"]["endpoint"],
        mock.endpoint()
    );
    assert_eq!(
        value["provider"]["transport"]["azure"]["container"],
        "limnium-test"
    );
    assert_eq!(
        value["provider"]["transport"]["azure"]["credentials"]["client_secret_ref"],
        secret_ref
    );
    assert_eq!(value["bootstrap"]["transport"], "azure", "{value}");
    assert_eq!(value["bootstrap"]["bucket_created"], true, "{value}");
    assert_eq!(value["bootstrap"]["layout_ok"], true, "{value}");
    assert_eq!(value["test"]["transport"], "azure", "{value}");
    assert_eq!(value["test"]["ok"], true, "{value}");
    assert_eq!(value["test"]["warnings"], serde_json::json!([]), "{value}");
    assert_eq!(value["sync"]["complete"], true, "{value}");
    let written = value["sync"]["replicas_written"].as_u64().expect("written");
    assert!(written >= 1, "{value}");
    assert_eq!(value["scheduled"], true, "{value}");
    assert_no_secret_leaked(&work, &String::from_utf8_lossy(&out.stdout), &[secret]);

    let providers_text =
        std::fs::read_to_string(vault.join("providers.json")).expect("providers.json");
    assert!(providers_text.contains("\"azure\""), "{providers_text}");
    assert!(
        providers_text.contains("client_secret_ref"),
        "{providers_text}"
    );
    let daemon: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("daemon json");
    assert_eq!(daemon["cloud_sync"]["enabled"], true, "{daemon}");
    assert_eq!(
        daemon["cloud_sync"]["providers"][0], "azure-cool",
        "{daemon}"
    );

    let keys = mock.object_keys("limnium-test");
    assert_eq!(keys.len() as u64, written);
    for key in &keys {
        assert!(
            key.starts_with("slabs/")
                && Path::new(key)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("bin")),
            "{key}"
        );
        let lowered = key.to_ascii_lowercase();
        assert!(!lowered.contains("manifest"), "{key}");
        assert!(!lowered.contains("index"), "{key}");
        assert_eq!(mock.blob_tier("limnium-test", key).as_deref(), Some("Cool"));
    }

    let listed = json_output(&run_ok(&["provider", "list", "--json"], &vault));
    assert_eq!(
        listed["providers"][0]["transport"]["azure"]["container"],
        "limnium-test"
    );
    assert_eq!(
        listed["stats"]["azure-cool"]["objects_written"], written,
        "{listed}"
    );
    let human = String::from_utf8_lossy(&run_ok(&["provider", "list"], &vault).stdout).into_owned();
    assert!(human.contains("azure "), "{human}");
    assert!(human.contains("slabs/"), "{human}");

    // Restore is served by the Azure replica and is byte-exact.
    let before = mock.requests().len();
    let dest = work.join("restored");
    run_ok(
        &[
            "restore",
            "1",
            "--to",
            dest.to_str().expect("utf8"),
            "--overwrite",
        ],
        &vault,
    );
    assert_eq!(
        std::fs::read(dest.join("data.bin")).expect("restored data.bin"),
        original
    );
    assert!(
        mock.requests().len() > before,
        "restore read slab bytes from Azure"
    );
}

#[test]
fn cli_provider_add_records_gcs_and_azure_without_network() {
    let work = workdir("add");
    let _guard = BinGuard(work.clone());
    let gcs_mock = MockGcs::start();
    let azure_mock = MockAzure::start();
    let vault = work.join("vault");
    run_ok(&["init"], &vault);

    let gcs = json_output(&run_ok(
        &[
            "provider",
            "add",
            "--id",
            "gcs-standard",
            "--gcs-endpoint",
            gcs_mock.endpoint(),
            "--gcs-bucket",
            "limnium-test",
            "--gcs-prefix",
            "slabs/",
            "--gcs-credentials-ref",
            "env:GOOGLE_APPLICATION_CREDENTIALS",
            "--json",
        ],
        &vault,
    ));
    let gcs_endpoint = gcs["providers"]
        .as_array()
        .expect("providers")
        .iter()
        .find(|endpoint| endpoint["id"] == "gcs-standard")
        .expect("gcs provider");
    assert_eq!(
        gcs_endpoint["transport"]["gcs"]["endpoint"],
        gcs_mock.endpoint()
    );
    let azure = json_output(&run_ok(
        &[
            "provider",
            "add",
            "--id",
            "azure-hot",
            "--azure-account",
            "devstoreaccount1",
            "--azure-container",
            "limnium-test",
            "--azure-endpoint",
            azure_mock.endpoint(),
            "--azure-auth",
            "sas",
            "--azure-sas-ref",
            "env:LIMNIUM_AZURE_SAS",
            "--json",
        ],
        &vault,
    ));
    let azure_endpoint = azure["providers"]
        .as_array()
        .expect("providers")
        .iter()
        .find(|endpoint| endpoint["id"] == "azure-hot")
        .expect("azure provider");
    assert_eq!(
        azure_endpoint["transport"]["azure"]["credentials"]["mode"],
        "sas"
    );
    assert!(
        gcs_mock.requests().is_empty() && azure_mock.requests().is_empty(),
        "provider add must not contact the network"
    );

    // Missing required Azure arguments are rejected clearly.
    let out = run_cli(
        &[
            "provider",
            "add",
            "--id",
            "azure-hot",
            "--azure-account",
            "devstoreaccount1",
            "--json",
        ],
        &vault,
    );
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(combined.contains("--azure-container"), "{combined}");
}

#[test]
fn cli_providers_estimator_prices_gcs_and_azure_cold_tiers_honestly() {
    let work = workdir("cost");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    run_ok(&["init"], &vault);
    let report = json_output(&run_ok(
        &[
            "providers",
            "--size",
            "2TB",
            "--profile",
            "archive",
            "--json",
        ],
        &vault,
    ));
    let estimates = report["estimates"].as_array().expect("estimates");
    let ids: Vec<&str> = estimates
        .iter()
        .map(|row| row["id"].as_str().expect("id"))
        .collect();
    assert!(ids.contains(&"gcs-coldline"), "{ids:?}");
    assert!(ids.contains(&"gcs-archive"), "{ids:?}");
    assert!(ids.contains(&"azure-archive"), "{ids:?}");
    let gcs_archive = estimates
        .iter()
        .find(|row| row["id"] == "gcs-archive")
        .expect("gcs-archive");
    assert!(
        (gcs_archive["full_restore_usd"].as_f64().expect("restore") - 340.0).abs() < 1e-6,
        "{gcs_archive}"
    );
    let gcs_warnings = gcs_archive["warnings"].to_string();
    assert!(gcs_warnings.contains("365-day minimum"), "{gcs_warnings}");
    assert!(gcs_warnings.contains("$50/TB retrieval"), "{gcs_warnings}");
    let azure_archive = estimates
        .iter()
        .find(|row| row["id"] == "azure-archive")
        .expect("azure-archive");
    assert!(
        (azure_archive["full_restore_usd"].as_f64().expect("restore") - 194.0).abs() < 1e-6,
        "{azure_archive}"
    );
    let azure_warnings = azure_archive["warnings"].to_string();
    assert!(azure_warnings.contains("rehydrat"), "{azure_warnings}");
    assert!(
        azure_warnings.contains("180-day minimum"),
        "{azure_warnings}"
    );
}
