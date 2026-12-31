//! `limnium compliance pack` / `verify-pack` (#295): framework control
//! mapping, explicit gaps/attestations, deterministic signed bundles,
//! offline and live-vault verification, tamper detection, and drift.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("limnium-pack-{}-{name}-{n}", std::process::id()));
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

fn run_with_vault(args: &[&str], vault_env: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault_env)
        .output()
        .expect("spawn limnium")
}

fn run(args: &[&str], vault: &Path) -> Output {
    let out = run_with_vault(args, vault);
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

fn json_fail(args: &[&str], vault: &Path) -> String {
    let out = run_with_vault(args, vault);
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

fn signed_backup(vault: &Path, src: &Path, signer: &Path, content: &str) {
    std::fs::write(src.join("doc.txt"), content).expect("write source");
    run(
        &[
            "backup",
            src.to_str().unwrap(),
            "--tag",
            "docs",
            "--signing-key",
            signer.to_str().unwrap(),
            "--json",
        ],
        vault,
    );
}

fn check_status<'a>(value: &'a serde_json::Value, id: &str) -> &'a str {
    value["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["id"] == id)
        .unwrap_or_else(|| panic!("missing check {id}: {}", value["checks"]))["status"]
        .as_str()
        .unwrap_or("?")
}

fn control<'a>(pack: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
    pack["controls"]
        .as_array()
        .expect("controls")
        .iter()
        .find(|control| control["id"] == id)
        .unwrap_or_else(|| panic!("missing control {id}"))
}

const FIXED_AT: &str = "1798761600000";
const FRAMEWORKS: [&str; 6] = ["iso27001", "soc2", "nis2", "dora", "gdpr", "eu-ai-act"];

#[test]
#[allow(clippy::too_many_lines)]
fn compliance_pack_signs_verifies_offline_and_detects_tamper_and_drift() {
    let work = workdir("pack");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    run(&["init"], &vault);
    let signer = work.join("signer.pem");
    run(
        &[
            "key",
            "generate-signing",
            "--out",
            signer.to_str().unwrap(),
            "--json",
        ],
        &vault,
    );
    signed_backup(&vault, &src, &signer, "one");
    signed_backup(&vault, &src, &signer, "two");
    run(&["verify", "--json"], &vault);
    // A fixed report time just after the backups so RPO and signed-snapshot
    // checks pass and the signed bundles are byte-deterministic across runs.
    let fixed_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64
        + 1_000;
    let fixed_at_text = fixed_at.to_string();

    let pack_path = work.join("pack.json");
    let markdown_path = work.join("pack.md");
    let pack = json(
        &[
            "compliance",
            "pack",
            "--framework",
            "iso27001",
            "--period",
            "30d",
            "--at",
            &fixed_at_text,
            "--out",
            pack_path.to_str().unwrap(),
            "--markdown",
            markdown_path.to_str().unwrap(),
            "--sign",
            "--signing-key",
            signer.to_str().unwrap(),
            "--json",
        ],
        &vault,
    );
    assert_eq!(pack["kind"].as_str(), Some("limnium-compliance-pack"));
    assert_eq!(pack["version"].as_u64(), Some(1));
    assert_eq!(pack["framework"]["id"].as_str(), Some("iso27001"));
    assert_eq!(pack["generated_ms"].as_u64(), Some(fixed_at));
    assert!(
        pack["signature"].as_str().is_some_and(|s| !s.is_empty()),
        "{pack}"
    );
    assert_eq!(pack["signer"].as_str().map(str::len), Some(64), "{pack}");
    assert_eq!(
        pack["bundle_digest"].as_str().map(str::len),
        Some(64),
        "{pack}"
    );
    assert_eq!(pack["summary"]["total"].as_u64(), Some(11));
    assert_eq!(pack["summary"]["overall"].as_str(), Some("gap"));
    assert!(
        pack["gaps"].as_array().is_some_and(|gaps| gaps
            .iter()
            .any(|gap| gap.as_str().is_some_and(|text| text.contains("SSO/RBAC")))),
        "{}",
        pack["gaps"]
    );
    assert!(
        pack["attestations"]
            .as_array()
            .is_some_and(|items| !items.is_empty()),
        "{}",
        pack["attestations"]
    );
    assert_eq!(control(&pack, "A.5.1")["status"].as_str(), Some("warn"));
    assert_eq!(control(&pack, "A.5.15")["status"].as_str(), Some("gap"));
    assert_eq!(control(&pack, "A.5.24")["status"].as_str(), Some("pass"));
    assert_eq!(control(&pack, "A.8.24")["status"].as_str(), Some("warn"));

    // Pack checks and report checks are both present and honest.
    assert_eq!(check_status(&pack, "integrity.audit_chain"), "pass");
    assert_eq!(check_status(&pack, "integrity.anchor"), "pass");
    assert_eq!(check_status(&pack, "rpo.target"), "pass");
    assert_eq!(check_status(&pack, "snapshots.signed"), "pass");
    assert_eq!(check_status(&pack, "drills.restore_test"), "warn");
    assert_eq!(check_status(&pack, "residency.policy"), "warn");
    assert_eq!(check_status(&pack, "access.tokens"), "pass");
    assert_eq!(check_status(&pack, "erasure.log"), "pass");
    assert_eq!(
        pack["evidence"]["access"]["scoped_tokens"].as_u64(),
        Some(0)
    );
    assert_eq!(
        pack["evidence"]["residency"]["policy_present"].as_bool(),
        Some(false)
    );

    // The on-disk bundle is the signed document; CLI adds only output paths.
    let on_disk: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&pack_path).expect("pack file"))
            .expect("pack json");
    let mut document = pack.clone();
    for key in ["out", "markdown", "pdf"] {
        document.as_object_mut().expect("object").remove(key);
    }
    assert_eq!(on_disk, document);

    let markdown = std::fs::read_to_string(&markdown_path).expect("markdown");
    assert!(
        markdown.contains("# Limnium compliance evidence pack — ISO/IEC 27001:2022"),
        "{markdown}"
    );
    assert!(markdown.contains("## Control mapping"), "{markdown}");
    assert!(markdown.contains("## Explicit gaps"), "{markdown}");
    assert!(markdown.contains("## Verification"), "{markdown}");
    assert!(
        markdown.contains("What this pack does not claim"),
        "{markdown}"
    );
    assert!(
        markdown.contains("no ISO/IEC 27001 certificate"),
        "{markdown}"
    );

    // Offline verification: no vault needed; digest + signature checked.
    let offline_dir = work.join("no-vault");
    let offline = {
        let out = run_with_vault(
            &[
                "compliance",
                "verify-pack",
                pack_path.to_str().unwrap(),
                "--json",
            ],
            &offline_dir,
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&out.stdout).expect("json")
    };
    assert_eq!(offline["ok"].as_bool(), Some(true), "{offline}");
    assert_eq!(offline["offline"].as_bool(), Some(true));
    assert_eq!(offline["digest_valid"].as_bool(), Some(true));
    assert_eq!(offline["signature_valid"].as_bool(), Some(true));
    assert_eq!(offline["signer_pinned"], serde_json::Value::Null);
    assert_eq!(offline["drift"].as_array().map(Vec::len), Some(0));
    assert_eq!(
        offline["bundle"].as_str(),
        Some(pack_path.to_str().unwrap())
    );

    // Live verification: signer pinning + no drift.
    let live = json(
        &[
            "compliance",
            "verify-pack",
            pack_path.to_str().unwrap(),
            "--json",
        ],
        &vault,
    );
    assert_eq!(live["ok"].as_bool(), Some(true), "{live}");
    assert_eq!(live["offline"].as_bool(), Some(false));
    assert_eq!(live["signer_pinned"].as_bool(), Some(true));
    assert_eq!(live["current_overall"].as_str(), Some("gap"));

    // Tampering any value breaks digest + signature.
    let mut tampered = on_disk.clone();
    tampered["evidence"]["compliance"]["snapshots"]["total"] = serde_json::json!(99);
    std::fs::write(&pack_path, serde_json::to_string_pretty(&tampered).unwrap()).expect("tamper");
    let tampered_out = json(
        &[
            "compliance",
            "verify-pack",
            pack_path.to_str().unwrap(),
            "--json",
        ],
        &vault,
    );
    assert_eq!(tampered_out["ok"].as_bool(), Some(false), "{tampered_out}");
    assert_eq!(tampered_out["digest_valid"].as_bool(), Some(false));
    assert_eq!(tampered_out["signature_valid"].as_bool(), Some(false));
    assert!(
        tampered_out["errors"]
            .as_array()
            .is_some_and(|errors| errors.iter().any(|error| error
                .as_str()
                .is_some_and(|e| e.contains("digest mismatch")))),
        "{tampered_out}"
    );

    // Restore the signed bundle; a new snapshot is drift with a valid signature.
    std::fs::write(
        &pack_path,
        format!("{}\n", serde_json::to_string_pretty(&on_disk).unwrap()),
    )
    .expect("restore");
    signed_backup(&vault, &src, &signer, "three");
    let drifted = json(
        &[
            "compliance",
            "verify-pack",
            pack_path.to_str().unwrap(),
            "--json",
        ],
        &vault,
    );
    assert_eq!(
        drifted["signature_valid"].as_bool(),
        Some(true),
        "{drifted}"
    );
    assert_eq!(drifted["digest_valid"].as_bool(), Some(true));
    assert_eq!(drifted["ok"].as_bool(), Some(false));
    let drift: Vec<String> = drifted["drift"]
        .as_array()
        .expect("drift")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .map(str::to_string)
        .collect();
    assert!(
        drift
            .iter()
            .any(|entry| entry.starts_with("pack.evidence.compliance.snapshots.total:")),
        "{drift:?}"
    );

    // Determinism: the same vault state and `--at` yields identical signed bytes.
    let first = work.join("deterministic-a.json");
    let second = work.join("deterministic-b.json");
    for path in [&first, &second] {
        run(
            &[
                "compliance",
                "pack",
                "--framework",
                "iso27001",
                "--period",
                "30d",
                "--at",
                &fixed_at_text,
                "--out",
                path.to_str().unwrap(),
                "--sign",
                "--signing-key",
                signer.to_str().unwrap(),
                "--json",
            ],
            &vault,
        );
    }
    assert_eq!(
        std::fs::read(&first).expect("first"),
        std::fs::read(&second).expect("second")
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn compliance_pack_covers_every_framework_with_honest_gaps() {
    let work = workdir("frameworks");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    run(&["init"], &vault);

    for framework in FRAMEWORKS {
        let out_path = work.join(format!("{framework}.json"));
        let markdown_path = work.join(format!("{framework}.md"));
        let pack = json(
            &[
                "compliance",
                "pack",
                "--framework",
                framework,
                "--period",
                "30d",
                "--at",
                FIXED_AT,
                "--out",
                out_path.to_str().unwrap(),
                "--markdown",
                markdown_path.to_str().unwrap(),
                "--json",
            ],
            &vault,
        );
        assert_eq!(pack["framework"]["id"].as_str(), Some(framework));
        let controls = pack["controls"].as_array().expect("controls");
        assert!(!controls.is_empty(), "{framework}");
        assert_eq!(
            pack["summary"]["total"].as_u64(),
            Some(controls.len() as u64)
        );
        assert!(
            pack["gaps"].as_array().is_some_and(|gaps| !gaps.is_empty()),
            "{framework} should state explicit gaps: {}",
            pack["gaps"]
        );
        assert!(
            pack["attestations"]
                .as_array()
                .is_some_and(|items| !items.is_empty()),
            "{framework} should state manual attestations"
        );
        let note = pack["framework"]["certification_note"]
            .as_str()
            .unwrap_or("");
        assert!(
            !note.to_lowercase().contains("certified"),
            "{framework}: {note}"
        );
        for control in controls {
            let status = control["status"].as_str().expect("status");
            assert!(
                ["pass", "warn", "fail", "gap", "attestation"].contains(&status),
                "{framework}: {control}"
            );
            if status == "gap" {
                assert!(
                    control["gap"].as_str().is_some_and(|gap| !gap.is_empty()),
                    "{framework}: {control}"
                );
            }
            if status == "attestation" {
                assert!(
                    control["attestation"]
                        .as_str()
                        .is_some_and(|text| !text.is_empty()),
                    "{framework}: attestation-only control lacks text: {control}"
                );
            }
        }
        // Every control reference resolves to a check in the bundle.
        let check_ids: Vec<String> = pack["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .map(|check| check["id"].as_str().unwrap_or("").to_string())
            .collect();
        for control in controls {
            for check in control["evidence_checks"].as_array().into_iter().flatten() {
                let id = check.as_str().unwrap_or("");
                assert!(
                    check_ids.iter().any(|known| known == id),
                    "{framework}/{} references missing check {id}",
                    control["id"]
                );
            }
        }
        let markdown = std::fs::read_to_string(&markdown_path).expect("markdown");
        assert!(markdown.contains("## Explicit gaps"), "{framework}");

        // Unsigned bundles verify offline (digest valid, signature invalid).
        let verified = json(
            &[
                "compliance",
                "verify-pack",
                out_path.to_str().unwrap(),
                "--json",
            ],
            &work.join("no-vault"),
        );
        assert_eq!(verified["digest_valid"].as_bool(), Some(true), "{verified}");
        assert_eq!(verified["signature_valid"].as_bool(), Some(false));
        assert_eq!(verified["ok"].as_bool(), Some(false));
    }

    let err = json_fail(
        &[
            "compliance",
            "pack",
            "--framework",
            "nope",
            "--at",
            FIXED_AT,
            "--json",
        ],
        &vault,
    );
    assert!(err.contains("unknown compliance framework"), "{err}");
    assert!(err.contains("iso27001"), "{err}");
}
