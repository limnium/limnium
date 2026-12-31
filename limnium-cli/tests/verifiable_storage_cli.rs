//! Engine 0.4 verifiable-storage surface (#201): `limnium por
//! challenge|respond|verify`, `limnium erase --drops`, `limnium
//! verify-erasure`, and per-drop key envelope mode against a real vault.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-verifiable-{}-{name}-{n}",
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

fn run(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn run_json(args: &[&str], vault: &Path) -> serde_json::Value {
    let out = run(args, vault);
    assert!(
        out.status.success(),
        "`limnium {}` failed ({}):\nstdout: {}\nstderr: {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
        panic!(
            "`limnium {}` did not print JSON ({error}): {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn run_fail(args: &[&str], vault: &Path) -> String {
    let out = run(args, vault);
    assert!(
        !out.status.success(),
        "`limnium {}` unexpectedly succeeded: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stdout)
    );
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn text(args: &[&str], vault: &Path) -> String {
    let out = run(args, vault);
    assert!(
        out.status.success(),
        "`limnium {}` failed: {}{}",
        args.join(" "),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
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

fn sorted_unique(indices: &[u64]) -> bool {
    indices.windows(2).all(|pair| pair[0] < pair[1])
}

const POR_SEED_A: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const POR_SEED_B: &str = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";

#[test]
#[allow(clippy::too_many_lines)]
fn por_challenge_respond_verify_round_trip_and_tamper() {
    let work = workdir("por");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let line = b"line the quick brown limnium fox jumps over the lazy lake 0123456789\n";
    let payload: Vec<u8> = line.iter().copied().cycle().take(3_000_000).collect();
    std::fs::write(src.join("big.txt"), &payload).expect("big");
    run_json(&["init", "--json"], &vault);
    run_json(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "one",
            "--profile",
            "max-speed",
            "--chunk-kb",
            "4096",
            "--json",
        ],
        &vault,
    );

    // 1. Challenge: engine `ChallengeSet` JSON on stdout and in --out.
    let challenge_path = work.join("challenge.json");
    let challenge = run_json(
        &[
            "por",
            "challenge",
            "--sample",
            "1",
            "--frames",
            "3",
            "--seed",
            POR_SEED_A,
            "--out",
            challenge_path.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(challenge["version"], 1, "{challenge}");
    assert_eq!(challenge["seed"], POR_SEED_A, "{challenge}");
    let drops = challenge["drops"].as_array().expect("drops");
    assert_eq!(drops.len(), 1, "{challenge}");
    let drop_id = drops[0]["drop_id"].as_str().expect("drop_id").to_owned();
    assert_eq!(drop_id.len(), 64, "{challenge}");
    let frame_count = drops[0]["frame_count"].as_u64().expect("frame_count");
    assert!(frame_count > 3, "expected LMSK v2 frames: {challenge}");
    let indices: Vec<u64> = drops[0]["indices"]
        .as_array()
        .expect("indices")
        .iter()
        .map(|value| value.as_u64().expect("index"))
        .collect();
    assert_eq!(indices.len(), 3, "{challenge}");
    assert!(sorted_unique(&indices), "{challenge}");
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&challenge_path).expect("challenge file"))
            .expect("challenge json");
    assert_eq!(written, challenge, "--out must match the JSON output");

    let human = text(
        &[
            "por",
            "challenge",
            "--sample",
            "1",
            "--frames",
            "3",
            "--seed",
            POR_SEED_A,
        ],
        &vault,
    );
    assert!(human.contains("por challenge: seed"), "{human}");
    assert!(human.contains(&drop_id), "{human}");

    // Explicit --drops selects the same single drop (and same challenge).
    let explicit = run_json(
        &[
            "por",
            "challenge",
            "--drops",
            &drop_id,
            "--frames",
            "3",
            "--seed",
            POR_SEED_A,
            "--json",
        ],
        &vault,
    );
    assert_eq!(explicit, challenge, "--drops must reproduce the sample");

    // 2. Respond: decode only the challenged frames.
    let response_path = work.join("response.json");
    let response = run_json(
        &[
            "por",
            "respond",
            "--challenge",
            challenge_path.to_str().expect("utf8"),
            "--out",
            response_path.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(response["version"], 1, "{response}");
    assert_eq!(response["seed"], POR_SEED_A, "{response}");
    let frames = response["drops"][0]["frames"].as_array().expect("frames");
    assert_eq!(frames.len(), 3, "{response}");
    let responded_indices: Vec<u64> = frames
        .iter()
        .map(|frame| frame["index"].as_u64().expect("index"))
        .collect();
    assert_eq!(responded_indices, indices, "{response}");
    assert!(
        frames.iter().all(|frame| frame["plaintext"]
            .as_str()
            .is_some_and(|hex| !hex.is_empty())),
        "{response}"
    );
    let human = text(
        &[
            "por",
            "respond",
            "--challenge",
            challenge_path.to_str().expect("utf8"),
        ],
        &vault,
    );
    assert!(human.contains("por respond: seed"), "{human}");

    // 3. Verify: footer commitments + BLAKE3 only; zero provider cost.
    let response_arg = response_path.to_str().expect("utf8");
    let challenge_arg = challenge_path.to_str().expect("utf8");
    let verdict = run_json(
        &[
            "por",
            "verify",
            "--challenge",
            challenge_arg,
            "--response",
            response_arg,
            "--json",
        ],
        &vault,
    );
    assert_eq!(verdict["ok"], true, "{verdict}");
    assert_eq!(verdict["frames_verified"], 3, "{verdict}");
    assert_eq!(verdict["failed_frames"], 0, "{verdict}");
    assert_eq!(verdict["provider_requests"], 0, "{verdict}");
    assert_eq!(verdict["local_only"], true, "{verdict}");
    assert_eq!(verdict["drops"][0]["ok"], true, "{verdict}");
    assert_eq!(verdict["drops"][0]["failed_frames"], serde_json::json!([]));
    let human = text(
        &[
            "por",
            "verify",
            "--challenge",
            challenge_arg,
            "--response",
            response_arg,
        ],
        &vault,
    );
    assert!(human.contains("por verify: OK"), "{human}");

    // 4. Tampered plaintext fails verification and names the frame.
    let mut tampered = response.clone();
    let original_hex = tampered["drops"][0]["frames"][0]["plaintext"]
        .as_str()
        .expect("plaintext")
        .to_owned();
    let first = if original_hex.starts_with('0') {
        '1'
    } else {
        '0'
    };
    tampered["drops"][0]["frames"][0]["plaintext"] =
        serde_json::Value::String(format!("{first}{}", &original_hex[1..]));
    let tampered_path = work.join("tampered.json");
    std::fs::write(&tampered_path, serde_json::to_vec(&tampered).expect("json"))
        .expect("write tampered");
    let tampered_arg = tampered_path.to_str().expect("utf8");
    let failed = run_fail(
        &[
            "por",
            "verify",
            "--challenge",
            challenge_arg,
            "--response",
            tampered_arg,
            "--json",
        ],
        &vault,
    );
    let failed_verdict: serde_json::Value =
        serde_json::from_str(&failed).expect("tampered verify JSON still printed");
    assert_eq!(failed_verdict["ok"], false, "{failed_verdict}");
    assert_eq!(failed_verdict["failed_frames"], 1, "{failed_verdict}");
    assert_eq!(
        failed_verdict["drops"][0]["failed_frames"][0].as_u64(),
        Some(indices[0]),
        "{failed_verdict}"
    );
    let failed_text = run_fail(
        &[
            "por",
            "verify",
            "--challenge",
            challenge_arg,
            "--response",
            tampered_arg,
        ],
        &vault,
    );
    assert!(failed_text.contains("por verify: FAILED"), "{failed_text}");

    // 5. A response bound to another seed is rejected outright.
    let other_challenge = work.join("challenge-other.json");
    run_json(
        &[
            "por",
            "challenge",
            "--drops",
            &drop_id,
            "--frames",
            "3",
            "--seed",
            POR_SEED_B,
            "--out",
            other_challenge.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let mismatch = run_fail(
        &[
            "por",
            "verify",
            "--challenge",
            other_challenge.to_str().expect("utf8"),
            "--response",
            response_arg,
        ],
        &vault,
    );
    assert!(mismatch.contains("seed does not match"), "{mismatch}");

    // 6. Unknown drop ids and non-challengeable scopes fail closed.
    assert!(run_fail(
        &["por", "challenge", "--drops", &"ab".repeat(32), "--json"],
        &vault
    )
    .contains("not registered in this vault"));
    assert!(
        run_fail(&["por", "challenge", "--frames", "0", "--json"], &vault)
            .contains("frames per drop")
    );
}

fn per_drop_vault(work: &Path, vault: &Path, src: &Path) -> (PathBuf, String, Vec<u8>, Vec<u8>) {
    let identity = work.join("id.json");
    let generated = run_json(
        &[
            "key",
            "generate",
            "--out",
            identity.to_str().expect("utf8"),
            "--json",
        ],
        vault,
    );
    let public = generated["public_key"].as_str().expect("public").to_owned();
    std::fs::create_dir_all(src).expect("src");
    let secret = noise(41, 60_000);
    let public_bytes = noise(97, 70_000);
    std::fs::write(src.join("secret.bin"), &secret).expect("secret");
    std::fs::write(src.join("public.bin"), &public_bytes).expect("public");
    let init = run_json(
        &["init", "--recipient", &public, "--per-drop-keys", "--json"],
        vault,
    );
    assert_eq!(init["per_drop_keys"], true, "{init}");
    let init_arg = identity.to_str().expect("utf8");
    run_json(
        &[
            "--identity",
            init_arg,
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "one",
            "--json",
        ],
        vault,
    );
    (identity, public, secret, public_bytes)
}

fn drops_of_path(work: &Path, vault: &Path, identity: &Path, path: &str) -> Vec<String> {
    let proof = work.join(format!("proof-{}.json", path.replace('/', "_")));
    let report = run_json(
        &[
            "--identity",
            identity.to_str().expect("utf8"),
            "prove",
            "1",
            path,
            "--out",
            proof.to_str().expect("utf8"),
            "--json",
        ],
        vault,
    );
    let slices = report["proof"]["inode"]["content"]["slices"]
        .as_array()
        .unwrap_or_else(|| panic!("expected slice-backed file proof: {report}"));
    let drops: Vec<String> = slices
        .iter()
        .filter_map(|slice| slice["drop_id"].as_str().map(str::to_owned))
        .collect();
    assert_ne!(drops.len(), 0, "file must have drop ids: {report}");
    drops
}

#[test]
#[allow(clippy::too_many_lines)]
fn erase_and_verify_erasure_on_per_drop_key_vault() {
    let work = workdir("erase");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    let (identity, _public, secret, public_bytes) = per_drop_vault(&work, &vault, &src);
    let id_arg = identity.to_str().expect("utf8");
    let secret_drops = drops_of_path(&work, &vault, &identity, "secret.bin");
    let public_drops = drops_of_path(&work, &vault, &identity, "public.bin");
    assert!(
        secret_drops.iter().all(|drop| !public_drops.contains(drop)),
        "distinct files must have distinct drops"
    );
    let joined = secret_drops.join(",");

    // Plan (read-only): plan_id + honest cost/scope fields, nothing written.
    let plan = run_json(
        &["--identity", id_arg, "erase", "--drops", &joined, "--json"],
        &vault,
    );
    assert_eq!(plan["version"], 1, "{plan}");
    assert_eq!(plan["eligible"], true, "{plan}");
    assert_eq!(plan["per_drop_key_vault"], true, "{plan}");
    assert_eq!(plan["envelopes_present"], secret_drops.len(), "{plan}");
    assert_eq!(plan["envelopes_missing"], 0, "{plan}");
    assert_eq!(plan["blocked_reasons"], serde_json::json!([]), "{plan}");
    assert_eq!(plan["slab_bytes_freed"], 0, "{plan}");
    assert_eq!(plan["provider_operations"], 0, "{plan}");
    assert_eq!(plan["projected_cost_usd"], 0.0, "{plan}");
    assert_eq!(plan["local_only"], true, "{plan}");
    assert_eq!(plan["referencing_snapshots"], serde_json::json!([1]));
    assert!(
        plan["warnings"].as_array().is_some_and(|w| !w.is_empty()),
        "{plan}"
    );
    let plan_id = plan["plan_id"].as_str().expect("plan_id").to_owned();
    assert_eq!(plan_id.len(), 64, "{plan_id}");
    let human = text(&["--identity", id_arg, "erase", "--drops", &joined], &vault);
    assert!(human.contains("erase plan"), "{human}");
    assert!(human.contains(&plan_id), "{human}");
    assert!(human.contains(&format!("--confirm {plan_id}")), "{human}");
    assert!(!vault.join("erasure.log").exists(), "plan must not write");

    // A wrong confirmation is refused and writes nothing.
    let wrong = run_fail(
        &[
            "--identity",
            id_arg,
            "erase",
            "--drops",
            &joined,
            "--confirm",
            "deadbeef",
        ],
        &vault,
    );
    assert!(wrong.contains("expected --confirm"), "{wrong}");
    assert!(!vault.join("erasure.log").exists());

    // Legal hold blocks plan + confirmation (holds are not overridable).
    run_json(&["hold", "add", "1", "--json"], &vault);
    let held_plan = run_json(
        &["--identity", id_arg, "erase", "--drops", &joined, "--json"],
        &vault,
    );
    assert_eq!(held_plan["held_snapshots"], serde_json::json!([1]));
    assert!(
        held_plan["blocked_reasons"]
            .as_array()
            .is_some_and(|reasons| reasons
                .iter()
                .any(|reason| reason.as_str().is_some_and(|r| r.contains("legal hold")))),
        "{held_plan}"
    );
    let held_confirm = run_fail(
        &[
            "--identity",
            id_arg,
            "erase",
            "--drops",
            &joined,
            "--confirm",
            held_plan["plan_id"].as_str().expect("held plan id"),
        ],
        &vault,
    );
    assert!(held_confirm.contains("legal hold"), "{held_confirm}");
    assert!(!vault.join("erasure.log").exists());
    run_json(&["hold", "remove", "1", "--json"], &vault);

    // The plan id computed while the hold was active is stale once the
    // hold is removed, and is refused.
    let held_id = held_plan["plan_id"].as_str().expect("held plan id");
    assert!(run_fail(
        &[
            "--identity",
            id_arg,
            "erase",
            "--drops",
            &joined,
            "--confirm",
            held_id,
        ],
        &vault
    )
    .contains("expected --confirm"));

    // Fresh plan after hold removal is deterministic: the same inputs
    // reproduce the original plan id. Execute with it.
    let fresh = run_json(
        &["--identity", id_arg, "erase", "--drops", &joined, "--json"],
        &vault,
    );
    let fresh_id = fresh["plan_id"].as_str().expect("fresh plan id").to_owned();
    assert_eq!(fresh_id, plan_id, "plan_id must be deterministic: {fresh}");
    let executed = run_json(
        &[
            "--identity",
            id_arg,
            "erase",
            "--drops",
            &joined,
            "--confirm",
            &fresh_id,
            "--json",
        ],
        &vault,
    );
    assert_eq!(executed["version"], 1, "{executed}");
    assert_eq!(executed["plan_id"], fresh_id, "{executed}");
    assert_eq!(
        executed["result"]["erased"].as_array().map_or(0, Vec::len),
        secret_drops.len(),
        "{executed}"
    );
    assert_eq!(
        executed["result"]["already_erased"],
        serde_json::json!([]),
        "{executed}"
    );
    assert_eq!(executed["result"]["record"]["path"], "", "{executed}");
    assert_eq!(
        executed["result"]["record"]["removed"],
        secret_drops.len(),
        "{executed}"
    );
    assert_eq!(executed["result"]["record"]["already_erased"], 0);
    assert_eq!(executed["audit_records"], 1, "{executed}");
    assert_eq!(executed["slab_bytes_freed"], 0, "{executed}");
    assert_eq!(executed["provider_operations"], 0, "{executed}");
    assert_eq!(executed["local_only"], true, "{executed}");
    // Erased content no longer decrypts; the other file still restores.
    let err = run_fail(&["--identity", id_arg, "cat", "1", "secret.bin"], &vault);
    assert!(err.contains("key envelope"), "{err}");
    let out = run(&["--identity", id_arg, "cat", "1", "public.bin"], &vault);
    assert!(out.status.success(), "public.bin must stay readable");
    assert_eq!(out.stdout, public_bytes);
    let _ = secret;

    // Audit log verification: JSON + text, clean.
    let verified = run_json(&["verify-erasure", "--json"], &vault);
    assert_eq!(verified["version"], 1, "{verified}");
    assert_eq!(verified["clean"], true, "{verified}");
    assert_eq!(verified["log_present"], true, "{verified}");
    assert_eq!(verified["per_drop_key_vault"], true, "{verified}");
    assert_eq!(verified["report"]["records"], 1, "{verified}");
    assert_eq!(
        verified["report"]["erased_drops"],
        secret_drops.len(),
        "{verified}"
    );
    assert_eq!(
        verified["report"]["remaining_key_envelopes"],
        serde_json::json!([]),
        "{verified}"
    );
    let human = text(&["verify-erasure"], &vault);
    assert!(human.contains("erasure audit: clean"), "{human}");

    // Idempotent re-erase appends a record and reports already_erased.
    let replan = run_json(
        &["--identity", id_arg, "erase", "--drops", &joined, "--json"],
        &vault,
    );
    assert_eq!(replan["envelopes_present"], 0, "{replan}");
    assert_eq!(replan["envelopes_missing"], secret_drops.len(), "{replan}");
    let again = run_json(
        &[
            "--identity",
            id_arg,
            "erase",
            "--drops",
            &joined,
            "--confirm",
            replan["plan_id"].as_str().expect("replan id"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(again["result"]["erased"], serde_json::json!([]), "{again}");
    assert_eq!(
        again["result"]["already_erased"]
            .as_array()
            .map_or(0, Vec::len),
        secret_drops.len(),
        "{again}"
    );
    assert_eq!(again["result"]["record"]["removed"], 0, "{again}");
    assert_eq!(
        again["result"]["record"]["already_erased"],
        secret_drops.len()
    );
    assert_eq!(again["audit_records"], 2, "{again}");

    // Text output for an erase execution (idempotent re-erase).
    let replan2 = run_json(
        &["--identity", id_arg, "erase", "--drops", &joined, "--json"],
        &vault,
    );
    let human = text(
        &[
            "--identity",
            id_arg,
            "erase",
            "--drops",
            &joined,
            "--confirm",
            replan2["plan_id"].as_str().expect("replan2 id"),
        ],
        &vault,
    );
    assert!(human.contains("erased"), "{human}");
    assert!(human.contains("storage reclaimed: 0"), "{human}");
    assert!(human.contains("provider requests: 0"), "{human}");

    let verified = run_json(&["verify-erasure", "--json"], &vault);
    assert_eq!(verified["clean"], true, "{verified}");
    assert_eq!(verified["report"]["records"], 3, "{verified}");
}

#[test]
fn erase_refuses_non_per_drop_vault() {
    let work = workdir("erase-refuse");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("plain.bin"), noise(7, 50_000)).expect("plain");
    run_json(&["init", "--json"], &vault);
    run_json(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "one",
            "--json",
        ],
        &vault,
    );
    let report = run_json(&["prove", "1", "plain.bin", "--json"], &vault);
    let drops: Vec<String> = report["proof"]["inode"]["content"]["slices"]
        .as_array()
        .expect("slices")
        .iter()
        .filter_map(|slice| slice["drop_id"].as_str().map(str::to_owned))
        .collect();
    assert_ne!(drops.len(), 0);
    let joined = drops.join(",");
    let plan = run_json(&["erase", "--drops", &joined, "--json"], &vault);
    assert_eq!(plan["eligible"], false, "{plan}");
    assert_eq!(plan["per_drop_key_vault"], false, "{plan}");
    assert!(
        plan["blocked_reasons"]
            .as_array()
            .is_some_and(|reasons| reasons.iter().any(|reason| reason
                .as_str()
                .is_some_and(|r| r.contains("not sealed with per-drop key envelopes")))),
        "{plan}"
    );
    let refused = run_fail(
        &[
            "erase",
            "--drops",
            &joined,
            "--confirm",
            plan["plan_id"].as_str().expect("plan id"),
        ],
        &vault,
    );
    assert!(
        refused.contains("not sealed with per-drop key envelopes"),
        "{refused}"
    );
    let dry_run = text(&["erase", "--drops", &joined, "--dry-run"], &vault);
    assert!(dry_run.contains("erase plan"), "{dry_run}");
    assert!(dry_run.contains("blocked:"), "{dry_run}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn per_drop_key_toggle_and_recipient_rewrap() {
    let work = workdir("per-drop-toggle");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("data.bin"), noise(55, 40_000)).expect("data");
    let id1 = work.join("id1.json");
    let gen1 = run_json(
        &[
            "key",
            "generate",
            "--out",
            id1.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let pub1 = gen1["public_key"].as_str().expect("pub1").to_owned();
    // Master-key vault first; toggle per-drop keys on afterwards.
    run_json(&["init", "--recipient", &pub1, "--json"], &vault);
    let id1_arg = id1.to_str().expect("utf8");
    run_json(
        &[
            "--identity",
            id1_arg,
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "master",
            "--json",
        ],
        &vault,
    );
    let toggled = run_json(&["key", "per-drop", "--json"], &vault);
    assert_eq!(toggled["per_drop_keys"], true, "{toggled}");
    let human = text(&["key", "per-drop"], &vault);
    assert!(human.contains("per-drop key envelopes: enabled"), "{human}");
    assert!(vault.join("drop-keys").is_dir());
    std::fs::write(src.join("second.bin"), noise(77, 45_000)).expect("second");
    run_json(
        &[
            "--identity",
            id1_arg,
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "per-drop",
            "--json",
        ],
        &vault,
    );
    let lkeys = lkey_count(&vault.join("drop-keys"));
    assert!(lkeys >= 1, "per-drop snapshot must write .lkey envelopes");
    // Old master-key snapshot remains readable (mixed vault fallback).
    let out = run(&["--identity", id1_arg, "cat", "1", "data.bin"], &vault);
    assert!(
        out.status.success(),
        "master-sealed snapshot stays readable"
    );
    assert_eq!(out.stdout, noise(55, 40_000));

    // Add recipient 2: per-drop envelopes are rewrapped to include it.
    let id2 = work.join("id2.json");
    let gen2 = run_json(
        &[
            "key",
            "generate",
            "--out",
            id2.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let pub2 = gen2["public_key"].as_str().expect("pub2").to_owned();
    let added = run_json(
        &[
            "--identity",
            id1_arg,
            "key",
            "add",
            "--recipient",
            &pub2,
            "--json",
        ],
        &vault,
    );
    assert!(
        added["drop_envelopes_rewrapped"].as_u64().unwrap_or(0) >= 1,
        "{added}"
    );
    let id2_arg = id2.to_str().expect("utf8");
    let out = run(&["--identity", id2_arg, "cat", "2", "second.bin"], &vault);
    assert!(
        out.status.success(),
        "new recipient must unwrap rewrapped drop envelopes: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, noise(77, 45_000));

    // Removing recipient 1 rewraps drop envelopes to recipient 2 only.
    let removed = run_json(
        &[
            "--identity",
            id2_arg,
            "key",
            "remove",
            "--recipient",
            &pub1,
            "--json",
        ],
        &vault,
    );
    assert!(
        removed["drop_envelopes_rewrapped"].as_u64().unwrap_or(0) >= 1,
        "{removed}"
    );
    let old = run_fail(&["--identity", id1_arg, "cat", "2", "second.bin"], &vault);
    assert!(
        old.contains("not a recipient")
            || old.contains("unwrap")
            || old.contains("no envelope matches this identity"),
        "{old}"
    );
    let out = run(&["--identity", id2_arg, "cat", "2", "second.bin"], &vault);
    assert!(
        out.status.success(),
        "remaining recipient still reads drops"
    );
    assert_eq!(out.stdout, noise(77, 45_000));
}

fn lkey_count(root: &Path) -> usize {
    let mut count = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("lkey") {
                count += 1;
            }
        }
    }
    count
}
