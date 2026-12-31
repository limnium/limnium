//! Engine deep verify + repair delegation (#272): healthy vault,
//! read-only detection then byte-identical repair, unrepairable damage
//! left untouched, deterministic sampling, and the published
//! `deep-repair-v1.schema.json` contract for the `deep` report.

use std::path::{Path, PathBuf};

use limnium_core::scrub::{ScrubMode, ScrubOptions};
use limnium_core::{SnapshotOptions, Vault};
use serde_json::Value;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-deep-verify-test-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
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
    let mut paths: Vec<PathBuf> = std::fs::read_dir(vault_dir)
        .expect("read vault dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("bin"))
        })
        .collect();
    paths.sort();
    paths
}

fn seed_vault(work: &Path, vault_dir: &Path, files: usize) -> Vault {
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    for i in 0..files {
        std::fs::write(
            src.join(format!("f{i}.bin")),
            pattern(180_000, (i + 1) as u8),
        )
        .expect("write");
    }
    let mut vault = Vault::open(vault_dir).expect("open vault");
    let opts = SnapshotOptions {
        avg_chunk_size: Some(32 * 1024),
        ..SnapshotOptions::default()
    };
    vault.snapshot(&src, "s1", &opts).expect("snapshot");
    vault
}

fn schema() -> Value {
    let text = include_str!("fixtures/deep-repair-v1.schema.json");
    serde_json::from_str(text).expect("schema json")
}

fn resolve<'a>(root: &'a Value, reference: &str) -> &'a Value {
    let pointer = reference
        .strip_prefix('#')
        .unwrap_or_else(|| panic!("unsupported $ref {reference}"));
    root.pointer(pointer)
        .unwrap_or_else(|| panic!("unresolvable $ref {reference}"))
}

fn check_type(value: &Value, ty: &str, path: &str) -> Result<(), String> {
    let ok = match ty {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "integer" => value.is_i64() || value.is_u64(),
        "number" => value.is_number(),
        other => return Err(format!("{path}: unsupported schema type {other}")),
    };
    if ok {
        Ok(())
    } else {
        Err(format!("{path}: expected {ty}, got {value}"))
    }
}

fn check_pattern(value: &Value, pattern: &str, path: &str) -> Result<(), String> {
    let Some(text) = value.as_str() else {
        return Err(format!("{path}: pattern applied to non-string"));
    };
    // The published schema's only pattern is the lowercase hex32 form.
    let valid = if pattern == "^[0-9a-f]{64}$" {
        text.len() == 64
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    } else {
        return Err(format!("{path}: unsupported pattern {pattern}"));
    };
    if valid {
        Ok(())
    } else {
        Err(format!("{path}: {text:?} does not match {pattern}"))
    }
}

fn validate(value: &Value, schema: &Value, root: &Value, path: &str) -> Result<(), String> {
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        return validate(value, resolve(root, reference), root, path);
    }
    if let Some(expected) = schema.get("const") {
        if value != expected {
            return Err(format!("{path}: expected const {expected}, got {value}"));
        }
    }
    if let Some(allowed) = schema.get("enum").and_then(Value::as_array) {
        if !allowed.iter().any(|candidate| candidate == value) {
            return Err(format!("{path}: {value} not in enum {allowed:?}"));
        }
    }
    if let Some(ty) = schema.get("type").and_then(Value::as_str) {
        check_type(value, ty, path)?;
    }
    if let Some(minimum) = schema.get("minimum").and_then(Value::as_u64) {
        if value.as_u64().is_none_or(|v| v < minimum) {
            return Err(format!("{path}: {value} is below minimum {minimum}"));
        }
    }
    if let Some(pattern) = schema.get("pattern").and_then(Value::as_str) {
        check_pattern(value, pattern, path)?;
    }
    if let Some(required) = schema.get("required").and_then(Value::as_array) {
        let object = value
            .as_object()
            .ok_or_else(|| format!("{path}: required on non-object"))?;
        for key in required {
            let key = key.as_str().expect("required key string");
            if !object.contains_key(key) {
                return Err(format!("{path}: missing required property {key}"));
            }
        }
    }
    if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
        let object = value
            .as_object()
            .ok_or_else(|| format!("{path}: properties on non-object"))?;
        for (key, child) in object {
            match properties.get(key) {
                Some(child_schema) => {
                    validate(child, child_schema, root, &format!("{path}.{key}"))?;
                }
                None if schema.get("additionalProperties").and_then(Value::as_bool)
                    == Some(false) =>
                {
                    return Err(format!("{path}: unexpected property {key}"));
                }
                None => {}
            }
        }
    }
    if let Some(items) = schema.get("items") {
        let array = value
            .as_array()
            .ok_or_else(|| format!("{path}: items on non-array"))?;
        for (index, item) in array.iter().enumerate() {
            validate(item, items, root, &format!("{path}[{index}]"))?;
        }
    }
    Ok(())
}

fn assert_valid_deep(report: &limnium_core::scrub::ScrubReport) {
    let value = serde_json::to_value(report).expect("serialize scrub report");
    let deep = value
        .get("deep")
        .unwrap_or_else(|| panic!("deep report present in JSON: {value}"));
    validate(deep, &schema(), &schema(), "deep").expect("deep report matches schema");
}

#[test]
fn healthy_vault_deep_report_is_clean_and_schema_valid() {
    let work = workdir("healthy");
    let vault_dir = work.join("vault");
    let mut vault = seed_vault(&work, &vault_dir, 2);
    let report = vault.scrub(&ScrubOptions::default()).expect("full scrub");
    assert_eq!(report.mode, "full");
    assert!(report.failed.is_empty(), "clean vault: {report:?}");
    let deep = report.deep.as_ref().expect("engine deep report");
    assert!(deep.is_clean(), "no issues: {deep:?}");
    assert!(deep.is_healthy(), "{deep:?}");
    assert_eq!(deep.version, 1);
    assert_eq!(deep.mode, "full");
    assert_eq!(deep.sample_seed, None);
    assert_eq!(deep.sample_count, None);
    assert!(deep.read_only);
    assert!(deep.slabs_total >= 1);
    assert_eq!(deep.slabs_ok, deep.slabs_total);
    assert_eq!(deep.drops_verified, report.verified);
    assert!(deep.drops_verified >= 1);
    assert_eq!(deep.slabs_repaired, 0);
    assert_eq!(deep.slabs_unrepairable, 0);
    assert_valid_deep(&report);

    // A repair-mode pass over a healthy vault writes nothing and maps
    // to no RepairReport.
    let noop = vault
        .scrub(&ScrubOptions {
            repair: true,
            ..ScrubOptions::default()
        })
        .expect("clean repair pass");
    assert!(noop.repaired.is_none(), "{noop:?}");
    let noop_deep = noop.deep.as_ref().expect("engine deep report");
    assert!(noop_deep.is_healthy());
    assert!(!noop_deep.read_only, "repair mode ran read-write");
    assert_valid_deep(&noop);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn corrupt_slab_detected_read_only_then_repaired_byte_identically() {
    let work = workdir("repair");
    let vault_dir = work.join("vault");
    let mut vault = seed_vault(&work, &vault_dir, 2);
    let created = vault.parity_create(4, 2, false).expect("parity create");
    assert!(created.slabs >= 1);

    let target = slab_files(&vault_dir)
        .into_iter()
        .next()
        .expect("vault slab");
    let original = std::fs::read(&target).expect("read slab");
    let mut damaged = original.clone();
    let mid = damaged.len() / 2;
    damaged[mid] ^= 0x01;
    std::fs::write(&target, &damaged).expect("corrupt slab");

    // Read-only: detected, reported as planned, no writes.
    let bad = vault
        .scrub(&ScrubOptions::default())
        .expect("read-only scrub");
    assert!(!bad.failed.is_empty(), "bitrot detected: {bad:?}");
    assert!(bad.repaired.is_none());
    let deep = bad.deep.as_ref().expect("engine deep report");
    assert_eq!(deep.version, 1);
    assert_eq!(deep.mode, "full");
    assert!(deep.read_only);
    assert_eq!(deep.slabs_repaired, 0);
    assert!(!deep.is_clean());
    assert!(!deep.is_healthy());
    let issue = deep.issues.first().expect("slab issue");
    assert_eq!(
        issue.problem,
        limnifs_core::deep_repair::SlabProblem::Corrupt
    );
    assert_eq!(
        issue.status,
        limnifs_core::deep_repair::RepairStatus::Planned
    );
    assert_eq!(
        std::fs::read(&target).expect("slab bytes"),
        damaged,
        "read-only deep pass must not write"
    );
    assert_valid_deep(&bad);

    // Repair: rebuilt from `.ec` parity and re-verified; bytes are
    // identical to the original slab.
    let fixed = vault
        .scrub(&ScrubOptions {
            repair: true,
            ..ScrubOptions::default()
        })
        .expect("repair scrub");
    let deep = fixed.deep.as_ref().expect("engine deep report");
    assert!(!deep.read_only);
    assert_eq!(deep.slabs_repaired, 1);
    assert_eq!(deep.slabs_unrepairable, 0);
    assert!(deep.is_healthy(), "{deep:?}");
    let issue = deep.issues.first().expect("slab issue");
    assert_eq!(
        issue.status,
        limnifs_core::deep_repair::RepairStatus::Repaired
    );
    assert!(
        !issue.reconstructed.is_empty(),
        "reconstructed shard indices reported: {issue:?}"
    );
    assert_eq!(
        std::fs::read(&target).expect("repaired slab"),
        original,
        "repaired slab is byte-identical to the original"
    );
    let repair = fixed.repaired.as_ref().expect("repair report mapped");
    assert_eq!(repair.repaired, 1);
    assert!(repair.failed.is_empty(), "repair failures: {repair:?}");
    assert!(repair.shards_reconstructed >= 1);
    assert_valid_deep(&fixed);

    // A subsequent scrub is clean again.
    let clean = vault
        .scrub(&ScrubOptions::default())
        .expect("scrub after repair");
    assert!(clean.failed.is_empty(), "{clean:?}");
    let deep = clean.deep.as_ref().expect("engine deep report");
    assert!(deep.is_clean());
    assert_valid_deep(&clean);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn unrepairable_damage_reported_without_touching_slab() {
    let work = workdir("unrepairable");
    let vault_dir = work.join("vault");
    let mut vault = seed_vault(&work, &vault_dir, 2);
    let created = vault.parity_create(4, 2, false).expect("parity create");
    assert!(created.slabs >= 1);

    let target = slab_files(&vault_dir)
        .into_iter()
        .next()
        .expect("vault slab");
    let original = std::fs::read(&target).expect("read slab");
    let shard_len = original.len().div_ceil(4);
    let mut broken = original.clone();
    // Damage three of the four data shards: beyond the m = 2 budget.
    for shard in 0..3usize {
        let at = shard * shard_len + shard_len / 2;
        broken[at] ^= 0xFF;
    }
    std::fs::write(&target, &broken).expect("corrupt slab");

    let report = vault
        .scrub(&ScrubOptions {
            repair: true,
            ..ScrubOptions::default()
        })
        .expect("repair scrub");
    assert!(!report.failed.is_empty(), "{report:?}");
    let deep = report.deep.as_ref().expect("engine deep report");
    assert_eq!(deep.slabs_repaired, 0);
    assert_eq!(deep.slabs_unrepairable, 1);
    assert!(!deep.is_healthy());
    let issue = deep.issues.first().expect("slab issue");
    assert_eq!(
        issue.problem,
        limnifs_core::deep_repair::SlabProblem::Corrupt
    );
    assert_eq!(
        issue.status,
        limnifs_core::deep_repair::RepairStatus::Unrepairable
    );
    assert_eq!(
        std::fs::read(&target).expect("slab bytes"),
        broken,
        "unrepairable damage must leave the slab untouched"
    );
    let repair = report.repaired.as_ref().expect("repair report mapped");
    assert_eq!(repair.repaired, 0);
    assert!(
        !repair.failed.is_empty(),
        "unrepairable reported: {repair:?}"
    );
    assert_valid_deep(&report);

    // The parity repair path maps the same engine verdict.
    let mapped = vault.repair().expect("repair");
    assert_eq!(mapped.repaired, 0);
    assert!(
        !mapped.failed.is_empty(),
        "unrepairable reported: {mapped:?}"
    );
    assert_eq!(
        std::fs::read(&target).expect("slab bytes"),
        broken,
        "parity repair must not touch an unrepairable slab"
    );
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn sampled_mode_is_deterministic_and_schema_valid() {
    let work = workdir("sampled");
    let vault_dir = work.join("vault");
    let mut vault = seed_vault(&work, &vault_dir, 2);
    let opts = ScrubOptions {
        mode: ScrubMode::Sample,
        seed: 42,
        sample_count: Some(1),
        ..ScrubOptions::default()
    };
    let first = vault.scrub(&opts).expect("sampled scrub");
    let second = vault.scrub(&opts).expect("sampled scrub repeat");
    let deep = first.deep.as_ref().expect("engine deep report");
    assert_eq!(deep.version, 1);
    assert_eq!(deep.mode, "sampled");
    assert_eq!(deep.sample_seed, Some(42));
    assert_eq!(deep.sample_count, Some(1));
    assert!(deep.read_only);
    assert!(deep.is_clean(), "{deep:?}");
    assert_eq!(deep.drops_verified, 1);
    assert_eq!(second.deep.as_ref(), Some(deep));
    assert_valid_deep(&first);
    assert_valid_deep(&second);
    let _ = std::fs::remove_dir_all(&work);
}
