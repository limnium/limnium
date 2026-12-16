//! CLI surface for tier config, tier-aware prune tombstones, `gc`, and
//! cost-honest restore (#2, #3).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-tiered-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn run_bin(args: &[&str], vault: &Path) -> Output {
    let out = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium");
    assert!(
        out.status.success(),
        "`limnium {}` failed ({}): {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn json(out: &Output) -> serde_json::Value {
    serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim()).expect("json")
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        for byte in z.to_le_bytes() {
            if out.len() == len {
                break;
            }
            out.push(byte);
        }
    }
    out
}

#[test]
fn cli_tier_prune_gc_and_cost_printing() {
    let work = workdir("flow");
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");
    std::fs::write(src.join("data.bin"), noise(48_000, 1)).expect("write");

    run_bin(&["init"], &vault);

    // Placement config persists to `<vault>/tier.json`.
    let tier = json(&run_bin(
        &[
            "placement",
            "--hot-slabs",
            "0",
            "--cold-class",
            "cold",
            "--cold-days",
            "180",
            "--json",
        ],
        &vault,
    ));
    assert_eq!(tier["hot_slabs"], 0);
    assert_eq!(tier["cold_class"], 2);
    assert_eq!(tier["horizons"]["cold_days"], 180);
    assert!(vault.join("tier.json").is_file());
    let shown = json(&run_bin(&["placement", "--show", "--json"], &vault));
    assert_eq!(shown["hot_slabs"], 0);

    // Two snapshots, then prune the older one: the cold slab is
    // tombstoned, not deleted.
    run_bin(
        &["backup", src.to_str().expect("utf8"), "--tag", "s1"],
        &vault,
    );
    std::fs::write(src.join("data.bin"), noise(48_000, 2)).expect("write 2");
    run_bin(
        &["backup", src.to_str().expect("utf8"), "--tag", "s2"],
        &vault,
    );

    let prune = json(&run_bin(&["prune", "--keep-latest", "1", "--json"], &vault));
    assert_eq!(prune["pruned_snapshots"], 1);
    assert_eq!(prune["reclaimed_bytes"], 0);
    assert_eq!(prune["tombstoned_slabs"], 1);
    let pending = prune["pending_reclaim_bytes"].as_u64().expect("pending");
    assert!(pending > 0, "cold slab bytes are pending reclaim");
    assert!(vault.join("tombstones.json").is_file());

    let status = json(&run_bin(&["status", "--json"], &vault));
    assert_eq!(status["pending_reclaim_bytes"], pending);
    assert_eq!(status["tombstones"], 1);

    // GC is dry-run by default and deletes nothing before the horizon.
    let dry = json(&run_bin(&["gc", "--json"], &vault));
    assert_eq!(dry["due"].as_array().map(Vec::len), Some(0));
    assert_eq!(dry["pending"].as_array().map(Vec::len), Some(1));
    let early = json(&run_bin(&["gc", "--execute", "--json"], &vault));
    assert_eq!(early["executed"], true);
    assert_eq!(early["reclaimed_slabs"], 0);
    assert_eq!(early["remaining_tombstones"], 1);

    // Restore prints the projected cost from the cost model before
    // fetching (local slab → hot tier → $0, still projected).
    let dest = work.join("restored");
    let out = run_bin(
        &["restore", "2", "--to", dest.to_str().expect("utf8")],
        &vault,
    );
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(
        text.contains("projected retrieval cost: $"),
        "restore must print projected cost: {text}"
    );
    assert_eq!(
        std::fs::read(dest.join("data.bin")).expect("restored"),
        noise(48_000, 2)
    );
}
