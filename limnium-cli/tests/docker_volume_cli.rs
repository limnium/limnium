//! Universal restore phase 1 (#207): `limnium restore --export
//! docker-volume` directory and TAR volume layouts.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-docker-volume-{}-{name}-{n}",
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

/// Minimal USTAR reader for assertions: name -> bytes.
fn read_tar(bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut offset = 0usize;
    while offset + 512 <= bytes.len() {
        let header = &bytes[offset..offset + 512];
        if header.iter().all(|b| *b == 0) {
            break;
        }
        assert_eq!(&header[257..263], b"ustar\0", "ustar magic at {offset}");
        let name_end = header[..100].iter().position(|b| *b == 0).unwrap_or(100);
        let name = String::from_utf8(header[..name_end].to_vec()).expect("utf8 name");
        let size_field = std::str::from_utf8(&header[124..136])
            .expect("ascii size")
            .trim_matches(|c: char| c == '\0' || c == ' ');
        let size = usize::from_str_radix(size_field, 8).expect("octal size");
        // Verify the header checksum.
        let stored = std::str::from_utf8(&header[148..156])
            .expect("ascii checksum")
            .trim_matches(|c: char| c == '\0' || c == ' ');
        let expected = u32::from_str_radix(stored, 8).expect("octal checksum");
        let mut copy = header.to_vec();
        copy[148..156].copy_from_slice(b"        ");
        let actual: u32 = copy.iter().map(|b| u32::from(*b)).sum();
        assert_eq!(actual, expected, "checksum for {name}");
        let data_start = offset + 512;
        let data = bytes[data_start..data_start + size].to_vec();
        out.insert(name, data);
        let pad = (512 - (size % 512)) % 512;
        offset = data_start + size + pad;
    }
    out
}

#[test]
#[allow(clippy::too_many_lines)]
fn docker_volume_export_directory_and_tar_layouts() {
    let work = workdir("layout");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(src.join("app/assets")).expect("src tree");
    let files: &[(&str, &[u8])] = &[
        ("app/config.toml", b"name = \"limnium\"\n"),
        ("app/index.html", b"<h1>hello volume</h1>\n"),
        ("app/assets/data.bin", &[0u8, 1, 2, 3, 255, 0, 42]),
        ("root.txt", b"top level file\n"),
    ];
    let mut total = 0u64;
    for (name, bytes) in files {
        std::fs::write(src.join(name), bytes).expect("write source");
        total += bytes.len() as u64;
    }
    run_json(&["init", "--json"], &vault);
    let entry = run_json(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "vol",
            "--json",
        ],
        &vault,
    );
    assert_eq!(entry["seq"].as_u64(), Some(1));

    // Directory export: restored tree at the volume root + manifest.
    let volume = work.join("volume");
    let exported = run_json(
        &[
            "restore",
            "1",
            "--export",
            "docker-volume",
            "--to",
            volume.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(exported["snapshot"], 1, "{exported}");
    assert_eq!(exported["archive"], false);
    assert_eq!(exported["files"], 4);
    assert_eq!(exported["logical_bytes"], total);
    assert_eq!(exported["manifest_file"], ".limnium-volume.json");
    assert_eq!(exported["manifest"]["format"], "docker-volume");
    assert_eq!(exported["manifest"]["snapshot"], 1);
    assert_eq!(exported["manifest"]["files"], 4);
    assert_eq!(exported["manifest"]["logical_bytes"], total);
    assert!(exported["projected_cost"]["total_usd"].is_number());
    for (name, bytes) in files {
        let restored = std::fs::read(volume.join(name)).expect("restored file");
        assert_eq!(&restored, bytes, "content mismatch for {name}");
    }
    let manifest: serde_json::Value = serde_json::from_slice(
        &std::fs::read(volume.join(".limnium-volume.json")).expect("manifest"),
    )
    .expect("manifest json");
    assert_eq!(manifest["format"], "docker-volume");
    assert_eq!(manifest["manifest_file"], ".limnium-volume.json");
    assert!(manifest["exported_at_ms"].is_number());

    // Re-exporting without --overwrite refuses; --overwrite replaces.
    let refused = run_fail(
        &[
            "restore",
            "1",
            "--export",
            "docker-volume",
            "--to",
            volume.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(refused.contains("--overwrite"), "{refused}");
    run_json(
        &[
            "restore",
            "1",
            "--export",
            "docker-volume",
            "--to",
            volume.to_str().expect("utf8"),
            "--overwrite",
            "--json",
        ],
        &vault,
    );

    // TAR export: same layout, deterministic USTAR archive.
    let archive = work.join("volume.tar");
    let tar_export = run_json(
        &[
            "restore",
            "1",
            "--export",
            "docker-volume",
            "--to",
            archive.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(tar_export["archive"], true, "{tar_export}");
    assert_eq!(tar_export["files"], 4);
    let tar_bytes = std::fs::read(&archive).expect("tar bytes");
    let entries = read_tar(&tar_bytes);
    for (name, bytes) in files {
        let stored = entries
            .get(*name)
            .unwrap_or_else(|| panic!("missing {name}"));
        assert_eq!(stored, bytes, "tar content mismatch for {name}");
    }
    let tar_manifest: serde_json::Value =
        serde_json::from_slice(entries.get(".limnium-volume.json").expect("tar manifest"))
            .expect("tar manifest json");
    assert_eq!(tar_manifest["format"], "docker-volume");
    assert_eq!(tar_manifest["snapshot"], 1);
    assert_eq!(tar_manifest["files"], 4);
    // Overwrite protection for the archive too.
    let refused = run_fail(
        &[
            "restore",
            "1",
            "--export",
            "docker-volume",
            "--to",
            archive.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(refused.contains("--overwrite"), "{refused}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn docker_volume_export_validation_and_text_output() {
    let work = workdir("validate");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("doc.txt"), b"docker volume").expect("doc");
    run_json(&["init", "--json"], &vault);
    run_json(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "v",
            "--json",
        ],
        &vault,
    );

    // Unknown export kind is refused.
    let unknown = run_fail(
        &[
            "restore",
            "1",
            "--export",
            "bogus",
            "--to",
            work.join("out").to_str().expect("utf8"),
        ],
        &vault,
    );
    assert!(unknown.contains("unknown --export"), "{unknown}");
    assert!(unknown.contains("docker-volume"), "{unknown}");
    assert!(unknown.contains("qcow2"), "{unknown}");

    // --path is not supported with --export.
    let with_path = run_fail(
        &[
            "restore",
            "1",
            "--export",
            "docker-volume",
            "--path",
            "doc.txt",
            "--to",
            work.join("out2").to_str().expect("utf8"),
        ],
        &vault,
    );
    assert!(with_path.contains("--path"), "{with_path}");

    // --export is not routed through the daemon.
    let daemon = run_fail(
        &[
            "--daemon",
            "restore",
            "1",
            "--export",
            "docker-volume",
            "--to",
            work.join("out3").to_str().expect("utf8"),
        ],
        &vault,
    );
    assert!(
        daemon.contains("--export is not supported through the daemon"),
        "{daemon}"
    );

    // Human output summarizes the export.
    let volume = work.join("volume-text");
    let out = run(
        &[
            "restore",
            "1",
            "--export",
            "docker-volume",
            "--to",
            volume.to_str().expect("utf8"),
        ],
        &vault,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("exported docker volume"), "{text}");
    assert!(text.contains("manifest .limnium-volume.json"), "{text}");
    assert!(volume.join(".limnium-volume.json").is_file());

    // A snapshot containing the manifest name is refused.
    std::fs::write(src.join(".limnium-volume.json"), b"{}").expect("collision");
    run_json(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "v2",
            "--json",
        ],
        &vault,
    );
    let collision = run_fail(
        &[
            "restore",
            "2",
            "--export",
            "docker-volume",
            "--to",
            work.join("out4").to_str().expect("utf8"),
        ],
        &vault,
    );
    assert!(
        collision.contains("collides with the volume manifest"),
        "{collision}"
    );
}
