//! Universal restore phase 2 (#207): `limnium restore --export
//! qcow2|vhdx` VM disk images and the boot initramfs.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-vm-export-cli-{}-{name}-{n}",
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

const MARKER: &str = "hello from limnium vm export\n";

fn fixture(work: &Path) -> PathBuf {
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(src.join("docs")).expect("src tree");
    std::fs::write(src.join("docs/hello.txt"), MARKER.as_bytes()).expect("write marker");
    let mut payload = Vec::with_capacity(150 * 1024);
    let mut state: u32 = 0x9E37_79B9;
    for _ in 0..150 * 1024 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        payload.push((state >> 24) as u8);
    }
    std::fs::write(src.join("blob.bin"), &payload).expect("write blob");
    run_json(&["init", "--json"], &vault);
    let entry = run_json(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "vm",
            "--json",
        ],
        &vault,
    );
    assert_eq!(entry["seq"].as_u64(), Some(1));
    vault
}

fn qemu_img_available() -> bool {
    Command::new("qemu-img")
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
}

#[test]
fn vm_export_cli_qcow2_and_vhdx() {
    let work = workdir("cli");
    let _guard = Guard(work.clone());
    let vault = fixture(&work);

    for (kind, name) in [("qcow2", "disk.qcow2"), ("vhdx", "disk.vhdx")] {
        let image = work.join(name);
        let exported = run_json(
            &[
                "restore",
                "1",
                "--export",
                kind,
                "--to",
                image.to_str().expect("utf8"),
                "--json",
            ],
            &vault,
        );
        assert_eq!(exported["format"], kind, "{exported}");
        assert_eq!(exported["snapshot"], 1);
        assert_eq!(exported["files"], 2);
        assert_eq!(exported["partition_offset"], 1024 * 1024);
        assert_eq!(
            exported["virtual_size"].as_u64().unwrap() % (1024 * 1024),
            0
        );
        assert_eq!(exported["sha256"].as_str().unwrap().len(), 64);
        assert!(exported["projected_cost"]["total_usd"].is_number());
        assert!(exported.get("initramfs").is_none());

        // Deterministic re-export to a fresh path has the same digest.
        let again = work.join(format!("again-{name}"));
        let second = run_json(
            &[
                "restore",
                "1",
                "--export",
                kind,
                "--to",
                again.to_str().expect("utf8"),
                "--json",
            ],
            &vault,
        );
        assert_eq!(second["sha256"], exported["sha256"]);

        // Existing target refuses without --overwrite.
        let refused = run_fail(
            &[
                "restore",
                "1",
                "--export",
                kind,
                "--to",
                image.to_str().expect("utf8"),
                "--json",
            ],
            &vault,
        );
        assert!(refused.contains("--overwrite"), "{refused}");

        if qemu_img_available() {
            let out = Command::new("qemu-img")
                .args(["info", "--output=json"])
                .arg(&image)
                .output()
                .expect("qemu-img info");
            assert!(
                out.status.success(),
                "qemu-img info rejected {name}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let info: serde_json::Value =
                serde_json::from_slice(&out.stdout).expect("qemu-img info json");
            assert_eq!(info["format"], kind);
            assert_eq!(info["virtual-size"], exported["virtual_size"]);
        }
    }

    // Unknown export kind names the supported set.
    let bad = run_fail(
        &[
            "restore",
            "1",
            "--export",
            "vmdk",
            "--to",
            work.join("x.vmdk").to_str().expect("utf8"),
        ],
        &vault,
    );
    assert!(bad.contains("qcow2"), "{bad}");
    assert!(bad.contains("vhdx"), "{bad}");
}

#[cfg(target_os = "linux")]
mod boot {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    fn find_busybox() -> Option<PathBuf> {
        let path = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join("busybox");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    fn kernel_candidates() -> Vec<(PathBuf, PathBuf)> {
        let mut pairs: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut add = |vmlinuz: PathBuf, version: &str| {
            let modules = PathBuf::from(format!("/lib/modules/{version}"));
            if vmlinuz.is_file() && modules.is_dir() {
                pairs.push((vmlinuz, modules));
            }
        };
        if let Ok(out) = Command::new("uname").arg("-r").output() {
            let release = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !release.is_empty() {
                add(PathBuf::from(format!("/boot/vmlinuz-{release}")), &release);
            }
        }
        if let Ok(entries) = std::fs::read_dir("/boot") {
            for entry in entries.flatten() {
                let path = entry.path();
                if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
                    if let Some(version) = name.strip_prefix("vmlinuz-") {
                        let version = version.to_string();
                        add(path, &version);
                    }
                }
            }
        }
        pairs
    }

    /// Kernel modules needed to see the virtio disk and mount EROFS, in
    /// dependency order, as (file name, uncompressed bytes).
    #[allow(clippy::case_sensitive_file_extension_comparisons)]
    fn boot_modules(modules_dir: &Path) -> Vec<(String, Vec<u8>)> {
        let version = modules_dir
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_default();
        let mut seen = std::collections::BTreeSet::new();
        let mut files = Vec::new();
        for module in ["virtio_blk", "virtio_pci", "erofs"] {
            let out = Command::new("modprobe")
                .args(["--show-depends", "-S", &version, module])
                .output();
            let Ok(out) = out else {
                eprintln!("modprobe not available");
                return Vec::new();
            };
            if !out.status.success() {
                eprintln!(
                    "modprobe --show-depends -S {version} {module}: {} {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                );
                continue;
            }
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let path = line.trim().strip_prefix("insmod ").unwrap_or("").trim();
                if path.is_empty() || !seen.insert(path.to_string()) {
                    continue;
                }
                let source = Path::new(path);
                let file_name = source
                    .file_name()
                    .map(|name| name.to_string_lossy().to_string())
                    .unwrap_or_default();
                if file_name.ends_with(".ko") {
                    if let Ok(bytes) = std::fs::read(source) {
                        files.push((file_name, bytes));
                    }
                } else if file_name.ends_with(".ko.zst") {
                    let decompressed = Command::new("zstd").args(["-dc"]).arg(source).output();
                    if let Ok(out) = decompressed {
                        if out.status.success() {
                            files
                                .push((file_name.trim_end_matches(".zst").to_string(), out.stdout));
                        }
                    } else {
                        eprintln!("zstd not available to decompress {path}");
                    }
                }
            }
        }
        files
    }

    fn cpio_bytes(entries: &[(String, u32, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (index, (name, mode, data)) in entries.iter().enumerate() {
            let ino = index as u32 + 1;
            let namesize = name.len() + 1;
            let nlink = if mode & 0o040_000 != 0 { 2 } else { 1 };
            let header = format!(
                "070701{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
                ino,
                mode,
                0,
                0,
                nlink,
                0,
                data.len(),
                0,
                0,
                0,
                0,
                namesize,
                0
            );
            out.extend_from_slice(header.as_bytes());
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out.extend_from_slice(data);
            while out.len() % 4 != 0 {
                out.push(0);
            }
        }
        let name = "TRAILER!!!";
        let header = format!(
            "070701{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
            0,
            0,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            name.len() + 1,
            0
        );
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut child = Command::new("gzip")
            .args(["-c", "-n"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn gzip");
        child
            .stdin
            .take()
            .expect("gzip stdin")
            .write_all(bytes)
            .expect("write gzip input");
        let out = child.wait_with_output().expect("gzip output");
        assert!(out.status.success(), "gzip failed");
        out.stdout
    }

    /// Combine the exported initramfs with the host's virtio/EROFS kernel
    /// modules (concatenated gzip members; the kernel unpacks all of them
    /// in order, so the exported /init wins for duplicate paths).
    fn combined_initramfs(exported_initramfs: &Path, modules: &[(String, Vec<u8>)]) -> Vec<u8> {
        let mut entries: Vec<(String, u32, Vec<u8>)> = Vec::new();
        let mut order = String::new();
        for (name, bytes) in modules {
            entries.push((format!("mods/{name}"), 0o100_644, bytes.clone()));
            order.push_str("/mods/");
            order.push_str(name);
            order.push('\n');
        }
        entries.push(("modules.order".to_string(), 0o100_644, order.into_bytes()));
        let extra = gzip(&cpio_bytes(&entries));
        let mut combined = std::fs::read(exported_initramfs).expect("initramfs bytes");
        combined.extend_from_slice(&extra);
        combined
    }

    fn boot_qemu(
        qemu: &Path,
        kernel: &Path,
        initramfs: &Path,
        image: &Path,
        format: &str,
    ) -> String {
        let mut child = Command::new(qemu)
            .args([
                "-m",
                "512",
                "-cpu",
                "max",
                "-nographic",
                "-no-reboot",
                "-kernel",
            ])
            .arg(kernel)
            .arg("-initrd")
            .arg(initramfs)
            .args([
                "-append",
                "console=ttyS0 panic=5 limnium.selftest=1",
                "-drive",
            ])
            .arg(format!(
                "file={},format={format},if=virtio",
                image.to_string_lossy()
            ))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn qemu-system-x86_64");
        let mut stdout = child.stdout.take().expect("qemu stdout");
        let mut stderr = child.stderr.take().expect("qemu stderr");
        let out_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout.read_to_end(&mut buf);
            buf
        });
        let err_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stderr.read_to_end(&mut buf);
            buf
        });
        let deadline = Instant::now() + Duration::from_secs(180);
        loop {
            if let Some(status) = child.try_wait().expect("wait qemu") {
                let out = out_reader.join().expect("stdout reader");
                let err = err_reader.join().expect("stderr reader");
                let text = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out),
                    String::from_utf8_lossy(&err)
                );
                assert!(
                    status.success() || text.contains("LIMNIUM_SELFTEST_OK"),
                    "qemu exit {status}:\n{text}"
                );
                return text;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                let out = out_reader.join().expect("stdout reader");
                let err = err_reader.join().expect("stderr reader");
                let text = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out),
                    String::from_utf8_lossy(&err)
                );
                let tail: String = text
                    .chars()
                    .rev()
                    .take(8000)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect();
                panic!("qemu boot timed out after 180s:\n{tail}");
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exported_images_boot_under_qemu_and_expose_restored_files() {
        let qemu = PathBuf::from(
            std::env::var("QEMU_BIN").unwrap_or_else(|_| "qemu-system-x86_64".to_string()),
        );
        let qemu_ok = Command::new(&qemu)
            .arg("--version")
            .output()
            .is_ok_and(|out| out.status.success());
        if !qemu_ok {
            eprintln!("skipping qemu boot test: {qemu:?} not available");
            return;
        }
        let Some(busybox) = find_busybox() else {
            eprintln!("skipping qemu boot test: busybox not found (install busybox-static)");
            return;
        };
        let mut chosen = None;
        for (kernel, modules_dir) in kernel_candidates() {
            let modules = boot_modules(&modules_dir);
            if !modules.is_empty() {
                chosen = Some((kernel, modules));
                break;
            }
        }
        let Some((kernel, modules)) = chosen else {
            eprintln!("skipping qemu boot test: no kernel with loadable virtio/erofs modules");
            return;
        };

        let work = workdir("boot");
        let _guard = Guard(work.clone());
        let vault = fixture(&work);
        for (kind, name) in [("qcow2", "disk.qcow2"), ("vhdx", "disk.vhdx")] {
            let image = work.join(name);
            let initramfs = work.join(format!("initramfs-{kind}.cpio.gz"));
            let exported = run_json(
                &[
                    "restore",
                    "1",
                    "--export",
                    kind,
                    "--to",
                    image.to_str().expect("utf8"),
                    "--initramfs-to",
                    initramfs.to_str().expect("utf8"),
                    "--busybox",
                    busybox.to_str().expect("utf8"),
                    "--json",
                ],
                &vault,
            );
            assert_eq!(exported["initramfs"], initramfs.to_string_lossy().as_ref());
            assert_eq!(
                exported["initramfs_sha256"].as_str().map(str::len),
                Some(64)
            );
            let combined = work.join(format!("combined-{kind}.cpio.gz"));
            std::fs::write(&combined, combined_initramfs(&initramfs, &modules))
                .expect("write combined initramfs");
            let text = boot_qemu(&qemu, &kernel, &combined, &image, kind);
            assert!(
                text.contains("LIMNIUM_SELFTEST_OK"),
                "{kind} boot missing selftest marker:\n{text}"
            );
            assert!(
                text.contains("restored snapshot 1 mounted"),
                "{kind} boot missing init message:\n{text}"
            );
            assert!(
                text.contains("hello from limnium vm export"),
                "{kind} boot output missing restored file content:\n{text}"
            );
            println!("LIMNIUM_BOOT_TEST_PASSED kind={kind}");
        }
    }
}
