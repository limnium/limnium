//! Universal restore phase 2 (#207): bootable VM disk-image export
//! (QCOW2/VHDX with a GPT partition holding the EROFS snapshot tree).

use std::path::{Path, PathBuf};
use std::process::Command;

use limnium_core::vm_export::{export_vm_image, VmExportOptions, VmImageFormat};
use limnium_core::{SnapshotOptions, Vault};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-vm-export-{}-{name}-{n}",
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

fn qemu_img_available() -> bool {
    Command::new("qemu-img")
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
}

fn fixture(work: &Path) -> (Vault, PathBuf) {
    let source = work.join("src");
    std::fs::create_dir_all(source.join("docs")).expect("docs dir");
    std::fs::create_dir_all(source.join("data")).expect("data dir");
    std::fs::write(
        source.join("docs/hello.txt"),
        b"hello from limnium snapshot\n",
    )
    .expect("hello");
    // Deterministic pseudo-random payload spanning several 64 KiB clusters
    // and 1 MiB blocks: (i * 31 + 7) mod 251 is non-zero most bytes.
    let mut payload = Vec::with_capacity(200 * 1024);
    let mut state: u32 = 0x1234_5678;
    for _ in 0..200 * 1024 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        payload.push((state >> 24) as u8);
    }
    std::fs::write(source.join("data/blob.bin"), &payload).expect("blob");
    let mut vault = Vault::open(&work.join("vault")).expect("open vault");
    vault
        .snapshot(&source, "vm", &SnapshotOptions::default())
        .expect("snapshot");
    (vault, source)
}

fn to_raw(image: &Path, raw: &Path) {
    let out = Command::new("qemu-img")
        .args(["convert", "-O", "raw"])
        .arg(image)
        .arg(raw)
        .output()
        .expect("spawn qemu-img");
    assert!(
        out.status.success(),
        "qemu-img convert failed for {}: {}",
        image.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn exports_deterministic_qcow2_and_vhdx_images() {
    let work = workdir("images");
    let _guard = Guard(work.clone());
    let (mut vault, _source) = fixture(&work);
    let have_qemu = qemu_img_available();

    for (format, name) in [
        (VmImageFormat::Qcow2, "disk.qcow2"),
        (VmImageFormat::Vhdx, "disk.vhdx"),
    ] {
        let first = work.join(format!("a-{name}"));
        let second = work.join(format!("b-{name}"));
        let options = VmExportOptions {
            format,
            initramfs: None,
            busybox: None,
            overwrite: false,
        };
        let report = export_vm_image(&mut vault, 1, &first, &options).expect("export");
        assert_eq!(report.format, format.name());
        assert_eq!(report.files, 2, "{report:?}");
        assert!(report.erofs_bytes > 1024, "{report:?}");
        assert_eq!(report.partition_offset, 1024 * 1024);
        assert!(report.virtual_size >= report.partition_offset + report.partition_bytes);
        assert_eq!(report.virtual_size % (1024 * 1024), 0);
        assert_eq!(report.sha256.len(), 64);
        assert_eq!(report.disk_guid.len(), 36);
        assert_eq!(report.partition_guid.len(), 36);
        assert_eq!(
            std::fs::metadata(&first).expect("stat").len(),
            report.file_size
        );

        // Determinism: same snapshot + format => byte-identical image.
        let again = export_vm_image(&mut vault, 1, &second, &options).expect("export again");
        assert_eq!(again.sha256, report.sha256);
        assert_eq!(again.file_size, report.file_size);

        // Existing target refused without overwrite.
        let error = export_vm_image(&mut vault, 1, &first, &options)
            .expect_err("existing target must fail");
        assert!(error.to_string().contains("already exists"), "{error}");

        if have_qemu {
            let raw = work.join(format!("{name}.raw"));
            to_raw(&first, &raw);
            let bytes = std::fs::read(&raw).expect("raw");
            assert_eq!(bytes.len() as u64, report.virtual_size);
            // Protective MBR + primary GPT.
            assert_eq!(&bytes[510..512], &[0x55, 0xAA]);
            assert_eq!(&bytes[512..520], b"EFI PART");
            // Partition 1 starts at 1 MiB and holds EROFS (superblock magic
            // 0xE0F5E1E2 at offset 1024 of the partition).
            let offset = report.partition_offset as usize;
            assert_eq!(
                &bytes[offset + 1024..offset + 1028],
                &[0xE2, 0xE1, 0xF5, 0xE0]
            );
            // The plain EROFS payload contains the restored file bytes.
            let marker = b"hello from limnium snapshot\n";
            let partition = &bytes[offset..offset + report.partition_bytes as usize];
            assert!(
                partition
                    .windows(marker.len())
                    .any(|window| window == marker),
                "restored text missing from the {} image",
                format.name()
            );
            // Backup GPT header sits at the last sector.
            let last = bytes.len() - 512;
            assert_eq!(&bytes[last..last + 8], b"EFI PART");
        }
    }
}

#[cfg(unix)]
#[test]
fn nested_symlink_hardlink_export_passes_erofs_self_verification() {
    let work = workdir("links");
    let _guard = Guard(work.clone());
    let source = work.join("src");
    std::fs::create_dir_all(source.join("docs")).expect("docs dir");
    std::fs::create_dir_all(source.join("data")).expect("data dir");
    std::fs::create_dir_all(source.join("nested/deep")).expect("nested dirs");
    std::fs::write(
        source.join("docs/hello.txt"),
        b"hello from limnium snapshot\n",
    )
    .expect("hello");
    std::fs::write(source.join("nested/deep/note.txt"), b"nested note\n").expect("note");
    std::fs::write(source.join("data/blob.bin"), vec![0x5Au8; 96 * 1024]).expect("blob");
    std::os::unix::fs::symlink("docs/hello.txt", source.join("link.txt")).expect("symlink");
    std::fs::hard_link(source.join("data/blob.bin"), source.join("data/hard.bin"))
        .expect("hardlink");
    let mut vault = Vault::open(&work.join("vault")).expect("open vault");
    vault
        .snapshot(&source, "links", &SnapshotOptions::default())
        .expect("snapshot");

    let first = work.join("first.qcow2");
    let second = work.join("second.qcow2");
    let options = VmExportOptions {
        format: VmImageFormat::Qcow2,
        initramfs: None,
        busybox: None,
        overwrite: false,
    };
    let report = export_vm_image(&mut vault, 1, &first, &options).expect("export");
    let verification = &report.erofs_verification;
    assert!(verification.verified, "{verification:?}");
    assert!(verification.error.is_none(), "{verification:?}");
    assert_eq!(verification.bytes, report.erofs_bytes);
    assert_eq!(verification.sha256.as_deref().map(str::len), Some(64));
    assert_eq!(verification.entries, 10, "{verification:?}");
    assert_eq!(verification.inodes, 9, "{verification:?}");
    assert!(
        verification.entries > verification.inodes,
        "the hard link must share its inode: {verification:?}"
    );
    let json = serde_json::to_value(&report).expect("serialize report");
    assert_eq!(json["erofs_verification"]["verified"], true, "{json}");
    assert_eq!(json["erofs_verified"], true, "{json}");
    assert_eq!(
        json["erofs_verification"]["sha256"].as_str().map(str::len),
        Some(64),
        "{json}"
    );

    // Determinism: same snapshot + format => identical EROFS bytes.
    let again = export_vm_image(&mut vault, 1, &second, &options).expect("export again");
    assert_eq!(again.sha256, report.sha256);
    assert_eq!(
        again.erofs_verification.sha256, verification.sha256,
        "EROFS checksum must be deterministic"
    );
}

#[test]
fn missing_initramfs_busybox_fails_cleanly() {
    let work = workdir("initramfs");
    let _guard = Guard(work.clone());
    let (mut vault, _source) = fixture(&work);
    let image = work.join("disk.qcow2");
    let initramfs = work.join("initramfs.cpio.gz");
    let options = VmExportOptions {
        format: VmImageFormat::Qcow2,
        initramfs: Some(initramfs.clone()),
        busybox: Some(work.join("missing-busybox")),
        overwrite: false,
    };
    let error = export_vm_image(&mut vault, 1, &image, &options)
        .expect_err("missing busybox must fail the initramfs export");
    assert!(error.to_string().contains("busybox"), "{error}");
    assert!(!initramfs.exists());
}
