//! Restore/export targets (#305): VMDK and VHD VM containers, OCI
//! container images, Kubernetes PVC restore packages, and NBD/iSCSI
//! client scripts.
#![allow(
    clippy::similar_names,
    clippy::needless_range_loop,
    clippy::assert_is_empty
)]

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use limnium_core::connect_scripts::{
    nbd_client_scripts, write_nbd_client_scripts, NbdConnectConfig,
};
use limnium_core::k8s_pvc::{export_k8s_pvc, K8sPvcReport, PvcExportOptions};
use limnium_core::oci_image::{export_oci_image, validate_repo_tag};
use limnium_core::vm_export::{export_vm_image, VmExportOptions, VmImageFormat};
use limnium_core::{SnapshotOptions, Vault};
use serde_json::Value;

struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-restore-targets-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn fixture(work: &Path) -> Vault {
    let source = work.join("src");
    std::fs::create_dir_all(source.join("docs")).expect("docs dir");
    std::fs::create_dir_all(source.join("data")).expect("data dir");
    std::fs::write(source.join("docs/note.txt"), b"targets fixture note\n").expect("note");
    let mut payload = Vec::with_capacity(96 * 1024);
    let mut state: u32 = 0x1234_5678;
    for _ in 0..96 * 1024 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        payload.push((state >> 24) as u8);
    }
    std::fs::write(source.join("data/blob.bin"), &payload).expect("blob");
    let mut vault = Vault::open(&work.join("vault")).expect("open vault");
    vault
        .snapshot(&source, "targets", &SnapshotOptions::default())
        .expect("snapshot");
    vault
}

fn qemu_img() -> bool {
    Command::new("qemu-img")
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
}

/// Minimal USTAR reader: name -> bytes; asserts header checksums.
fn read_tar(bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut offset = 0usize;
    while offset + 512 <= bytes.len() {
        let header = &bytes[offset..offset + 512];
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        assert_eq!(&header[257..263], b"ustar\0", "ustar magic at {offset}");
        let name_end = header[..100]
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(100);
        let name = String::from_utf8(header[..name_end].to_vec()).expect("utf8 name");
        let size_field = std::str::from_utf8(&header[124..136])
            .expect("ascii size")
            .trim_matches(|c: char| c == '\0' || c == ' ');
        let size = usize::from_str_radix(size_field, 8).expect("octal size");
        let stored = std::str::from_utf8(&header[148..156])
            .expect("ascii checksum")
            .trim_matches(|c: char| c == '\0' || c == ' ');
        let expected = u32::from_str_radix(stored, 8).expect("octal checksum");
        let mut copy = header.to_vec();
        copy[148..156].copy_from_slice(b"        ");
        let actual: u32 = copy.iter().map(|byte| u32::from(*byte)).sum();
        assert_eq!(actual, expected, "checksum for {name}");
        let mtime = std::str::from_utf8(&header[136..148])
            .expect("mtime")
            .trim_matches(|c: char| c == '\0' || c == ' ');
        assert_eq!(
            u64::from_str_radix(mtime, 8).expect("octal mtime"),
            0,
            "mtime must be pinned to 0 for {name}"
        );
        let data_start = offset + 512;
        let data = bytes[data_start..data_start + size].to_vec();
        out.insert(name, data);
        let pad = (512 - (size % 512)) % 512;
        offset = data_start + size + pad;
    }
    out
}

fn gunzip(bytes: &[u8]) -> Vec<u8> {
    let mut decoder = flate2::read::GzDecoder::new(bytes);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out).expect("gunzip");
    assert_eq!(&bytes[..4], &[0x1f, 0x8b, 0x08, 0x00], "gzip magic");
    assert_eq!(&bytes[4..8], &[0, 0, 0, 0], "gzip mtime pinned to 0");
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("u32"))
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().expect("u64"))
}

fn reconstruct_vmdk(bytes: &[u8], virtual_size: u64) -> Vec<u8> {
    assert_eq!(&bytes[0..4], b"KDMV", "vmdk magic");
    assert_eq!(u32_at(bytes, 4), 1, "vmdk version");
    assert_eq!(u32_at(bytes, 8), 3, "vmdk flags (newline + RGD)");
    let capacity_sectors = u64_at(bytes, 12);
    assert_eq!(capacity_sectors, virtual_size / 512);
    assert_eq!(u64_at(bytes, 20), 128, "grain size sectors");
    assert_eq!(u64_at(bytes, 28), 1, "descriptor offset");
    assert_eq!(u64_at(bytes, 36), 20, "descriptor size");
    assert_eq!(u32_at(bytes, 44), 512, "numGTEsPerGT");
    let rgd_offset = u64_at(bytes, 48) as usize;
    let gd_offset = u64_at(bytes, 56) as usize;
    let over_head = u64_at(bytes, 64) as usize;
    assert_eq!(rgd_offset, 21);
    assert_eq!(over_head % 128, 0);
    assert!(over_head < bytes.len());
    let num_grains = virtual_size.div_ceil(64 * 1024) as usize;
    let num_gts = num_grains.div_ceil(512);
    let mut raw = vec![0u8; virtual_size as usize];
    for gt in 0..num_gts {
        let primary_gd_entry = u32_at(bytes, gd_offset * 512 + gt * 4) as usize;
        let redundant_gd_entry = u32_at(bytes, rgd_offset * 512 + gt * 4) as usize;
        assert!(primary_gd_entry * 512 + 2048 <= bytes.len());
        assert!(redundant_gd_entry * 512 + 2048 <= bytes.len());
        for slot in 0..512 {
            let grain = gt * 512 + slot;
            if grain >= num_grains {
                break;
            }
            let entry = u32_at(bytes, primary_gd_entry * 512 + slot * 4) as usize;
            assert_eq!(
                entry,
                u32_at(bytes, redundant_gd_entry * 512 + slot * 4) as usize,
                "redundant grain table matches primary"
            );
            if entry == 0 {
                continue;
            }
            assert!(entry >= over_head);
            let start = grain * 64 * 1024;
            let len = (virtual_size as usize - start).min(64 * 1024);
            raw[start..start + len].copy_from_slice(&bytes[entry * 512..entry * 512 + len]);
        }
    }
    raw
}

fn parse_vhd_footer(bytes: &[u8], virtual_size: u64) -> (u16, u8, u8, [u8; 16]) {
    assert_eq!(bytes.len() as u64, virtual_size + 512);
    let footer = &bytes[bytes.len() - 512..];
    assert_eq!(&footer[0..8], b"conectix", "vhd cookie");
    assert_eq!(
        u32::from_be_bytes(footer[8..12].try_into().expect("features")),
        2
    );
    assert_eq!(
        u32::from_be_bytes(footer[12..16].try_into().expect("version")),
        0x0001_0000
    );
    assert_eq!(
        u64::from_be_bytes(footer[16..24].try_into().expect("data offset")),
        u64::MAX
    );
    assert_eq!(
        u32::from_be_bytes(footer[24..28].try_into().expect("timestamp")),
        0
    );
    assert_eq!(&footer[28..32], b"limn");
    assert_eq!(&footer[36..40], b"Lnux");
    assert_eq!(
        u64::from_be_bytes(footer[40..48].try_into().expect("original size")),
        virtual_size
    );
    assert_eq!(
        u64::from_be_bytes(footer[48..56].try_into().expect("current size")),
        virtual_size
    );
    let cylinders = u16::from_be_bytes(footer[56..58].try_into().expect("cylinders"));
    let heads = footer[58];
    let spt = footer[59];
    assert!(cylinders > 0, "geometry cylinders");
    assert!(heads > 0 && spt > 0, "geometry heads/spt");
    assert_eq!(
        u32::from_be_bytes(footer[60..64].try_into().expect("disk type")),
        2,
        "fixed disk type"
    );
    let stored = u32::from_be_bytes(footer[64..68].try_into().expect("checksum"));
    let mut copy = footer.to_vec();
    copy[64..68].fill(0);
    let sum: u32 = copy
        .iter()
        .fold(0u32, |acc, byte| acc.wrapping_add(u32::from(*byte)));
    assert_eq!(stored, !sum, "vhd footer checksum");
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&footer[68..84]);
    assert!(uuid.iter().any(|byte| *byte != 0), "vhd unique id");
    (cylinders, heads, spt, uuid)
}

fn assert_disk_layout(raw: &[u8], partition_offset: usize) {
    assert_eq!(&raw[510..512], &[0x55, 0xAA], "protective MBR");
    assert_eq!(&raw[512..520], b"EFI PART", "primary GPT");
    assert_eq!(
        &raw[partition_offset + 1024..partition_offset + 1028],
        &[0xE2, 0xE1, 0xF5, 0xE0],
        "EROFS superblock magic"
    );
    let marker = b"targets fixture note\n";
    assert!(
        raw[partition_offset..]
            .windows(marker.len())
            .any(|window| window == marker),
        "restored file content present in EROFS partition"
    );
    let last = raw.len() - 512;
    assert_eq!(&raw[last..last + 8], b"EFI PART", "backup GPT at disk end");
}

#[test]
#[allow(clippy::too_many_lines)]
fn vm_export_supports_vmdk_and_vhd_containers() {
    let work = workdir("vm-formats");
    let _guard = Guard(work.clone());
    let mut vault = fixture(&work);
    assert_eq!(VmImageFormat::parse("vmdk"), Some(VmImageFormat::Vmdk));
    assert_eq!(VmImageFormat::parse("VHD"), Some(VmImageFormat::Vhd));
    assert_eq!(VmImageFormat::Vmdk.name(), "vmdk");
    assert_eq!(VmImageFormat::Vhd.name(), "vhd");
    let have_qemu = qemu_img();

    for (format, filename) in [
        (VmImageFormat::Vmdk, "disk.vmdk"),
        (VmImageFormat::Vhd, "disk.vhd"),
    ] {
        let first_dir = work.join(format!("first-{}", format.name()));
        let second_dir = work.join(format!("second-{}", format.name()));
        std::fs::create_dir_all(&first_dir).expect("dir");
        std::fs::create_dir_all(&second_dir).expect("dir");
        let first = first_dir.join(filename);
        let second = second_dir.join(filename);
        let options = VmExportOptions {
            format,
            initramfs: None,
            busybox: None,
            overwrite: false,
        };
        let report = export_vm_image(&mut vault, 1, &first, &options).expect("export");
        assert_eq!(report.format, format.name());
        assert_eq!(report.files, 2);
        assert!(report.erofs_verified);
        assert_eq!(report.partition_offset, 1024 * 1024);
        assert_eq!(report.sha256.len(), 64);
        assert_eq!(
            std::fs::metadata(&first).expect("stat").len(),
            report.file_size
        );
        // Determinism: same snapshot + same target basename => identical bytes.
        let again = export_vm_image(&mut vault, 1, &second, &options).expect("export again");
        assert_eq!(again.sha256, report.sha256, "{format:?} determinism");
        assert_eq!(again.file_size, report.file_size);
        assert_eq!(
            std::fs::read(&first).expect("first"),
            std::fs::read(&second).expect("second")
        );
        let error = export_vm_image(&mut vault, 1, &first, &options).expect_err("exists");
        assert!(error.to_string().contains("already exists"), "{error}");

        let bytes = std::fs::read(&first).expect("bytes");
        let raw = match format {
            VmImageFormat::Vmdk => {
                assert_eq!(report.virtual_size % 512, 0);
                let raw = reconstruct_vmdk(&bytes, report.virtual_size);
                // Descriptor references the target file name and type.
                let descriptor = String::from_utf8_lossy(&bytes[512..512 + 20 * 512]).to_string();
                assert!(
                    descriptor.contains("createType=\"monolithicSparse\""),
                    "{descriptor}"
                );
                assert!(
                    descriptor.contains(&format!(
                        "RW {} SPARSE \"{filename}\"",
                        report.virtual_size / 512
                    )),
                    "{descriptor}"
                );
                assert!(descriptor.contains("ddb.adapterType = \"ide\""));
                raw
            }
            VmImageFormat::Vhd => {
                let (cylinders, heads, spt, _uuid) = parse_vhd_footer(&bytes, report.virtual_size);
                assert!(cylinders > 0 && heads > 0 && spt > 0);
                bytes[..report.virtual_size as usize].to_vec()
            }
            _ => unreachable!(),
        };
        assert_eq!(raw.len() as u64, report.virtual_size);
        assert_disk_layout(&raw, report.partition_offset as usize);

        if have_qemu {
            let out_raw = work.join(format!("qemu-{}.raw", format.name()));
            let qemu_format = match format {
                VmImageFormat::Vmdk => "vmdk",
                VmImageFormat::Vhd => "vpc",
                _ => unreachable!(),
            };
            let output = Command::new("qemu-img")
                .args(["convert", "-f", qemu_format, "-O", "raw"])
                .arg(&first)
                .arg(&out_raw)
                .output()
                .expect("spawn qemu-img");
            assert!(
                output.status.success(),
                "qemu-img convert failed for {}: {}",
                format.name(),
                String::from_utf8_lossy(&output.stderr)
            );
            let converted = std::fs::read(&out_raw).expect("raw");
            assert_eq!(
                converted.len(),
                raw.len(),
                "qemu raw size for {}",
                format.name()
            );
            assert_eq!(converted, raw, "qemu raw bytes for {}", format.name());
        }
    }
}

fn parse_oci_archive(bytes: &[u8]) -> (Value, Value, Value, Vec<u8>) {
    let entries = read_tar(bytes);
    assert_eq!(
        entries.get("oci-layout").map(Vec::as_slice),
        Some(&br#"{"imageLayoutVersion":"1.0.0"}"#[..])
    );
    let index: Value =
        serde_json::from_slice(entries.get("index.json").expect("index")).expect("index json");
    assert_eq!(index["schemaVersion"], 2);
    let manifest_desc = &index["manifests"][0];
    let manifest_digest = manifest_desc["digest"].as_str().expect("manifest digest");
    let manifest_blob_name = format!(
        "blobs/sha256/{}",
        manifest_digest.trim_start_matches("sha256:")
    );
    let manifest_bytes = entries.get(&manifest_blob_name).expect("manifest blob");
    assert_eq!(
        manifest_desc["size"].as_u64(),
        Some(manifest_bytes.len() as u64)
    );
    assert_eq!(
        sha256_hex(manifest_bytes),
        manifest_digest.trim_start_matches("sha256:")
    );
    let manifest: Value = serde_json::from_slice(manifest_bytes).expect("manifest json");
    assert_eq!(manifest["schemaVersion"], 2);
    let config_digest = manifest["config"]["digest"]
        .as_str()
        .expect("config digest");
    let config_blob = entries
        .get(&format!(
            "blobs/sha256/{}",
            config_digest.trim_start_matches("sha256:")
        ))
        .expect("config blob");
    assert_eq!(
        sha256_hex(config_blob),
        config_digest.trim_start_matches("sha256:")
    );
    assert_eq!(
        manifest["config"]["size"].as_u64(),
        Some(config_blob.len() as u64)
    );
    let config: Value = serde_json::from_slice(config_blob).expect("config json");
    let layer_digest = manifest["layers"][0]["digest"]
        .as_str()
        .expect("layer digest");
    let layer_blob = entries
        .get(&format!(
            "blobs/sha256/{}",
            layer_digest.trim_start_matches("sha256:")
        ))
        .expect("layer blob");
    assert_eq!(
        sha256_hex(layer_blob),
        layer_digest.trim_start_matches("sha256:")
    );
    assert_eq!(
        manifest["layers"][0]["size"].as_u64(),
        Some(layer_blob.len() as u64)
    );
    let layer = gunzip(layer_blob);
    assert_eq!(
        config["rootfs"]["diff_ids"][0].as_str(),
        Some(format!("sha256:{}", sha256_hex(&layer)).as_str())
    );
    (index, manifest, config, layer)
}

#[test]
#[allow(clippy::too_many_lines)]
fn oci_image_export_is_loadable_oci_layout_and_deterministic() {
    let work = workdir("oci");
    let _guard = Guard(work.clone());
    let mut vault = fixture(&work);
    let listing = vault.restore_listing(1).expect("listing");
    let expected: Vec<(String, u64)> = listing
        .rows
        .into_iter()
        .filter(|row| row.kind == limnium_core::NodeKind::File)
        .map(|row| (row.path, row.size))
        .collect();
    let logical: u64 = expected.iter().map(|(_, size)| *size).sum();

    let first = work.join("first.tar");
    let second = work.join("second.tar");
    let report = export_oci_image(&mut vault, 1, &first, false, None).expect("export");
    let again = export_oci_image(&mut vault, 1, &second, false, None).expect("export again");
    assert_eq!(report.format, "oci-image");
    assert_eq!(report.repo_tag, "limnium/restore:snapshot-1");
    assert_eq!(report.files, 2);
    assert_eq!(report.logical_bytes, logical);
    assert_eq!(report.sha256, again.sha256);
    assert_eq!(report.layer_sha256, again.layer_sha256);
    assert_eq!(report.diff_id, again.diff_id);
    assert_eq!(report.config_sha256, again.config_sha256);
    assert_eq!(report.manifest_sha256, again.manifest_sha256);
    assert_eq!(report.index_sha256, again.index_sha256);
    assert_eq!(
        report.file_size,
        std::fs::metadata(&first).expect("stat").len()
    );
    assert_eq!(
        sha256_hex(&std::fs::read(&first).expect("bytes")),
        report.sha256
    );
    assert_eq!(
        std::fs::read(&first).expect("a"),
        std::fs::read(&second).expect("b")
    );
    let report_json = serde_json::to_value(&report).expect("json");
    assert_eq!(report_json["format"], "oci-image");
    assert!(report_json["projected_cost"].is_null());

    let bytes = std::fs::read(&first).expect("bytes");
    let (index, manifest, config, layer) = parse_oci_archive(&bytes);
    assert_eq!(
        index["manifests"][0]["annotations"]["org.opencontainers.image.ref.name"],
        "limnium/restore:snapshot-1"
    );
    assert_eq!(
        manifest["mediaType"],
        "application/vnd.oci.image.manifest.v1+json"
    );
    assert_eq!(
        manifest["config"]["mediaType"],
        "application/vnd.oci.image.config.v1+json"
    );
    assert_eq!(
        manifest["layers"][0]["mediaType"],
        "application/vnd.oci.image.layer.v1.tar+gzip"
    );
    assert_eq!(config["architecture"], "amd64");
    assert_eq!(config["os"], "linux");
    assert_eq!(config["config"]["WorkingDir"], "/data");
    assert_eq!(config["created"], "1970-01-01T00:00:00Z");
    let layer_entries = read_tar(&layer);
    assert_eq!(
        layer_entries.get("data/docs/note.txt").map(Vec::as_slice),
        Some(&b"targets fixture note\n"[..])
    );
    let blob = layer_entries
        .get("data/data/blob.bin")
        .expect("blob in layer");
    assert_eq!(blob.len(), 96 * 1024);
    assert_eq!(blob[0], {
        let state = 0x1234_5678u32
            .wrapping_mul(1_664_525)
            .wrapping_add(1_013_904_223);
        (state >> 24) as u8
    });

    // Existing target requires overwrite; overwrite reproduces identical bytes.
    let error = export_oci_image(&mut vault, 1, &first, false, None).expect_err("exists");
    assert!(error.to_string().contains("already exists"), "{error}");
    let overwritten = export_oci_image(&mut vault, 1, &first, true, None).expect("overwrite");
    assert_eq!(overwritten.sha256, report.sha256);

    // Custom repo tag is embedded in annotations.
    let tagged = work.join("tagged.tar");
    let tagged_report = export_oci_image(
        &mut vault,
        1,
        &tagged,
        false,
        Some("registry.example/limnium/restore:v1"),
    )
    .expect("tagged");
    assert_eq!(
        tagged_report.repo_tag,
        "registry.example/limnium/restore:v1"
    );
    let (index, _, _, _) = parse_oci_archive(&std::fs::read(&tagged).expect("tagged"));
    assert_eq!(
        index["manifests"][0]["annotations"]["org.opencontainers.image.ref.name"],
        "registry.example/limnium/restore:v1"
    );
    assert!(validate_repo_tag("limnium/restore:snapshot-1").is_ok());
    assert!(validate_repo_tag("has space").is_err());
    assert!(validate_repo_tag("").is_err());
    assert!(export_oci_image(&mut vault, 99, &work.join("missing.tar"), false, None).is_err());
}

#[test]
#[allow(clippy::too_many_lines)]
fn k8s_pvc_export_package_roundtrip() {
    let work = workdir("k8s");
    let _guard = Guard(work.clone());
    let mut vault = fixture(&work);
    let first = work.join("a/pkg");
    let second = work.join("b/pkg");
    let report =
        export_k8s_pvc(&mut vault, 1, &first, &PvcExportOptions::default()).expect("export");
    let again =
        export_k8s_pvc(&mut vault, 1, &second, &PvcExportOptions::default()).expect("again");
    assert_eq!(report.format, "k8s-pvc");
    assert!(!report.archive);
    assert_eq!(report.pvc_name, "pkg");
    assert_eq!(report.namespace, "default");
    assert_eq!(report.files, 2);
    assert_eq!(report.logical_bytes, 96 * 1024 + 21);
    assert!(report.storage_request.ends_with("Mi") || report.storage_request.ends_with("Gi"));
    assert_eq!(
        report.package_files,
        vec![
            "data.tar.gz",
            "pvc.yaml",
            "restore-pod.yaml",
            "restore.sh",
            "manifest.json"
        ]
    );
    assert_eq!(
        report.data_tar_gz_bytes,
        std::fs::metadata(first.join("data.tar.gz"))
            .expect("stat")
            .len()
    );
    assert_eq!(
        report.data_tar_gz_sha256,
        sha256_hex(&std::fs::read(first.join("data.tar.gz")).expect("read"))
    );
    assert_eq!(report.data_tar_gz_sha256, again.data_tar_gz_sha256);
    assert_eq!(report.package_files, again.package_files);
    for name in &report.package_files {
        assert_eq!(
            std::fs::read(first.join(name)).expect("first"),
            std::fs::read(second.join(name)).expect("second"),
            "deterministic {name}"
        );
    }
    let pvc = std::fs::read_to_string(first.join("pvc.yaml")).expect("pvc");
    assert!(pvc.contains("kind: PersistentVolumeClaim"), "{pvc}");
    assert!(pvc.contains("name: pkg"), "{pvc}");
    assert!(pvc.contains("namespace: default"), "{pvc}");
    assert!(pvc.contains("ReadWriteOnce"), "{pvc}");
    assert!(
        pvc.contains(&format!("storage: {}", report.storage_request)),
        "{pvc}"
    );
    let pod = std::fs::read_to_string(first.join("restore-pod.yaml")).expect("pod");
    assert!(pod.contains("claimName: pkg"), "{pod}");
    assert!(pod.contains("mountPath: /pvc"), "{pod}");
    assert!(pod.contains("mountPath: /transfer"), "{pod}");
    assert!(pod.contains("busybox:1.36"), "{pod}");
    assert!(
        pod.contains("pod name") || pod.contains("name: pkg-restore"),
        "{pod}"
    );
    let script = std::fs::read_to_string(first.join("restore.sh")).expect("script");
    assert!(script.contains("kubectl apply"), "{script}");
    assert!(script.contains("kubectl cp data.tar.gz"), "{script}");
    assert!(
        script.contains("tar -xzf /transfer/data.tar.gz -C /pvc"),
        "{script}"
    );
    assert!(script.contains("PVC=\"pkg\""), "{script}");
    let manifest: Value = serde_json::from_str(
        &std::fs::read_to_string(first.join("manifest.json")).expect("manifest"),
    )
    .expect("manifest json");
    assert_eq!(manifest["format"], "k8s-pvc");
    assert_eq!(manifest["pvc_name"], "pkg");
    assert_eq!(manifest["data_tar_gz_sha256"], report.data_tar_gz_sha256);
    let data_tar = gunzip(&std::fs::read(first.join("data.tar.gz")).expect("data tar"));
    let data_entries = read_tar(&data_tar);
    assert_eq!(
        data_entries.get("docs/note.txt").map(Vec::as_slice),
        Some(&b"targets fixture note\n"[..])
    );
    assert_eq!(
        data_entries.get("data/blob.bin").expect("blob").len(),
        96 * 1024
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(first.join("restore.sh"))
            .expect("stat")
            .permissions()
            .mode();
        assert_eq!(mode & 0o111, 0o111, "restore.sh must be executable");
    }
    // Existing package requires overwrite.
    let error =
        export_k8s_pvc(&mut vault, 1, &first, &PvcExportOptions::default()).expect_err("exists");
    assert!(error.to_string().contains("already exists"), "{error}");
    let replaced = export_k8s_pvc(
        &mut vault,
        1,
        &first,
        &PvcExportOptions {
            overwrite: true,
            ..PvcExportOptions::default()
        },
    )
    .expect("overwrite");
    assert_eq!(replaced, report);

    // Custom name/namespace/storage class + TAR archive mode.
    let tar_target = work.join("pkg-restore.tar");
    let tar_report = export_k8s_pvc(
        &mut vault,
        1,
        &tar_target,
        &PvcExportOptions {
            name: Some("my-restore".to_string()),
            namespace: Some("storage".to_string()),
            storage_class: Some("fast-ssd".to_string()),
            overwrite: false,
        },
    )
    .expect("tar export");
    assert!(tar_report.archive);
    assert_eq!(tar_report.pvc_name, "my-restore");
    assert_eq!(tar_report.namespace, "storage");
    assert_eq!(tar_report.package_sha256.as_deref().map(str::len), Some(64));
    let tar_bytes = std::fs::read(&tar_target).expect("tar");
    assert_eq!(
        sha256_hex(&tar_bytes),
        tar_report.package_sha256.clone().expect("sha")
    );
    let package = read_tar(&tar_bytes);
    assert_eq!(package.len(), 5);
    assert!(package.contains_key("data.tar.gz"));
    assert!(package.contains_key("pvc.yaml"));
    assert!(package.contains_key("restore-pod.yaml"));
    assert!(package.contains_key("restore.sh"));
    assert!(package.contains_key("manifest.json"));
    let pvc = String::from_utf8(package.get("pvc.yaml").expect("pvc").clone()).expect("utf8");
    assert!(pvc.contains("name: my-restore"));
    assert!(pvc.contains("namespace: storage"));
    assert!(pvc.contains("storageClassName: fast-ssd"));
    let second_tar = work.join("pkg-restore-2.tar");
    let again_tar = export_k8s_pvc(
        &mut vault,
        1,
        &second_tar,
        &PvcExportOptions {
            name: Some("my-restore".to_string()),
            namespace: Some("storage".to_string()),
            storage_class: Some("fast-ssd".to_string()),
            overwrite: false,
        },
    )
    .expect("tar again");
    assert_eq!(tar_report.package_sha256, again_tar.package_sha256);

    // Validation.
    assert!(export_k8s_pvc(
        &mut vault,
        1,
        &work.join("bad1"),
        &PvcExportOptions {
            name: Some("Bad_Name".to_string()),
            ..PvcExportOptions::default()
        }
    )
    .is_err());
    assert!(export_k8s_pvc(
        &mut vault,
        1,
        &work.join("bad2"),
        &PvcExportOptions {
            namespace: Some("UPPER".to_string()),
            ..PvcExportOptions::default()
        }
    )
    .is_err());
    assert!(export_k8s_pvc(
        &mut vault,
        1,
        &work.join("bad3"),
        &PvcExportOptions {
            storage_class: Some("bad class!".to_string()),
            ..PvcExportOptions::default()
        }
    )
    .is_err());
    let report_json: K8sPvcReport = report.clone();
    assert_eq!(report_json.pvc_name, "pkg");
}

#[test]
#[allow(clippy::too_many_lines)]
fn nbd_iscsi_client_scripts_and_auth_proxy() {
    let work = workdir("scripts");
    let _guard = Guard(work.clone());
    let unix_config = NbdConnectConfig {
        listen: "unix:/tmp/limnium-nbd.sock".to_string(),
        export_name: "limnium".to_string(),
        auth_required: false,
        snapshot: 3,
    };
    let scripts = nbd_client_scripts(&unix_config).expect("scripts");
    let names: Vec<&str> = scripts.iter().map(|script| script.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "nbd-linux.sh",
            "iscsi-gateway.sh",
            "iscsi-client.sh",
            "README.md"
        ]
    );
    let linux = scripts
        .iter()
        .find(|script| script.name == "nbd-linux.sh")
        .expect("linux");
    assert!(linux.executable);
    assert!(
        linux
            .contents
            .contains("sudo nbd-client -unix '/tmp/limnium-nbd.sock' \"$DEV\" -N \"$EXPORT\""),
        "{}",
        linux.contents
    );
    assert!(linux.contents.contains("sudo modprobe nbd max_part=8"));
    assert!(linux.contents.contains("sudo mount -o ro ${DEV}p1 $MOUNT"));
    let gateway = scripts
        .iter()
        .find(|script| script.name == "iscsi-gateway.sh")
        .expect("gateway");
    assert!(gateway.contents.contains("targetcli"));
    assert!(gateway
        .contents
        .contains("iqn.2026-12.com.limnium:restore-3"));
    let client = scripts
        .iter()
        .find(|script| script.name == "iscsi-client.sh")
        .expect("client");
    assert!(client
        .contents
        .contains("iscsiadm -m discovery -t sendtargets"));
    assert!(client.contents.contains("LIMNIUM_ISCSI_PORTAL"));
    let readme = scripts
        .iter()
        .find(|script| script.name == "README.md")
        .expect("readme");
    assert!(readme.contents.contains("Snapshot: 3"));

    // TCP + auth: proxy included, token never embedded.
    let auth_config = NbdConnectConfig {
        listen: "127.0.0.1:10809".to_string(),
        export_name: "limnium".to_string(),
        auth_required: true,
        snapshot: 4,
    };
    let auth_scripts = nbd_client_scripts(&auth_config).expect("auth scripts");
    assert!(auth_scripts
        .iter()
        .any(|script| script.name == "nbd_auth_proxy.py"));
    let all: String = auth_scripts
        .iter()
        .map(|script| script.contents.clone())
        .collect();
    assert!(!all.contains("super-secret-token"));
    assert!(all.contains("LIMNIUM_NBD_TOKEN"));
    let linux = auth_scripts
        .iter()
        .find(|script| script.name == "nbd-linux.sh")
        .expect("linux auth");
    assert!(linux
        .contents
        .contains("--connect-host '127.0.0.1' --connect-port 10809"));
    assert!(linux.contents.contains("nbd-client -unix \"$PROXY_SOCK\""));
    assert!(linux.contents.contains("nbd_auth_proxy.py"));
    let proxy = auth_scripts
        .iter()
        .find(|script| script.name == "nbd_auth_proxy.py")
        .expect("proxy");
    assert!(proxy.contents.contains("import socket"));
    assert!(proxy.contents.contains("Bearer "));
    assert!(proxy.contents.contains("--token-env"));

    // Write bundle: overwrite protection and executable bits.
    let out = work.join("bundle");
    let report = write_nbd_client_scripts(&out, &unix_config, false).expect("write bundle");
    assert_eq!(report.format, "nbd-connect-scripts");
    assert_eq!(report.snapshot, 3);
    assert_eq!(report.files.len(), 4);
    assert!(report.total_bytes > 100);
    for name in &report.files {
        assert!(out.join(name).is_file(), "missing {name}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(out.join("nbd-linux.sh"))
            .expect("stat")
            .permissions()
            .mode();
        assert_eq!(mode & 0o111, 0o111);
    }
    let error = write_nbd_client_scripts(&out, &unix_config, false).expect_err("exists");
    assert!(error.to_string().contains("already exists"), "{error}");
    write_nbd_client_scripts(&out, &unix_config, true).expect("overwrite");
    assert!(nbd_client_scripts(&NbdConnectConfig {
        listen: String::new(),
        ..unix_config.clone()
    })
    .is_err());
    assert!(nbd_client_scripts(&NbdConnectConfig {
        export_name: "bad name".to_string(),
        ..unix_config
    })
    .is_err());

    // Real auth-proxy relay against a local mock upstream (Unix only).
    #[cfg(unix)]
    {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::net::UnixStream;
        use std::sync::Arc;
        let python = ["python3", "python"].into_iter().find(|candidate| {
            Command::new(candidate)
                .arg("--version")
                .output()
                .is_ok_and(|out| out.status.success())
        });
        if let Some(python) = python {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind upstream");
            let port = listener.local_addr().expect("addr").port();
            let seen = Arc::new(std::sync::Mutex::new(String::new()));
            let seen_thread = Arc::clone(&seen);
            std::thread::spawn(move || {
                if let Ok((stream, _)) = listener.accept() {
                    let mut writer = stream.try_clone().expect("clone");
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    let _ = reader.read_line(&mut line);
                    *seen_thread.lock().expect("lock") = line;
                    let _ = writer.write_all(b"pong-from-upstream");
                    let _ = writer.flush();
                }
            });
            let proxy_out = work.join("proxy");
            write_nbd_client_scripts(&proxy_out, &auth_config, false).expect("proxy bundle");
            let sock = work.join("proxy.sock");
            let mut child = Command::new(python)
                .args([
                    proxy_out
                        .join("nbd_auth_proxy.py")
                        .to_string_lossy()
                        .as_ref(),
                    "--listen-unix",
                    sock.to_string_lossy().as_ref(),
                    "--connect-host",
                    "127.0.0.1",
                    "--connect-port",
                    &port.to_string(),
                    "--token-env",
                    "LIMNIUM_NBD_TOKEN",
                ])
                .env("LIMNIUM_NBD_TOKEN", "test-token-123")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn proxy");
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            while !sock.exists() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            assert!(sock.exists(), "proxy socket did not appear");
            let mut stream = UnixStream::connect(&sock).expect("connect proxy");
            stream.write_all(b"ping").expect("write");
            let mut response = [0u8; 18];
            stream.read_exact(&mut response).expect("read pong");
            assert_eq!(&response, b"pong-from-upstream");
            drop(stream);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while std::time::Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            let _ = child.kill();
            let _ = child.wait();
            let auth_line = seen.lock().expect("lock").clone();
            assert_eq!(auth_line, "Bearer test-token-123\n");
        } else {
            eprintln!("skipping proxy execution test: python3 not available");
        }
    }
}
