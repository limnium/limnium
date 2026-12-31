//! Cloud workload + VM + Kubernetes backup tests (#301): provider mock
//! suites for AWS, Azure, GCP, `VMware`, Proxmox VE, and Kubernetes;
//! local Hyper-V/libvirt image directories; quiesce hooks with timeout
//! and failure reporting; cost previews before provider snapshot
//! calls; dedup; byte-identical restore/export verification; and
//! self-skipping integration tests.

#![allow(clippy::too_many_lines)]

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use common::MockWorkloadApi;
use limnium_core::credentials::MemoryKeychain;
use limnium_core::sigv4::sha256_hex;
use limnium_core::workloads::{
    add_workload_endpoint, backup_workload_with, export_workload, inventory_workload_with,
    preview_workload_cost_with, restore_workload_with, verify_workload_in, PreFailurePolicy,
    QuiescePolicy, WorkloadBackupOptions, WorkloadEndpoint, WorkloadImageFormat, WorkloadKind,
    WorkloadRestoreOptions,
};
use limnium_core::Vault;
use serde_json::{json, Value};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-workloads-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|index| ((index * 37 + usize::from(seed) * 11 + 5) % 251) as u8)
        .collect()
}

fn backend_with_token(account: &str, token: &str) -> Arc<MemoryKeychain> {
    Arc::new(MemoryKeychain::with_entry(
        "limnium-workload",
        account,
        token,
    ))
}

fn make_endpoint(id: &str, kind: WorkloadKind, api_base: &str, account: &str) -> WorkloadEndpoint {
    let mut endpoint = WorkloadEndpoint::new(id, kind);
    endpoint.credential_ref = format!("keychain:limnium-workload/{account}");
    endpoint.api_base = Some(api_base.to_string());
    endpoint.max_attempts = 3;
    endpoint.retry_delay_ms = 0;
    endpoint.timeout_secs = 5;
    endpoint
}

#[test]
fn cloud_providers_inventory_preview_backup_restore_export_and_dedup() {
    let work = workdir("cloud");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let mock = MockWorkloadApi::start_aws();
    mock.require_token("aws-token");
    let vm_data = payload(180_000, 1);
    let disk_data = payload(64_000, 2);
    let db_data = payload(12_000, 3);
    mock.put_item("i-1", "web", "vm", vm_data.len() as u64, &vm_data);
    mock.put_item("vol-1", "data", "disk", disk_data.len() as u64, &disk_data);
    mock.put_item("db-1", "prod", "database", db_data.len() as u64, &db_data);
    let backend = backend_with_token("aws-token", "aws-token");
    let endpoint = make_endpoint("aws", WorkloadKind::Aws, mock.endpoint(), "aws-token");
    add_workload_endpoint(&vault_dir, endpoint).expect("add endpoint");

    // Inventory discovery and cost preview touch no snapshot APIs.
    let inventory = inventory_workload_with(&vault_dir, "aws", backend.clone()).expect("inventory");
    assert_eq!(inventory.items.len(), 3);
    assert_eq!(
        inventory.total_bytes,
        (vm_data.len() + disk_data.len() + db_data.len()) as u64
    );
    let preview = preview_workload_cost_with(&vault_dir, "aws", backend.clone()).expect("preview");
    assert_eq!(preview.items, 3);
    assert!(preview.hot_monthly_usd > preview.cold_monthly_usd);
    assert_eq!(mock.snapshot_calls(), 0);

    // Unconfirmed backup is preview-only: zero snapshot/export calls.
    let preview_report = backup_workload_with(
        &mut vault,
        "aws",
        &WorkloadBackupOptions::default(),
        backend.clone(),
    )
    .expect("preview backup");
    assert!(!preview_report.executed);
    assert_eq!(mock.snapshot_calls(), 0);
    assert!(preview_report
        .notes
        .iter()
        .any(|note| note.contains("preview only")));
    assert!(mock
        .requests()
        .iter()
        .all(|request| !request.path.contains("snapshot")));

    // Confirmed backup creates provider snapshots and vault snapshots.
    let first = backup_workload_with(
        &mut vault,
        "aws",
        &WorkloadBackupOptions {
            confirm: true,
            ..WorkloadBackupOptions::default()
        },
        backend.clone(),
    )
    .expect("confirmed backup");
    assert!(first.executed, "{first:?}");
    assert!(!first.app_consistent && first.crash_consistent);
    assert_eq!(first.snapshots.len(), 3);
    assert_eq!(mock.snapshot_calls(), 3);
    assert_eq!(
        first.snapshots.iter().map(|s| s.size_bytes).sum::<u64>(),
        (vm_data.len() + disk_data.len() + db_data.len()) as u64
    );

    // Restore raw: byte-identical payloads.
    let raw_dir = work.join("raw");
    let raw = restore_workload_with(
        &mut vault,
        "aws",
        &WorkloadRestoreOptions {
            to: raw_dir.clone(),
            format: WorkloadImageFormat::Raw,
            overwrite: true,
            apply: false,
        },
        backend.clone(),
    )
    .expect("raw restore");
    assert!(raw.verified, "{raw:?}");
    assert_eq!(raw.restored.len(), 3);
    let mut restored_items: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for item in &raw.restored {
        assert!(item.verified);
        restored_items.insert(
            item.item_id.clone(),
            std::fs::read(&item.path).expect("raw file"),
        );
    }
    assert_eq!(restored_items["i-1"], vm_data);
    assert_eq!(restored_items["vol-1"], disk_data);
    assert_eq!(restored_items["db-1"], db_data);

    // Export QCOW2 / VMDK / VHDX containers and verify byte-for-byte.
    for (format, magic) in [
        (WorkloadImageFormat::Qcow2, b"QFI\xfb".as_slice()),
        (WorkloadImageFormat::Vmdk, b"KDMV".as_slice()),
        (WorkloadImageFormat::Vhdx, b"vhdxfile".as_slice()),
    ] {
        let dir = work.join(format!("export-{}", format.as_str()));
        let report = restore_workload_with(
            &mut vault,
            "aws",
            &WorkloadRestoreOptions {
                to: dir.clone(),
                format,
                overwrite: true,
                apply: false,
            },
            backend.clone(),
        )
        .expect("export");
        assert!(report.verified, "{format:?}: {report:?}");
        for item in &report.restored {
            let bytes = std::fs::read(&item.path).expect("exported image");
            assert!(
                bytes.starts_with(magic),
                "{} missing {} magic",
                item.path,
                format.as_str()
            );
        }
    }

    // Dedup: an identical second backup adds zero new drops, with
    // 429/503 retry/backoff exercised on the provider API.
    mock.fail_next(429, 1);
    mock.fail_next(503, 1);
    let second = backup_workload_with(
        &mut vault,
        "aws",
        &WorkloadBackupOptions {
            confirm: true,
            ..WorkloadBackupOptions::default()
        },
        backend.clone(),
    )
    .expect("second backup");
    assert!(second.rate_limit_retries >= 2, "{second:?}");
    assert_eq!(second.new_drops, 0, "dedup expected: {second:?}");
    assert_eq!(second.logical_bytes, first.logical_bytes);

    let verified = verify_workload_in(&vault, "aws").expect("verify");
    assert!(verified.ok, "{verified:?}");

    // Azure and GCP adapters: discovery + snapshot + verified export.
    for (kind, name, id) in [
        (WorkloadKind::Azure, "azure", "vm-az-1"),
        (WorkloadKind::Gcp, "gcp", "disk-gcp-1"),
    ] {
        let mock = if kind == WorkloadKind::Azure {
            MockWorkloadApi::start_azure()
        } else {
            MockWorkloadApi::start_gcp()
        };
        mock.require_token("cloud-token");
        let data = payload(40_000, 7);
        mock.put_item(id, "workload", "vm", data.len() as u64, &data);
        let backend = backend_with_token("cloud-token", "cloud-token");
        let endpoint = make_endpoint(name, kind, mock.endpoint(), "cloud-token");
        add_workload_endpoint(&vault_dir, endpoint).expect("add cloud endpoint");
        let inventory =
            inventory_workload_with(&vault_dir, name, backend.clone()).expect("inventory");
        assert_eq!(inventory.items.len(), 1);
        let report = backup_workload_with(
            &mut vault,
            name,
            &WorkloadBackupOptions {
                confirm: true,
                ..WorkloadBackupOptions::default()
            },
            backend.clone(),
        )
        .expect("backup");
        assert!(report.executed, "{report:?}");
        let dir = work.join(format!("{name}-vmdk"));
        let exported = restore_workload_with(
            &mut vault,
            name,
            &WorkloadRestoreOptions {
                to: dir,
                format: WorkloadImageFormat::Vmdk,
                overwrite: true,
                apply: false,
            },
            backend.clone(),
        )
        .expect("export");
        assert!(exported.verified, "{exported:?}");
        assert_eq!(exported.restored.len(), 1);
    }
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn vmware_and_proxmox_quiesce_fallback_and_restore() {
    let work = workdir("hypervisor");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");

    // VMware: app-consistent hooks succeed, but the provider rejects
    // quiesced snapshots -> crash-consistent fallback is recorded.
    let vmware = MockWorkloadApi::start_vmware();
    vmware.require_token("vc-token");
    let vm_data = payload(70_000, 4);
    vmware.put_item("vm-1", "app", "vm", vm_data.len() as u64, &vm_data);
    vmware.set_quiesce_supported(false);
    let backend = backend_with_token("vc-token", "vc-token");
    let mut endpoint = make_endpoint("vc", WorkloadKind::Vmware, vmware.endpoint(), "vc-token");
    endpoint.hooks = QuiescePolicy {
        pre: vec!["echo quiesce".to_string()],
        post: vec!["echo thaw".to_string()],
        timeout_secs: Some(10),
        ..QuiescePolicy::default()
    };
    add_workload_endpoint(&vault_dir, endpoint).expect("add vmware");
    let report = backup_workload_with(
        &mut vault,
        "vc",
        &WorkloadBackupOptions {
            confirm: true,
            ..WorkloadBackupOptions::default()
        },
        backend.clone(),
    )
    .expect("vmware backup");
    assert!(report.executed, "{report:?}");
    assert_eq!(report.hooks.len(), 2);
    assert!(report.hooks.iter().all(|hook| hook.ok));
    assert!(
        !report.app_consistent,
        "provider fallback is crash-consistent"
    );
    assert!(report.crash_consistent);
    assert_eq!(vmware.quiesce_flags(), vec![true, false]);
    assert!(
        report.snapshots[0]
            .notes
            .iter()
            .any(|note| note.contains("crash-consistent fallback")),
        "{:?}",
        report.snapshots
    );
    let restored = restore_workload_with(
        &mut vault,
        "vc",
        &WorkloadRestoreOptions {
            to: work.join("vc-restore"),
            format: WorkloadImageFormat::Raw,
            overwrite: true,
            apply: false,
        },
        backend.clone(),
    )
    .expect("vmware restore");
    assert!(restored.verified);
    assert_eq!(
        std::fs::read(&restored.restored[0].path).expect("restored"),
        vm_data
    );

    // Pre-hook failure aborts by default: post/post_on_failure run, no
    // provider snapshot is taken.
    let mut abort_endpoint = WorkloadEndpoint::new("vc-abort", WorkloadKind::Vmware);
    abort_endpoint.credential_ref = "keychain:limnium-workload/vc-token".to_string();
    abort_endpoint.api_base = Some(vmware.endpoint().to_string());
    abort_endpoint.retry_delay_ms = 0;
    abort_endpoint.hooks = QuiescePolicy {
        pre: vec!["exit 7".to_string()],
        post: vec!["echo cleanup".to_string()],
        post_on_failure: vec!["echo failed".to_string()],
        timeout_secs: Some(10),
        on_pre_failure: PreFailurePolicy::Abort,
    };
    add_workload_endpoint(&vault_dir, abort_endpoint.clone()).expect("add abort endpoint");
    let calls_before = vmware.snapshot_calls();
    let aborted = backup_workload_with(
        &mut vault,
        "vc-abort",
        &WorkloadBackupOptions {
            confirm: true,
            ..WorkloadBackupOptions::default()
        },
        backend.clone(),
    )
    .expect("aborted backup report");
    assert!(!aborted.executed);
    assert!(aborted.aborted.is_some(), "{aborted:?}");
    assert_eq!(vmware.snapshot_calls(), calls_before);
    let phases: Vec<&str> = aborted
        .hooks
        .iter()
        .map(|hook| hook.phase.as_str())
        .collect();
    assert_eq!(phases, vec!["pre", "post_on_failure", "post"]);
    assert!(!aborted.hooks[0].ok);
    assert_eq!(aborted.hooks[0].exit_code, Some(7));
    assert!(aborted.hooks[1].ok && aborted.hooks[2].ok);

    // Continue policy falls back to crash-consistent with quiesce=false.
    let mut continue_endpoint = abort_endpoint.clone();
    continue_endpoint.id = "vc-continue".to_string();
    continue_endpoint.hooks.on_pre_failure = PreFailurePolicy::Continue;
    add_workload_endpoint(&vault_dir, continue_endpoint).expect("add continue endpoint");
    vmware.reset_requests();
    let continued = backup_workload_with(
        &mut vault,
        "vc-continue",
        &WorkloadBackupOptions {
            confirm: true,
            ..WorkloadBackupOptions::default()
        },
        backend.clone(),
    )
    .expect("continued backup");
    assert!(continued.executed);
    assert!(!continued.app_consistent && continued.crash_consistent);
    assert!(!continued.hooks[0].ok);
    assert_eq!(vmware.quiesce_flags().last(), Some(&false));
    assert!(continued
        .notes
        .iter()
        .any(|note| note.contains("pre-quiesce hook failed")));

    // Proxmox VE: inventory + backup + restore/export.
    let proxmox = MockWorkloadApi::start_proxmox();
    proxmox.require_token("pve-token");
    let pve_data = payload(33_000, 9);
    proxmox.put_item("100", "pve-app", "vm", pve_data.len() as u64, &pve_data);
    let pve_backend = backend_with_token("pve-token", "pve-token");
    let mut pve_endpoint = make_endpoint(
        "pve",
        WorkloadKind::Proxmox,
        proxmox.endpoint(),
        "pve-token",
    );
    pve_endpoint.scope = Some("pve".to_string());
    add_workload_endpoint(&vault_dir, pve_endpoint).expect("add proxmox");
    let pve_report = backup_workload_with(
        &mut vault,
        "pve",
        &WorkloadBackupOptions {
            confirm: true,
            ..WorkloadBackupOptions::default()
        },
        pve_backend.clone(),
    )
    .expect("proxmox backup");
    assert!(pve_report.executed, "{pve_report:?}");
    let pve_export = restore_workload_with(
        &mut vault,
        "pve",
        &WorkloadRestoreOptions {
            to: work.join("pve-vhdx"),
            format: WorkloadImageFormat::Vhdx,
            overwrite: true,
            apply: false,
        },
        pve_backend.clone(),
    )
    .expect("proxmox export");
    assert!(pve_export.verified);
    assert_eq!(
        std::fs::read(&pve_export.restored[0].path).expect("vhdx")[0..8],
        b"vhdxfile"[..]
    );
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
#[cfg(unix)]
fn hook_timeout_is_reported_and_backup_continues_with_continue_policy() {
    let work = workdir("hook-timeout");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let mock = MockWorkloadApi::start_vmware();
    mock.require_token("vc-token");
    let data = payload(1000, 1);
    mock.put_item("vm-1", "app", "vm", data.len() as u64, &data);
    let backend = backend_with_token("vc-token", "vc-token");
    let mut endpoint = make_endpoint("timeout", WorkloadKind::Vmware, mock.endpoint(), "vc-token");
    endpoint.hooks = QuiescePolicy {
        pre: vec!["sleep 5".to_string()],
        post: vec!["echo done".to_string()],
        post_on_failure: Vec::new(),
        timeout_secs: Some(1),
        on_pre_failure: PreFailurePolicy::Continue,
    };
    add_workload_endpoint(&vault_dir, endpoint).expect("add timeout endpoint");
    let report = backup_workload_with(
        &mut vault,
        "timeout",
        &WorkloadBackupOptions {
            confirm: true,
            ..WorkloadBackupOptions::default()
        },
        backend.clone(),
    )
    .expect("backup with timed-out hook");
    assert!(report.executed);
    let pre = &report.hooks[0];
    assert!(!pre.ok);
    assert!(pre.timed_out, "{pre:?}");
    assert!(pre.output.contains("timed out"), "{pre:?}");
    assert!(report.crash_consistent);
    assert_eq!(mock.quiesce_flags(), vec![false]);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn hyperv_and_libvirt_local_image_backup_export() {
    let work = workdir("local-vm");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let backend = Arc::new(MemoryKeychain::new());

    let hyperv_dir = work.join("hyperv");
    std::fs::create_dir_all(&hyperv_dir).expect("hyperv dir");
    let vhdx_bytes = b"VHDX-LOCAL-IMAGE-BYTES".repeat(100);
    std::fs::write(hyperv_dir.join("server-1.vhdx"), &vhdx_bytes).expect("write vhdx");
    std::fs::write(hyperv_dir.join("ignored.txt"), b"not an image").expect("write txt");
    let mut hyperv = WorkloadEndpoint::new("hv", WorkloadKind::HyperV);
    hyperv.root_path = Some(hyperv_dir.to_string_lossy().to_string());
    add_workload_endpoint(&vault_dir, hyperv).expect("add hyperv");
    let inventory = inventory_workload_with(&vault_dir, "hv", backend.clone()).expect("inventory");
    assert_eq!(inventory.items.len(), 1);
    assert_eq!(inventory.items[0].id, "server-1.vhdx");
    let backup = backup_workload_with(
        &mut vault,
        "hv",
        &WorkloadBackupOptions {
            confirm: true,
            ..WorkloadBackupOptions::default()
        },
        backend.clone(),
    )
    .expect("hyperv backup");
    assert!(backup.executed);
    let raw = restore_workload_with(
        &mut vault,
        "hv",
        &WorkloadRestoreOptions {
            to: work.join("hv-raw"),
            format: WorkloadImageFormat::Raw,
            overwrite: true,
            apply: false,
        },
        backend.clone(),
    )
    .expect("hyperv restore");
    assert!(raw.verified);
    assert_eq!(
        std::fs::read(&raw.restored[0].path).expect("raw"),
        vhdx_bytes
    );
    // Export to QCOW2/VMDK/VHDX containers and verify round-trip.
    for format in [
        WorkloadImageFormat::Qcow2,
        WorkloadImageFormat::Vmdk,
        WorkloadImageFormat::Vhdx,
    ] {
        let exported = restore_workload_with(
            &mut vault,
            "hv",
            &WorkloadRestoreOptions {
                to: work.join(format!("hv-{}", format.as_str())),
                format,
                overwrite: true,
                apply: false,
            },
            backend.clone(),
        )
        .expect("hyperv export");
        assert!(exported.verified, "{format:?}: {exported:?}");
    }

    let libvirt_dir = work.join("libvirt");
    std::fs::create_dir_all(&libvirt_dir).expect("libvirt dir");
    let raw_bytes = payload(20_000, 5);
    std::fs::write(libvirt_dir.join("vm-disk.raw"), &raw_bytes).expect("write raw");
    std::fs::write(libvirt_dir.join("vm.qcow2"), b"QCOW2-FIXTURE").expect("write qcow2");
    let mut libvirt = WorkloadEndpoint::new("libvirt", WorkloadKind::Libvirt);
    libvirt.root_path = Some(libvirt_dir.to_string_lossy().to_string());
    libvirt.include = vec!["vm-disk.raw".to_string()];
    add_workload_endpoint(&vault_dir, libvirt).expect("add libvirt");
    let inventory =
        inventory_workload_with(&vault_dir, "libvirt", backend.clone()).expect("inventory");
    assert_eq!(inventory.items.len(), 1);
    let backup = backup_workload_with(
        &mut vault,
        "libvirt",
        &WorkloadBackupOptions {
            confirm: true,
            ..WorkloadBackupOptions::default()
        },
        backend.clone(),
    )
    .expect("libvirt backup");
    assert!(backup.executed);
    let exported = export_workload(
        &mut vault,
        "libvirt",
        &WorkloadRestoreOptions {
            to: work.join("libvirt-vmdk"),
            format: WorkloadImageFormat::Vmdk,
            overwrite: true,
            apply: false,
        },
    )
    .expect("export via default backend");
    assert!(exported.verified);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn kubernetes_namespace_backup_redaction_restore_and_apply() {
    let work = workdir("k8s");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let mock = MockWorkloadApi::start_kubernetes("prod");
    mock.require_token("k8s-token");
    mock.put_configmap("app-config", &json!({"mode": "prod"}));
    mock.put_secret(
        "db-creds",
        &BTreeMap::from([("password".to_string(), b"super-secret-password".to_vec())]),
    );
    let volume_data = payload(9_000, 6);
    mock.put_pvc("data", "1Gi", &volume_data);
    let backend = backend_with_token("k8s-token", "k8s-token");
    let mut endpoint = make_endpoint(
        "k8s",
        WorkloadKind::Kubernetes,
        mock.endpoint(),
        "k8s-token",
    );
    endpoint.namespace = Some("prod".to_string());
    endpoint.hooks = QuiescePolicy {
        pre: vec!["echo freeze".to_string()],
        post: vec!["echo unfreeze".to_string()],
        timeout_secs: Some(10),
        ..QuiescePolicy::default()
    };
    add_workload_endpoint(&vault_dir, endpoint).expect("add k8s endpoint");

    let inventory = inventory_workload_with(&vault_dir, "k8s", backend.clone()).expect("inventory");
    let pvc = inventory
        .items
        .iter()
        .find(|item| item.kind == "pvc")
        .expect("pvc item");
    assert_eq!(pvc.size_bytes, 1024 * 1024 * 1024);
    assert_eq!(inventory.items.len(), 3);

    mock.fail_next(429, 1);
    let backup = backup_workload_with(
        &mut vault,
        "k8s",
        &WorkloadBackupOptions {
            confirm: true,
            ..WorkloadBackupOptions::default()
        },
        backend.clone(),
    )
    .expect("k8s backup");
    assert!(backup.executed, "{backup:?}");
    assert!(backup.app_consistent, "{backup:?}");
    assert!(backup.manifest_snapshot.is_some());
    assert!(backup.rate_limit_retries >= 1);
    assert!(backup.hooks.iter().all(|hook| hook.ok));

    // Restore to directory: manifests, redacted secret, volume data.
    let restore_dir = work.join("k8s-restore");
    let restored = restore_workload_with(
        &mut vault,
        "k8s",
        &WorkloadRestoreOptions {
            to: restore_dir.clone(),
            format: WorkloadImageFormat::Raw,
            overwrite: true,
            apply: false,
        },
        backend.clone(),
    )
    .expect("k8s restore");
    assert!(restored.verified, "{restored:?}");
    let secret_path = restore_dir.join("k8s/prod/manifests/secrets/db-creds.json");
    let secret_text = std::fs::read_to_string(&secret_path).expect("restored secret");
    assert!(!secret_text.contains("super-secret-password"));
    assert!(!secret_text.contains("c3VwZXItc2VjcmV0LXBhc3N3b3Jk"));
    let secret: Value = serde_json::from_str(&secret_text).expect("secret json");
    assert_eq!(secret["data"]["password"], "limnium:redacted");
    assert_eq!(
        secret["_limnium_redacted_sha256"]["password"],
        sha256_hex(b"super-secret-password")
    );
    assert_eq!(
        std::fs::read(restore_dir.join("k8s/prod/volumes/data/data.img")).expect("volume data"),
        volume_data
    );

    // Apply to cluster namespace: ConfigMap + PVC applied, redacted
    // secret skipped, PVC volume data posted.
    let apply_dir = work.join("k8s-apply");
    let applied = restore_workload_with(
        &mut vault,
        "k8s",
        &WorkloadRestoreOptions {
            to: apply_dir,
            format: WorkloadImageFormat::Raw,
            overwrite: true,
            apply: true,
        },
        backend.clone(),
    )
    .expect("k8s apply restore");
    let apply_report = applied.k8s_apply.expect("k8s apply report");
    assert_eq!(apply_report.skipped_secrets, 1);
    assert!(apply_report.applied >= 2, "{apply_report:?}");
    assert_eq!(apply_report.volumes_restored, 1);
    let objects = mock.applied_objects();
    assert!(objects.iter().any(|object| object["kind"] == "ConfigMap"));
    assert!(objects
        .iter()
        .any(|object| object["kind"] == "PersistentVolumeClaim"));
    assert!(!objects.iter().any(|object| object["kind"] == "Secret"));
    assert_eq!(mock.applied_volume_data().get("data"), Some(&volume_data));

    let verified = verify_workload_in(&vault, "k8s").expect("verify");
    assert!(verified.ok, "{verified:?}");
    assert_eq!(verified.items, 4);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn integration_qemu_img_validates_exports_if_available() {
    let available = std::process::Command::new("qemu-img")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());
    if !available {
        eprintln!("skipping integration test: qemu-img is not installed");
        return;
    }
    let work = workdir("qemu-integration");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let backend = Arc::new(MemoryKeychain::new());
    let image_dir = work.join("images");
    std::fs::create_dir_all(&image_dir).expect("image dir");
    let raw = payload(1024 * 1024 + 512, 8);
    std::fs::write(image_dir.join("disk.raw"), &raw).expect("write raw");
    let mut endpoint = WorkloadEndpoint::new("kv", WorkloadKind::Libvirt);
    endpoint.root_path = Some(image_dir.to_string_lossy().to_string());
    add_workload_endpoint(&vault_dir, endpoint).expect("add libvirt");
    backup_workload_with(
        &mut vault,
        "kv",
        &WorkloadBackupOptions {
            confirm: true,
            ..WorkloadBackupOptions::default()
        },
        backend.clone(),
    )
    .expect("backup");
    for format in [
        WorkloadImageFormat::Qcow2,
        WorkloadImageFormat::Vmdk,
        WorkloadImageFormat::Vhdx,
    ] {
        let dir = work.join(format.as_str());
        let report = restore_workload_with(
            &mut vault,
            "kv",
            &WorkloadRestoreOptions {
                to: dir.clone(),
                format,
                overwrite: true,
                apply: false,
            },
            backend.clone(),
        )
        .expect("export");
        assert!(report.verified);
        let exported = &report.restored[0].path;
        let converted = work.join(format!("{}.converted.raw", format.as_str()));
        let status = std::process::Command::new("qemu-img")
            .args(["convert", "-f", format.as_str(), "-O", "raw", exported])
            .arg(&converted)
            .status()
            .expect("qemu-img convert");
        assert!(
            status.success(),
            "qemu-img rejected {} export",
            format.as_str()
        );
        let decoded = std::fs::read(&converted).expect("converted raw");
        assert_eq!(&decoded[..raw.len()], raw.as_slice());
        assert!(decoded[raw.len()..].iter().all(|byte| *byte == 0));
    }
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn integration_libvirt_directory_skips_with_reason_when_unavailable() {
    let path = std::env::var("LIMNIUM_LIBVIRT_DIR").ok();
    let Some(path) = path.filter(|path| Path::new(path).is_dir()) else {
        eprintln!("skipping integration test: LIMNIUM_LIBVIRT_DIR is not set to a directory");
        return;
    };
    let vault_dir = workdir("libvirt-integration").join("vault");
    Vault::open(&vault_dir).expect("open vault");
    let backend = Arc::new(MemoryKeychain::new());
    let mut endpoint = WorkloadEndpoint::new("live-libvirt", WorkloadKind::Libvirt);
    endpoint.root_path = Some(path);
    add_workload_endpoint(&vault_dir, endpoint).expect("add endpoint");
    let inventory =
        inventory_workload_with(&vault_dir, "live-libvirt", backend).expect("inventory");
    assert!(
        !inventory.items.is_empty(),
        "expected images in LIMNIUM_LIBVIRT_DIR"
    );
}

#[test]
fn integration_hyperv_skips_with_reason_when_unavailable() {
    let path = std::env::var("LIMNIUM_HYPERV_PATH").ok();
    if cfg!(not(windows)) && path.is_none() {
        eprintln!(
            "skipping integration test: Hyper-V is Windows-only and LIMNIUM_HYPERV_PATH is unset"
        );
        return;
    }
    let Some(path) = path.filter(|path| Path::new(path).is_dir()) else {
        eprintln!("skipping integration test: LIMNIUM_HYPERV_PATH is not set to a directory");
        return;
    };
    let vault_dir = workdir("hyperv-integration").join("vault");
    Vault::open(&vault_dir).expect("open vault");
    let backend = Arc::new(MemoryKeychain::new());
    let mut endpoint = WorkloadEndpoint::new("live-hyperv", WorkloadKind::HyperV);
    endpoint.root_path = Some(path);
    add_workload_endpoint(&vault_dir, endpoint).expect("add endpoint");
    let inventory = inventory_workload_with(&vault_dir, "live-hyperv", backend).expect("inventory");
    assert!(
        !inventory.items.is_empty(),
        "expected images in LIMNIUM_HYPERV_PATH"
    );
}
