//! Verifiable-storage product paths (#201): per-drop key envelope
//! snapshots, erase planning with legal-hold and WORM safety, engine
//! key destruction, and the erasure audit log.

use std::path::{Path, PathBuf};

use limnifs_core::query;
use limnifs_format::DropId;
use limnium_core::redundancy::ObjectLockMode;
use limnium_core::vaultkeys::{RecipientIdentity, VaultKeyStore};
use limnium_core::worm::{WormLedger, WormObjectKind, WormPolicy};
use limnium_core::{anomaly, erase, tierpolicy, SnapshotOptions, Vault, VaultError};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-verifiable-core-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn payload(seed: u64, len: usize) -> Vec<u8> {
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

fn file_drops(vault: &mut Vault, seq: u64, path: &str) -> Vec<DropId> {
    let manifest = vault.manifest_bytes(seq).expect("manifest");
    let (blob, root) = limnium_core::parse_manifest(&manifest).expect("parse");
    let paths = query::path_map(&blob, root).expect("paths");
    let entry = paths
        .get(Path::new(path.trim_start_matches('/')))
        .unwrap_or_else(|| panic!("path {path} missing"));
    let inode = blob.inode_by_number(entry.inode_number).expect("inode");
    let drops: Vec<DropId> = query::file_drops(inode)
        .iter()
        .map(|drop| DropId::from_bytes(*drop.as_bytes()))
        .collect();
    assert_ne!(drops.len(), 0, "path {path} must have drops");
    drops
}

#[test]
#[allow(clippy::too_many_lines)]
fn per_drop_vault_erase_blocks_holds_and_worm_then_shreds_only_target_drops() {
    let work = workdir("erase");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let secret = payload(42, 60_000);
    let public = payload(99, 70_000);
    std::fs::write(src.join("secret.bin"), &secret).expect("secret");
    std::fs::write(src.join("public.bin"), &public).expect("public");

    let alice = RecipientIdentity::from_secret_bytes([0x11; 32]);
    let mallory = RecipientIdentity::from_secret_bytes([0x22; 32]);
    let store = VaultKeyStore::new(&vault_dir);
    let mut vault = Vault::open(&vault_dir).expect("open");
    store.init(&[alice.public_key()], 1_000).expect("key init");
    store.set_per_drop_keys(true, 1_000).expect("per-drop");
    vault.unlock_with_identity(&alice).expect("unlock alice");
    assert!(vault.per_drop_keys());
    let entry = vault
        .snapshot(&src, "one", &SnapshotOptions::default())
        .expect("snapshot");
    assert_eq!(entry.seq, 1);
    let secret_drops = file_drops(&mut vault, 1, "secret.bin");
    let public_drops = file_drops(&mut vault, 1, "public.bin");

    // Every new drop got its own key envelope.
    for drop in secret_drops.iter().chain(public_drops.iter()) {
        assert!(
            limnifs_core::vault_crypto::drop_key_path(&vault_dir, drop.as_bytes()).is_file(),
            "drop key envelope must exist before erasure"
        );
    }
    // Both files decrypt through the per-drop keyring.
    let mut out = Vec::new();
    vault.cat(1, "secret.bin", &mut out).expect("cat secret");
    assert_eq!(out, secret);
    let mut out = Vec::new();
    vault.cat(1, "public.bin", &mut out).expect("cat public");
    assert_eq!(out, public);

    // A legal hold blocks the plan and the confirmation.
    let now_ms = 1_700_000_000_000u64;
    anomaly::pin_snapshots(&vault_dir, &[1], false).expect("hold");
    let held = erase::plan_erase(&vault, &secret_drops, now_ms).expect("held plan");
    assert_eq!(held.held_snapshots, vec![1]);
    assert_ne!(held.held_drops.len(), 0);
    assert!(
        held.blocked_reasons
            .iter()
            .any(|reason| reason.contains("legal hold")),
        "{:?}",
        held.blocked_reasons
    );
    let refused = erase::erase_confirmed(&vault, &secret_drops, &held.plan_id, now_ms)
        .expect_err("hold must refuse erase");
    assert!(
        matches!(&refused, VaultError::PolicyRefused(reason) if reason.contains("legal hold")),
        "{refused}"
    );
    assert!(!vault_dir.join("erasure.log").exists());
    anomaly::unpin_snapshots(&vault_dir, &[1], false).expect("unhold");

    // A WORM lock on the owning slab blocks the plan and the confirmation.
    let slab = vault
        .slab_for_drop(&secret_drops[0])
        .expect("secret drop slab");
    let slab_name = tierpolicy::slab_key(&slab);
    let mut ledger = WormLedger::default();
    ledger
        .lock(
            &WormPolicy {
                mode: ObjectLockMode::Compliance,
                retention_days: 30,
                ..WormPolicy::default()
            },
            WormObjectKind::Slab,
            &slab_name,
            "local",
            now_ms,
        )
        .expect("worm lock");
    ledger.save(&vault_dir).expect("save ledger");
    let blocked = erase::plan_erase(&vault, &secret_drops, now_ms).expect("worm plan");
    assert!(
        blocked
            .worm_refusals
            .iter()
            .any(|reason| reason.contains("WORM") || reason.contains("lock")),
        "{:?}",
        blocked.worm_refusals
    );
    assert!(
        blocked
            .blocked_reasons
            .iter()
            .any(|reason| reason.contains("WORM")),
        "{:?}",
        blocked.blocked_reasons
    );
    let refused = erase::erase_confirmed(&vault, &secret_drops, &blocked.plan_id, now_ms)
        .expect_err("worm must refuse erase");
    assert!(
        matches!(&refused, VaultError::PolicyRefused(reason) if reason.contains("WORM")),
        "{refused}"
    );
    assert!(!vault_dir.join("erasure.log").exists());
    ledger.remove(WormObjectKind::Slab, &slab_name);
    ledger.save(&vault_dir).expect("save ledger unlocked");

    // Without blockers the plan is eligible and the confirmation matches.
    let plan = erase::plan_erase(&vault, &secret_drops, now_ms).expect("plan");
    assert!(plan.eligible, "{plan:?}");
    assert_eq!(plan.blocked_reasons.len(), 0, "{plan:?}");
    assert_eq!(plan.envelopes_present, secret_drops.len());
    assert_eq!(plan.envelopes_missing, 0);
    assert_eq!(plan.slab_bytes_freed, 0);
    assert_eq!(plan.provider_operations, 0);
    assert!(plan.local_only);
    let wrong = erase::erase_confirmed(&vault, &secret_drops, "deadbeef", now_ms)
        .expect_err("wrong confirmation");
    assert!(matches!(wrong, VaultError::InvalidInput(_)), "{wrong}");
    let executed =
        erase::erase_confirmed(&vault, &secret_drops, &plan.plan_id, now_ms).expect("erase");
    assert_eq!(executed.result.erased.len(), secret_drops.len());
    assert_eq!(executed.result.already_erased.len(), 0);
    assert_eq!(executed.result.record.path, "");
    assert_eq!(executed.result.record.removed as usize, secret_drops.len());
    assert_eq!(executed.audit_records, 1);
    assert_eq!(executed.slab_bytes_freed, 0);

    // Envelopes for the target drops are gone; the other file's remain.
    for drop in &secret_drops {
        assert!(!limnifs_core::vault_crypto::drop_key_path(&vault_dir, drop.as_bytes()).exists());
    }
    for drop in &public_drops {
        assert!(limnifs_core::vault_crypto::drop_key_path(&vault_dir, drop.as_bytes()).is_file());
    }
    let verified = erase::verify_erasure(&vault_dir).expect("verify erasure");
    assert!(verified.clean);
    assert_eq!(verified.report.records, 1);
    assert_eq!(verified.report.erased_drops, secret_drops.len());
    assert_eq!(verified.report.remaining_key_envelopes.len(), 0);

    // Reopen: the erased file fails closed, the other file is intact.
    drop(vault);
    let mut reopened = Vault::open(&vault_dir).expect("reopen");
    reopened
        .unlock_with_identity(&alice)
        .expect("unlock alice again");
    let mut out = Vec::new();
    let err = reopened
        .cat(1, "secret.bin", &mut out)
        .expect_err("erased drop must not decrypt");
    assert!(
        err.to_string().contains("key envelope") || err.to_string().contains("failed to open"),
        "{err}"
    );
    let mut out = Vec::new();
    reopened.cat(1, "public.bin", &mut out).expect("cat public");
    assert_eq!(out, public);

    // A wrong identity holds no drop key envelopes.
    drop(reopened);
    let mut wrong = Vault::open(&vault_dir).expect("reopen");
    wrong
        .unlock_with_identity(&mallory)
        .expect_err("mallory is not a recipient");
}

#[test]
fn erase_unknown_ids_are_already_erased_and_rotation_rewraps_envelopes() {
    let work = workdir("unknown");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let data = payload(7, 40_000);
    std::fs::write(src.join("data.bin"), &data).expect("data");

    let alice = RecipientIdentity::from_secret_bytes([0x31; 32]);
    let bob = RecipientIdentity::from_secret_bytes([0x32; 32]);
    let store = VaultKeyStore::new(&vault_dir);
    let mut vault = Vault::open(&vault_dir).expect("open");
    store.init(&[alice.public_key()], 1_000).expect("init");
    store.set_per_drop_keys(true, 1_000).expect("per-drop");
    vault.unlock_with_identity(&alice).expect("unlock");
    vault
        .snapshot(&src, "one", &SnapshotOptions::default())
        .expect("snapshot");
    let drops = file_drops(&mut vault, 1, "data.bin");

    // Unknown id: recorded as already erased, never an error.
    let unknown = DropId::from_bytes([0x5A; 32]);
    let mut targets = drops.clone();
    targets.push(unknown);
    let now_ms = 1_700_000_000_000u64;
    let plan = erase::plan_erase(&vault, &targets, now_ms).expect("plan");
    assert_eq!(plan.unknown_drops.len(), 1);
    assert_eq!(plan.blocked_reasons.len(), 0);
    assert!(plan.warnings.iter().any(|w| w.contains("not registered")));
    let executed = erase::erase_confirmed(&vault, &targets, &plan.plan_id, now_ms).expect("erase");
    assert_eq!(executed.result.erased.len(), drops.len());
    assert_eq!(executed.result.already_erased.len(), 1);
    assert_eq!(executed.result.record.path, "");
    assert!(erase::verify_erasure(&vault_dir).expect("verify").clean);

    // Recipient rotation rewraps the remaining per-drop envelopes (none
    // remain after erasing the only file, so add a second snapshot).
    std::fs::write(src.join("second.bin"), payload(8, 45_000)).expect("second");
    vault
        .snapshot(&src, "two", &SnapshotOptions::default())
        .expect("snapshot 2");
    let added = store
        .add_recipient(&bob.public_key(), Some(&alice), now_ms)
        .expect("add recipient");
    assert!(added.drop_envelopes_rewrapped >= 1, "{added:?}");
    drop(vault);
    let mut bob_vault = Vault::open(&vault_dir).expect("reopen");
    bob_vault.unlock_with_identity(&bob).expect("bob unlock");
    let mut out = Vec::new();
    bob_vault.cat(2, "second.bin", &mut out).expect("bob cat");
    assert_eq!(out, payload(8, 45_000));
    drop(bob_vault);
    let removed = store
        .remove_recipient(&alice.public_key(), &bob, now_ms)
        .expect("remove alice");
    assert!(removed.drop_envelopes_rewrapped >= 1, "{removed:?}");
    let mut alice_vault = Vault::open(&vault_dir).expect("reopen");
    alice_vault
        .unlock_with_identity(&alice)
        .expect_err("removed recipient cannot unlock");
}
