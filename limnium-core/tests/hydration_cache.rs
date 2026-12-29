//! Hydration cache hardening (#256): vault unlock installs the sealing
//! key, sealed ranges survive reopen, and tampering fails closed.

use std::path::PathBuf;

use limnifs_format::SlabId;
use limnium_core::vaultkeys::{RecipientIdentity, VaultKeyStore};
use limnium_core::{SnapshotOptions, Vault};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-hydration-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn slab(ordinal: u64) -> SlabId {
    let mut hash = [0u8; 32];
    hash[..8].copy_from_slice(&ordinal.to_le_bytes());
    SlabId::new(ordinal, hash)
}

#[test]
fn encrypted_vault_unlock_seals_hydration_cache_and_survives_reopen() {
    let work = workdir("sealed");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("doc.txt"), b"hydrated payload range").expect("doc");

    let alice = RecipientIdentity::generate().expect("alice");
    let mut vault = Vault::open(&vault_dir).expect("open");
    VaultKeyStore::new(&vault_dir)
        .init(&[alice.public_key()], 1_000)
        .expect("init keys");
    vault.unlock_with_identity(&alice).expect("unlock");
    assert!(
        vault.hydration_cache().is_sealed(),
        "unlock installs the hydration seal key"
    );
    vault
        .snapshot(&src, "day1", &SnapshotOptions::default())
        .expect("snapshot");

    let cache = vault.hydration_cache();
    let s = slab(7);
    cache.put(&s, 2, b"hydrated range bytes").expect("put");
    assert_eq!(cache.get(&s, 2, 8).expect("hit"), b"hydrated");
    drop(vault);

    let hyd_dir = vault_dir.join("hydration");
    let cache_files: Vec<PathBuf> = std::fs::read_dir(&hyd_dir)
        .expect("hydration dir")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "cache"))
        .collect();
    assert_eq!(cache_files.len(), 1);
    let raw = std::fs::read(&cache_files[0]).expect("cache file");
    assert!(raw.starts_with(b"LHSC"), "sealed envelope on disk");
    assert!(
        !raw.windows(8).any(|window| window == b"hydrated"),
        "plaintext range must not be stored on disk"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        use std::path::Path;
        let mode =
            |path: &Path| std::fs::metadata(path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode(&hyd_dir), 0o700);
        assert_eq!(mode(&cache_files[0]), 0o600);
    }

    // Reopen and unlock with the same identity: the sealed range is readable.
    let mut reopened = Vault::open(&vault_dir).expect("reopen");
    reopened.unlock_with_identity(&alice).expect("re-unlock");
    let cache = reopened.hydration_cache();
    assert!(cache.is_sealed());
    assert_eq!(cache.get(&s, 2, 15).expect("hit"), b"hydrated range ");
    // The encrypted snapshot still restores.
    let dest = work.join("restore");
    reopened.restore(1, None, &dest, false).expect("restore");
    assert_eq!(
        std::fs::read(dest.join("doc.txt")).expect("restored"),
        b"hydrated payload range"
    );
    drop(reopened);

    // Tampering with the sealed range is detected on the next unlock.
    let mut raw = std::fs::read(&cache_files[0]).expect("cache file");
    let last = raw.len() - 1;
    raw[last] ^= 0xFF;
    std::fs::write(&cache_files[0], raw).expect("tamper");
    let mut tampered = Vault::open(&vault_dir).expect("reopen tampered");
    tampered
        .unlock_with_identity(&alice)
        .expect("unlock tampered");
    let cache = tampered.hydration_cache();
    assert!(
        cache.get(&s, 2, 15).is_none(),
        "tampered range must not be served"
    );
    assert!(!cache.has_slab(&s), "tampered entry dropped");
    let _ = std::fs::remove_dir_all(&work);
}
