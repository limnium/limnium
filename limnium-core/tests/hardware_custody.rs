//! Hardware-backed vault key custody (#204): software-provider logic
//! tests on every platform, plus self-skipping hardware tests for the
//! macOS Secure Enclave, Windows CNG platform TPM, and Linux TPM 2.0
//! (system `/dev/tpmrm0` or an `swtpm` emulator).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use limnium_core::keycustody::tpm2::{TpmBackend, TpmTransport};
use limnium_core::keycustody::{
    CustodyError, HardwareKey, HardwareKeyBackend, HardwareProvider, SoftwareCustodyBackend,
};
use limnium_core::vaultkeys::{
    parse_public_key, RecipientIdentity, RecipientKey, VaultKeyStore, WRAP_ALGORITHM,
};
use limnium_core::{SnapshotOptions, Vault, VaultError};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("limnium-custody-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn hex_bytes(text: &str) -> [u8; 32] {
    let bytes = limnium_core::vaultkeys::hex_decode(text).expect("hex");
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

/// Current platform's compiled-in custody provider name (for status
/// assertions).
fn platform_provider_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "enclave"
    } else if cfg!(windows) {
        "cng"
    } else if cfg!(target_os = "linux") {
        "tpm"
    } else {
        ""
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn software_provider_bind_unbind_rewrap_status_and_add_remove() {
    let dir = workdir("sw-lifecycle");
    let vault_dir = dir.join("vault");
    let _vault = Vault::open(&vault_dir).expect("open");
    let store = VaultKeyStore::new(&vault_dir);
    let alice = RecipientIdentity::generate().expect("alice");
    let bob = RecipientIdentity::generate().expect("bob");
    store.init(&[alice.public_key()], 1_000).expect("init");
    let master = store.unwrap(&alice).expect("unwrap before bind").master_key;

    // Software custody: exportable identity files.
    let status = store.custody_status().expect("status");
    assert!(status.enabled);
    assert!(!status.bound);
    assert_eq!(status.provider, "software");
    assert!(status.exportable);
    let current = platform_provider_name();
    if !current.is_empty() {
        assert!(
            status.platform_providers.iter().any(|p| p == current),
            "{:?}",
            status.platform_providers
        );
    }
    assert!(status.recovery.contains("recovery shares"));
    let unencrypted_status = {
        let plain_dir = workdir("sw-plain").join("vault");
        Vault::open(&plain_dir).expect("open plain");
        VaultKeyStore::new(&plain_dir)
            .custody_status()
            .expect("plain status")
    };
    assert!(!unencrypted_status.enabled);
    assert_eq!(unencrypted_status.provider, "none");
    assert!(!unencrypted_status.exportable);

    let backend = SoftwareCustodyBackend::new(HardwareProvider::Enclave);
    let report = store
        .bind_hardware_with(&backend, Some(&alice), 2_000)
        .expect("bind");
    assert!(report.bound);
    assert_eq!(report.provider, "enclave");
    assert!(!report.exportable);
    assert_eq!(report.generation, 2);
    assert_eq!(report.recipients, vec![report.recipient.clone()]);
    assert!(report.key_reference.starts_with("enclave:vault-"));
    assert!(report.hardware_key_created);

    // vault.key is now a version-3 external envelope carrying the key
    // reference from the hardware backend.
    let vault_key_bytes = std::fs::read(store.vault_key_path()).expect("vault.key");
    assert_eq!(&vault_key_bytes[..4], b"LVKE");
    assert_eq!(vault_key_bytes[4], 3);
    assert!(
        String::from_utf8_lossy(&vault_key_bytes).contains(&report.key_reference),
        "v3 record missing key reference"
    );

    // The software identity is no longer a recipient of the bound vault.
    assert!(store.unwrap(&alice).is_err());
    assert!(store.load_vault_key(&alice).is_err());

    // Hardware unwrap recovers the exact same master key and engine key.
    let unwrapped = store
        .unwrap_with_custody_backend(&backend)
        .expect("hardware unwrap");
    assert_eq!(unwrapped.master_key, master);
    assert_eq!(unwrapped.recipient, report.recipient);
    assert_eq!(unwrapped.generation, 2);
    let key = store
        .load_vault_key_with_custody_backend(&backend)
        .expect("load engine key");
    assert_eq!(key.aead_id(), limnifs_core::aead::AEAD_XCHACHA20_POLY1305);

    // Status reports hardware custody and non-exportability.
    let status = store.custody_status().expect("bound status");
    assert!(status.enabled);
    assert!(status.bound);
    assert_eq!(status.provider, "enclave");
    assert!(!status.exportable);
    assert_eq!(
        status.key_reference.as_deref(),
        Some(report.key_reference.as_str())
    );
    assert_eq!(status.recipient.as_deref(), Some(report.recipient.as_str()));
    assert_eq!(status.bound_ms, Some(2_000));
    assert!(status.hardware_available.is_some());

    // Binding again while bound is refused.
    assert!(store
        .bind_hardware_with(&backend, Some(&alice), 2_500)
        .is_err());

    // Listing reports the external recipient and its key reference.
    let listing = store.list().expect("list");
    assert_eq!(listing.recipients.len(), 1);
    assert_eq!(listing.recipients[0].recipient, report.recipient);
    assert_eq!(
        listing.recipients[0].key_reference.as_deref(),
        Some(report.key_reference.as_str())
    );
    assert_eq!(listing.recipients[0].wrap_algorithm, WRAP_ALGORITHM);

    // Rewrap with hardware custody bumps the generation and preserves
    // the master key.
    let rewrapped = store
        .rewrap_with_backend(&backend, 3_000)
        .expect("hardware rewrap");
    assert_eq!(rewrapped.generation, 3);
    assert_eq!(rewrapped.recipients, vec![report.recipient.clone()]);
    assert_eq!(
        store
            .unwrap_with_custody_backend(&backend)
            .expect("unwrap after rewrap")
            .master_key,
        master
    );

    // Adding a software recipient to a bound vault works through the
    // hardware key; both recipients unwrap the same master key.
    let added = store
        .add_recipient_with_backend(&bob.public_key(), None, &backend, 3_500)
        .expect("add bob");
    assert_eq!(added.recipients.len(), 2);
    assert_eq!(store.unwrap(&bob).expect("bob unlock").master_key, master);
    assert_eq!(
        store
            .unwrap_with_custody_backend(&backend)
            .expect("hardware unlock")
            .master_key,
        master
    );

    // The hardware custody recipient cannot be removed via key remove.
    let hardware_recipient = RecipientKey::X25519(hex_bytes(&report.recipient));
    let error = store
        .remove_recipient_with_backend(&hardware_recipient, None, &backend, 3_600)
        .expect_err("hardware recipient removal refused");
    assert!(error.to_string().contains("keys unbind"), "{error}");

    // Removing the software recipient leaves the hardware recipient.
    let removed = store
        .remove_recipient_with_backend(&bob.public_key(), None, &backend, 4_000)
        .expect("remove bob");
    assert_eq!(removed.recipients, vec![report.recipient.clone()]);
    assert!(store.unwrap(&bob).is_err());
    assert_eq!(
        store
            .unwrap_with_custody_backend(&backend)
            .expect("hardware unlock after remove")
            .master_key,
        master
    );

    // Unbind rewraps to a software identity and deletes the hardware key.
    let unbound = store
        .unbind_hardware_with(&backend, &alice, 5_000)
        .expect("unbind");
    assert!(!unbound.bound);
    assert_eq!(unbound.provider, "enclave");
    assert!(unbound.exportable);
    assert_eq!(unbound.recipient, alice.public_key_hex());
    assert!(unbound.hardware_key_deleted);
    assert_eq!(backend.deleted(), vec![report.key_reference.clone()]);
    assert_eq!(
        store.unwrap(&alice).expect("alice after unbind").master_key,
        master
    );
    assert!(store.unwrap_with_custody_backend(&backend).is_err());
    let vault_key_bytes = std::fs::read(store.vault_key_path()).expect("vault.key");
    assert_eq!(vault_key_bytes[4], 1, "unbind restores a v1 vault.key");
    let status = store.custody_status().expect("unbound status");
    assert!(!status.bound);
    assert_eq!(status.provider, "software");
    assert!(status.exportable);
    assert!(status.key_reference.is_none());
    // Unbinding again is refused.
    assert!(store.unbind_hardware_with(&backend, &alice, 6_000).is_err());
}

#[test]
fn software_provider_recovery_is_unchanged_and_rebind_works() {
    let dir = workdir("sw-recovery");
    let vault_dir = dir.join("vault");
    let _vault = Vault::open(&vault_dir).expect("open");
    let store = VaultKeyStore::new(&vault_dir);
    let alice = RecipientIdentity::generate().expect("alice");
    store.init(&[alice.public_key()], 1_000).expect("init");
    let master = store.unwrap(&alice).expect("unwrap").master_key;

    let backend = SoftwareCustodyBackend::new(HardwareProvider::Tpm);
    let bound = store
        .bind_hardware_with(&backend, Some(&alice), 2_000)
        .expect("bind");

    // Splitting recovery shares works through the hardware key.
    let split = store
        .split_recovery_shares_with_backend(&backend, 2, 3)
        .expect("split shares");
    assert_eq!(split.shares.len(), 3);

    // Recovery needs no hardware: shares reconstruct the master key on
    // a fresh identity and drop the lost device's hardware recipient.
    let bob = RecipientIdentity::generate().expect("bob");
    let recovered = store
        .recover_with_shares(&split.shares[..2], &bob.public_key(), 3_000)
        .expect("recover");
    assert_eq!(recovered.recipients, vec![bob.public_key_hex()]);
    assert!(store.custody_state().expect("state").is_none());
    assert_eq!(store.unwrap(&bob).expect("bob unlock").master_key, master);
    assert!(store.unwrap_with_custody_backend(&backend).is_err());
    let status = store.custody_status().expect("status after recovery");
    assert!(!status.bound);
    assert_eq!(status.provider, "software");
    assert!(status.exportable);
    // The old hardware recipient is gone from vault.key.
    let vault_key_bytes = std::fs::read(store.vault_key_path()).expect("vault.key");
    assert_eq!(vault_key_bytes[4], 1);
    assert!(!String::from_utf8_lossy(&vault_key_bytes).contains(&bound.key_reference));

    // Re-binding on the recovered identity creates a fresh binding.
    let fresh_backend = SoftwareCustodyBackend::new(HardwareProvider::Tpm);
    let rebound = store
        .bind_hardware_with(&fresh_backend, Some(&bob), 4_000)
        .expect("rebind");
    assert_ne!(rebound.recipient, bound.recipient);
    assert_eq!(
        store
            .unwrap_with_custody_backend(&fresh_backend)
            .expect("fresh hardware unwrap")
            .master_key,
        master
    );
    let carol = RecipientIdentity::generate().expect("carol");
    store
        .unbind_hardware_with(&fresh_backend, &carol, 5_000)
        .expect("unbind");
    assert_eq!(store.unwrap(&carol).expect("carol").master_key, master);
}

#[test]
fn bind_and_unbind_validate_preconditions_and_wrong_backend() {
    let dir = workdir("sw-preconditions");
    let vault_dir = dir.join("vault");
    let _vault = Vault::open(&vault_dir).expect("open");
    let store = VaultKeyStore::new(&vault_dir);
    let alice = RecipientIdentity::generate().expect("alice");
    let backend = SoftwareCustodyBackend::new(HardwareProvider::Enclave);

    // No keys yet: binding requires an existing key state.
    let error = store
        .bind_hardware_with(&backend, Some(&alice), 1)
        .expect_err("unencrypted vault cannot bind");
    assert!(error.to_string().contains("no encryption keys"), "{error}");

    store.init(&[alice.public_key()], 1_000).expect("init");
    let error = store
        .bind_hardware_with(&backend, None, 1_100)
        .expect_err("identity required");
    assert!(error.to_string().contains("--identity"), "{error}");
    assert!(store.unbind_hardware_with(&backend, &alice, 1_200).is_err());

    store
        .bind_hardware_with(&backend, Some(&alice), 1_300)
        .expect("bind");
    // A backend for a different provider is refused.
    let wrong_provider = SoftwareCustodyBackend::new(HardwareProvider::Tpm);
    assert!(store.unwrap_with_custody_backend(&wrong_provider).is_err());
    assert!(store
        .load_vault_key_with_custody_backend(&wrong_provider)
        .is_err());

    // Tampering the custody record fails closed with a clear error.
    let state_path = store.state_path();
    let original = std::fs::read_to_string(&state_path).expect("state");
    let mut state: serde_json::Value = serde_json::from_str(&original).expect("json");
    state["custody"]["hardware_public_key"] = serde_json::Value::String("00".repeat(65));
    std::fs::write(&state_path, serde_json::to_string_pretty(&state).unwrap()).expect("write");
    let error = store
        .unwrap_with_custody_backend(&backend)
        .expect_err("tampered custody fails closed");
    assert!(error.to_string().contains("custody"), "{error}");
    std::fs::write(&state_path, original).expect("restore state");
}

struct UnavailableBackend;

impl HardwareKeyBackend for UnavailableBackend {
    fn provider(&self) -> HardwareProvider {
        HardwareProvider::Enclave
    }
    fn check_available(&self) -> Result<(), CustodyError> {
        Err(CustodyError::Unavailable("no hardware here".to_string()))
    }
    fn create_key(&self, _label: &str) -> Result<HardwareKey, CustodyError> {
        Err(CustodyError::Unavailable("no hardware here".to_string()))
    }
    fn ecdh(&self, _key: &HardwareKey, _peer_public: &[u8]) -> Result<[u8; 32], CustodyError> {
        Err(CustodyError::Unavailable("no hardware here".to_string()))
    }
    fn delete_key(&self, _key: &HardwareKey) -> Result<(), CustodyError> {
        Ok(())
    }
}

#[test]
fn unavailable_backend_surfaces_unavailable_error() {
    let dir = workdir("sw-unavailable");
    let vault_dir = dir.join("vault");
    let _vault = Vault::open(&vault_dir).expect("open");
    let store = VaultKeyStore::new(&vault_dir);
    let alice = RecipientIdentity::generate().expect("alice");
    store.init(&[alice.public_key()], 1_000).expect("init");
    match store.bind_hardware_with(&UnavailableBackend, Some(&alice), 2_000) {
        Err(VaultError::Unavailable(message)) => {
            assert!(message.contains("no hardware here"), "{message}");
        }
        other => panic!("expected VaultError::Unavailable, got {other:?}"),
    }
    // Nothing was changed by the failed bind.
    assert!(store.custody_state().expect("state").is_none());
    assert!(store.unwrap(&alice).is_ok());
}

/// Full end-to-end flow over an injected hardware backend: encrypted
/// snapshot, bind, unlock/restore through the hardware key, rewrap,
/// unbind, and software restore afterwards.
fn exercise_hardware_flow(
    provider: HardwareProvider,
    backend: &dyn HardwareKeyBackend,
    name: &str,
) {
    let dir = workdir(name);
    let vault_dir = dir.join("vault");
    let src = dir.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("note.txt"), b"hardware custody payload").expect("note");

    let alice = RecipientIdentity::generate().expect("alice");
    let store = VaultKeyStore::new(&vault_dir);
    let seq = {
        let mut vault = Vault::open(&vault_dir).expect("open vault");
        store.init(&[alice.public_key()], 1_000).expect("init");
        vault.unlock_with_identity(&alice).expect("unlock identity");
        let entry = vault
            .snapshot(&src, "hardware", &SnapshotOptions::default())
            .expect("snapshot");
        vault.checkpoint().expect("checkpoint");
        entry.seq
    };
    let master = store.unwrap(&alice).expect("master").master_key;

    let report = store
        .bind_hardware_with(backend, Some(&alice), 2_000)
        .expect("bind");
    assert_eq!(report.provider, provider.as_str());
    assert!(!report.exportable);
    let status = store.custody_status().expect("status");
    assert!(status.bound);
    assert!(!status.exportable);
    assert_eq!(status.provider, provider.as_str());
    assert_eq!(
        store
            .unwrap_with_custody_backend(backend)
            .expect("hardware unwrap")
            .master_key,
        master
    );

    // Restore the encrypted snapshot with the engine key wrapped to the
    // hardware-derived recipient (no identity file).
    let key = store
        .load_vault_key_with_custody_backend(backend)
        .expect("load engine key");
    {
        let mut vault = Vault::open(&vault_dir)
            .expect("reopen")
            .with_master_key(key);
        let dest = dir.join("restored-hardware");
        vault
            .restore(seq, None, &dest, false)
            .expect("restore through hardware key");
        assert_eq!(
            std::fs::read(dest.join("note.txt")).expect("restored note"),
            b"hardware custody payload"
        );
    }

    // Rewrap in place keeps the master key and bumps the generation.
    let rewrapped = store.rewrap_with_backend(backend, 3_000).expect("rewrap");
    assert_eq!(rewrapped.recipients, vec![report.recipient.clone()]);
    assert_eq!(
        store
            .unwrap_with_custody_backend(backend)
            .expect("unwrap after rewrap")
            .master_key,
        master
    );

    // Unbind returns the key to the software identity.
    let unbound = store
        .unbind_hardware_with(backend, &alice, 4_000)
        .expect("unbind");
    assert!(unbound.exportable);
    assert!(store.custody_state().expect("state").is_none());
    assert_eq!(store.unwrap(&alice).expect("alice").master_key, master);
    {
        let mut vault = Vault::open(&vault_dir).expect("reopen software");
        vault
            .unlock_with_identity(&alice)
            .expect("unlock after unbind");
        let dest = dir.join("restored-software");
        vault
            .restore(seq, None, &dest, false)
            .expect("restore software");
        assert_eq!(
            std::fs::read(dest.join("note.txt")).expect("restored note"),
            b"hardware custody payload"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_secure_enclave_bind_unbind_end_to_end() {
    let backend = match limnium_core::keycustody::system_backend(HardwareProvider::Enclave) {
        Ok(backend) => backend,
        Err(error) => {
            eprintln!("skipping macOS Secure Enclave test: {error}");
            return;
        }
    };
    if let Err(error) = backend.check_available() {
        eprintln!("skipping macOS Secure Enclave test: {error}");
        return;
    }
    // Hosted CI runners may lack Secure Enclave; bind reports
    // Unavailable, which is an explicit skip.
    let probe_dir = workdir("mac-enclave-probe");
    let probe_vault = probe_dir.join("vault");
    let probe = Vault::open(&probe_vault).expect("probe vault");
    let probe_store = VaultKeyStore::new(&probe_vault);
    let probe_identity = RecipientIdentity::generate().expect("probe identity");
    probe_store
        .init(&[probe_identity.public_key()], 1)
        .expect("probe init");
    if let Err(error) =
        probe_store.bind_hardware(HardwareProvider::Enclave, Some(&probe_identity), 2)
    {
        eprintln!("skipping macOS Secure Enclave test: bind failed: {error}");
        return;
    }
    drop(probe);

    exercise_hardware_flow(
        HardwareProvider::Enclave,
        backend.as_ref(),
        "mac-enclave-flow",
    );

    // Also exercise the system path (`Vault::unlock_with_custody`).
    let dir = workdir("mac-enclave-vault");
    let vault_dir = dir.join("vault");
    let src = dir.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("note.txt"), b"enclave system unlock").expect("note");
    let alice = RecipientIdentity::generate().expect("alice");
    let store = VaultKeyStore::new(&vault_dir);
    let seq = {
        let mut vault = Vault::open(&vault_dir).expect("open vault");
        store.init(&[alice.public_key()], 1_000).expect("init");
        vault.unlock_with_identity(&alice).expect("unlock");
        let entry = vault
            .snapshot(&src, "enclave", &SnapshotOptions::default())
            .expect("snapshot");
        vault.checkpoint().expect("checkpoint");
        entry.seq
    };
    store
        .bind_hardware(HardwareProvider::Enclave, Some(&alice), 2_000)
        .expect("bind system");
    let status = store.custody_status().expect("status");
    assert_eq!(status.hardware_available, Some(true));
    {
        let mut vault = Vault::open(&vault_dir).expect("reopen");
        assert!(vault.has_hardware_custody().expect("custody"));
        vault.unlock_with_custody().expect("unlock custody");
        let dest = dir.join("restored");
        vault
            .restore(seq, None, &dest, false)
            .expect("restore via system custody");
        assert_eq!(
            std::fs::read(dest.join("note.txt")).expect("restored note"),
            b"enclave system unlock"
        );
    }
    let unbound = store.unbind_hardware(&alice, 3_000).expect("unbind system");
    assert!(unbound.hardware_key_deleted);
    assert_eq!(store.unwrap(&alice).expect("alice").master_key.len(), 32);
}

#[cfg(windows)]
#[test]
fn windows_cng_bind_unbind_end_to_end() {
    let backend = match limnium_core::keycustody::system_backend(HardwareProvider::Cng) {
        Ok(backend) => backend,
        Err(error) => {
            eprintln!("skipping Windows CNG TPM test: {error}");
            return;
        }
    };
    if let Err(error) = backend.check_available() {
        eprintln!("skipping Windows CNG TPM test: {error}");
        return;
    }
    // Windows CI runners have no TPM: bind reports Unavailable and the
    // leg is skipped with that reason.
    let probe_dir = workdir("cng-probe");
    let probe_vault = probe_dir.join("vault");
    let probe = Vault::open(&probe_vault).expect("probe vault");
    let probe_store = VaultKeyStore::new(&probe_vault);
    let probe_identity = RecipientIdentity::generate().expect("probe identity");
    probe_store
        .init(&[probe_identity.public_key()], 1)
        .expect("probe init");
    if let Err(error) = probe_store.bind_hardware(HardwareProvider::Cng, Some(&probe_identity), 2) {
        eprintln!("skipping Windows CNG TPM test: bind failed: {error}");
        return;
    }
    drop(probe);

    exercise_hardware_flow(HardwareProvider::Cng, backend.as_ref(), "cng-flow");

    // System path: `Vault::unlock_with_custody` + `keys unbind`.
    let dir = workdir("cng-vault");
    let vault_dir = dir.join("vault");
    let src = dir.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("note.txt"), b"cng system unlock").expect("note");
    let alice = RecipientIdentity::generate().expect("alice");
    let store = VaultKeyStore::new(&vault_dir);
    let seq = {
        let mut vault = Vault::open(&vault_dir).expect("open vault");
        store.init(&[alice.public_key()], 1_000).expect("init");
        vault.unlock_with_identity(&alice).expect("unlock");
        let entry = vault
            .snapshot(&src, "cng", &SnapshotOptions::default())
            .expect("snapshot");
        vault.checkpoint().expect("checkpoint");
        entry.seq
    };
    store
        .bind_hardware(HardwareProvider::Cng, Some(&alice), 2_000)
        .expect("bind system");
    {
        let mut vault = Vault::open(&vault_dir).expect("reopen");
        vault.unlock_with_custody().expect("unlock custody");
        let dest = dir.join("restored");
        vault
            .restore(seq, None, &dest, false)
            .expect("restore via system custody");
        assert_eq!(
            std::fs::read(dest.join("note.txt")).expect("restored note"),
            b"cng system unlock"
        );
    }
    let unbound = store.unbind_hardware(&alice, 3_000).expect("unbind system");
    assert!(unbound.hardware_key_deleted);
    assert_eq!(store.unwrap(&alice).expect("alice").master_key.len(), 32);
}

/// TCP transport to an `swtpm` emulator. The TCP data channel carries raw
/// TPM command and response streams; responses are framed by the TPM header
/// size field at bytes 2..6.
struct SwtpmTcpTransport {
    stream: std::net::TcpStream,
}

impl TpmTransport for SwtpmTcpTransport {
    fn transact(&mut self, command: &[u8]) -> Result<Vec<u8>, CustodyError> {
        use std::io::{Read as _, Write as _};
        self.stream
            .write_all(command)
            .map_err(|error| CustodyError::Backend(format!("swtpm write: {error}")))?;
        let mut header = [0u8; 10];
        self.stream
            .read_exact(&mut header)
            .map_err(|error| CustodyError::Backend(format!("swtpm read: {error}")))?;
        let size = u32::from_be_bytes([header[2], header[3], header[4], header[5]]) as usize;
        if !(10..=limnium_core::keycustody::tpm2::MAX_RESPONSE_LEN).contains(&size) {
            return Err(CustodyError::Backend(format!(
                "swtpm returned invalid response size {size}"
            )));
        }
        let mut response = vec![0u8; size];
        response[..10].copy_from_slice(&header);
        self.stream
            .read_exact(&mut response[10..])
            .map_err(|error| CustodyError::Backend(format!("swtpm read: {error}")))?;
        Ok(response)
    }
}

/// A spawned `swtpm` emulator (TCP server, auto startup).
struct SwtpmProcess {
    child: std::process::Child,
    state_dir: PathBuf,
    port: u16,
}

impl SwtpmProcess {
    fn free_port() -> Option<u16> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").ok()?;
        Some(listener.local_addr().ok()?.port())
    }

    fn start() -> Option<Self> {
        let port = Self::free_port()?;
        let ctrl_port = Self::free_port()?;
        let state_dir = workdir("swtpm-state");
        let child = std::process::Command::new("swtpm")
            .args(["socket", "--tpm2", "--tpmstate"])
            .arg(format!("dir={}", state_dir.display()))
            .args([
                "--server",
                &format!("type=tcp,port={port},bindaddr=127.0.0.1"),
            ])
            .args([
                "--ctrl",
                &format!("type=tcp,port={ctrl_port},bindaddr=127.0.0.1"),
            ])
            .args(["--flags", "not-need-init,startup-clear"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()?;
        let mut process = Self {
            child,
            state_dir,
            port,
        };
        for _ in 0..100 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return Some(process);
            }
            if let Ok(Some(_)) = process.child.try_wait() {
                return None;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let _ = process.child.kill();
        None
    }

    fn connect(&self) -> Result<SwtpmTcpTransport, CustodyError> {
        let stream = std::net::TcpStream::connect(("127.0.0.1", self.port))
            .map_err(|error| CustodyError::Backend(format!("swtpm connect: {error}")))?;
        Ok(SwtpmTcpTransport { stream })
    }
}

impl Drop for SwtpmProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.state_dir);
    }
}

fn skip_or_fail_tpm(message: &str) {
    assert!(
        std::env::var("LIMNIUM_REQUIRE_TPM_TEST").as_deref() != Ok("1"),
        "TPM 2.0 test required but unavailable: {message}"
    );
    eprintln!("skipping TPM 2.0 test: {message}");
}

fn require_or_skip_tpm() {
    skip_or_fail_tpm(
        "no /dev/tpmrm0 device and swtpm is not installed (see docs/design/encryption.md for the manual swtpm procedure)",
    );
}

#[test]
fn tpm2_bind_unbind_against_device_or_swtpm() {
    // Prefer a real TPM 2.0 device (/dev/tpmrm0, /dev/tpm0, or
    // $LIMNIUM_TPM_DEVICE); otherwise use swtpm when installed.
    // LIMNIUM_SWTPM_PORT connects to an already-running swtpm TCP
    // server (for example an emulator in a container).
    let mut swtpm: Option<SwtpmProcess> = None;
    let external_transport = std::env::var("LIMNIUM_SWTPM_PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .map(|port| {
            std::net::TcpStream::connect(("127.0.0.1", port))
                .map(|stream| SwtpmTcpTransport { stream })
                .map_err(|error| CustodyError::Backend(format!("swtpm connect: {error}")))
        });
    let backend: Box<dyn HardwareKeyBackend> = if let Some(result) = external_transport {
        match result {
            Ok(transport) => Box::new(TpmBackend::with_transport(Box::new(transport))),
            Err(error) => {
                skip_or_fail_tpm(&format!("swtpm transport failed: {error}"));
                return;
            }
        }
    } else if let Ok(system) = TpmBackend::system() {
        if system.check_available().is_ok() {
            Box::new(system)
        } else if let Some(process) = SwtpmProcess::start() {
            let transport = match process.connect() {
                Ok(transport) => transport,
                Err(error) => {
                    skip_or_fail_tpm(&format!("swtpm transport failed: {error}"));
                    return;
                }
            };
            swtpm = Some(process);
            Box::new(TpmBackend::with_transport(Box::new(transport)))
        } else {
            require_or_skip_tpm();
            return;
        }
    } else if let Some(process) = SwtpmProcess::start() {
        let transport = match process.connect() {
            Ok(transport) => transport,
            Err(error) => {
                skip_or_fail_tpm(&format!("swtpm transport failed: {error}"));
                return;
            }
        };
        swtpm = Some(process);
        Box::new(TpmBackend::with_transport(Box::new(transport)))
    } else {
        require_or_skip_tpm();
        return;
    };
    if let Err(error) = backend.check_available() {
        skip_or_fail_tpm(&format!("{error}"));
        return;
    }
    exercise_hardware_flow(HardwareProvider::Tpm, backend.as_ref(), "tpm-flow");
    drop(swtpm);
}

#[test]
fn tpm2_software_bind_logic_without_hardware() {
    // Software-provider coverage of the TPM provider enum on every
    // platform (hardware TPM leg above self-skips when absent).
    let dir = workdir("tpm-software");
    let vault_dir = dir.join("vault");
    let _vault = Vault::open(&vault_dir).expect("open");
    let store = VaultKeyStore::new(&vault_dir);
    let alice = RecipientIdentity::generate().expect("alice");
    store.init(&[alice.public_key()], 1_000).expect("init");
    let backend = SoftwareCustodyBackend::new(HardwareProvider::Tpm);
    let report = store
        .bind_hardware_with(&backend, Some(&alice), 2_000)
        .expect("bind");
    assert_eq!(report.provider, "tpm");
    assert!(report.key_reference.starts_with("tpm:vault-"));
    assert_eq!(
        parse_public_key(&report.recipient).expect("recipient"),
        hex_bytes(&report.recipient)
    );
    store
        .unbind_hardware_with(&backend, &alice, 3_000)
        .expect("unbind");
}
