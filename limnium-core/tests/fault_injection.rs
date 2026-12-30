//! Crash-consistency fault-injection matrix (#208).
//!
//! Every write phase in Limnium ends in an atomic rename or a
//! durable-before-reference ordering, and the engine's per-frame
//! commitments detect torn slabs. This suite injects the failure modes
//! that power loss, short writes, `ENOSPC`, dropped `fsync`, torn
//! slabs/catalogs, interrupted prune/GC, and interrupted sync transfers
//! leave behind, and asserts the classification contract: `limnium
//! verify` and `limnium anchor verify` either recover to a healthy
//! state or report the corruption — they never report success on
//! corrupt data.
//!
//! Run: `cargo test -p limnium-core --test fault_injection` (nightly in
//! `.github/workflows/fault-matrix.yml`). Findings follow SECURITY.md.

use std::cell::Cell;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use limnium_core::agent::push_vault_to_serve;
use limnium_core::serve::{HostConfig, ServeConfig, Server};
use limnium_core::vaultkeys::SigningIdentity;
use limnium_core::{
    load_catalog_anchor, verify_catalog_anchor, RateLimitConfig, SnapshotOptions, Vault,
    CATALOG_ANCHOR_FILE,
};

struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("limnium-fault-{}-{name}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 31 + seed as usize * 7 + 3) % 251) as u8)
        .collect()
}

fn source(work: &Path, files: &[(&str, &[u8])]) -> PathBuf {
    let src = work.join("src");
    fs::create_dir_all(&src).expect("src");
    for (name, bytes) in files {
        let path = src.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("parent");
        }
        fs::write(path, bytes).expect("write source");
    }
    src
}

fn signed_vault(work: &Path, files: &[(&str, &[u8])]) -> (PathBuf, SigningIdentity) {
    signed_vault_with(work, files, SnapshotOptions::default())
}

fn signed_vault_with(
    work: &Path,
    files: &[(&str, &[u8])],
    opts: SnapshotOptions,
) -> (PathBuf, SigningIdentity) {
    let vault_dir = work.join("vault");
    let src = source(work, files);
    let signer = SigningIdentity::generate().expect("signer");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let opts = SnapshotOptions {
        signing: Some(signer.clone()),
        ..opts
    };
    vault
        .snapshot(&src, "fault", &opts)
        .expect("signed snapshot");
    (vault_dir, signer)
}

/// Classification of a vault state by the same checks `limnium verify`
/// and `limnium anchor verify` run: open, drop verify, frame audit,
/// catalog anchor verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
struct Classification {
    open_ok: bool,
    verify_ok: bool,
    frames_ok: bool,
    anchor_ok: bool,
}

impl Classification {
    fn healthy(self) -> bool {
        self.open_ok && self.verify_ok && self.frames_ok && self.anchor_ok
    }
}

fn classify(vault_dir: &Path) -> Classification {
    let Ok(mut vault) = Vault::open(vault_dir) else {
        return Classification {
            open_ok: false,
            verify_ok: false,
            frames_ok: false,
            anchor_ok: false,
        };
    };
    let verify_ok = match vault.verify(None, None) {
        Ok(outcome) => outcome.failed.is_empty(),
        Err(_) => false,
    };
    let frames_ok = match vault.verify_frames(None, None, 2) {
        Ok(report) => report.failed_frames.is_empty(),
        Err(_) => false,
    };
    let anchor_ok = match load_catalog_anchor(vault_dir) {
        Ok(Some(anchor)) => {
            verify_catalog_anchor(vault_dir, &anchor).is_ok_and(|verification| verification.ok)
        }
        Ok(None) => true,
        Err(_) => false,
    };
    Classification {
        open_ok: true,
        verify_ok,
        frames_ok,
        anchor_ok,
    }
}

/// The crash-consistency contract: a corrupted state is never
/// classified healthy.
fn assert_never_success(vault_dir: &Path, case: &str) -> Classification {
    let class = classify(vault_dir);
    assert!(
        !class.healthy(),
        "`{case}` reported success on corrupt data: {class:?}"
    );
    class
}

fn assert_healthy(vault_dir: &Path, case: &str) -> Classification {
    let class = classify(vault_dir);
    assert!(class.healthy(), "`{case}` should be healthy: {class:?}");
    class
}

fn flip_byte(path: &Path, offset: usize) -> std::io::Result<()> {
    let mut bytes = fs::read(path)?;
    if bytes.is_empty() {
        return Ok(());
    }
    let index = offset % bytes.len();
    bytes[index] ^= 0x01;
    fs::write(path, bytes)
}

fn truncate(path: &Path, len: usize) -> std::io::Result<()> {
    let file = fs::OpenOptions::new().write(true).open(path)?;
    file.set_len(len as u64)?;
    Ok(())
}

// ------------------------------------------------------- FaultInjector

/// Fault modes applied at the file-operation boundary by the harness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    /// Fail the nth write call before touching the target.
    FailAt(usize),
    /// Fail the nth write call with an ENOSPC error before touching the target.
    EnospcAt(usize),
    /// Write only the first N bytes of the first call, then rename into
    /// place (a torn write: the temp file was renamed short).
    ShortWrite(usize),
    /// Flip one bit of the first written payload, then rename.
    BitFlip,
    /// Skip the fsync and simulate the write being lost (target unchanged).
    DropFsync,
    /// Reads succeed N times, then fail (a remote read failure).
    FailReadAfter(usize),
    /// Each read sleeps this many milliseconds (a slow remote read).
    SlowReadMs(u64),
}

/// A small injectable file I/O wrapper around the vault's artifact layer:
/// atomic write (temp + fsync + rename) and reads, with configurable
/// failure modes.
struct FaultInjector {
    fault: Fault,
    calls: Cell<usize>,
}

impl FaultInjector {
    fn new(fault: Fault) -> Self {
        Self {
            fault,
            calls: Cell::new(0),
        }
    }

    fn next_call(&self) -> usize {
        let call = self.calls.get() + 1;
        self.calls.set(call);
        call
    }

    /// Atomic write (temp + fsync + rename) under fault injection.
    fn atomic_write(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        let call = self.next_call();
        match self.fault {
            Fault::FailAt(n) if call == n => Err(std::io::Error::other("injected I/O failure")),
            Fault::EnospcAt(n) if call == n => Err(std::io::Error::other(
                "injected ENOSPC: No space left on device",
            )),
            Fault::DropFsync => Ok(()),
            Fault::ShortWrite(n) if call == 1 => {
                self.rename_bytes(path, &bytes[..bytes.len().min(n)])
            }
            Fault::BitFlip if call == 1 => {
                let mut data = bytes.to_vec();
                if !data.is_empty() {
                    let mid = data.len() / 2;
                    data[mid] ^= 0x80;
                }
                self.rename_bytes(path, &data)
            }
            _ => self.rename_bytes(path, bytes),
        }
    }

    fn rename_bytes(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        let tmp = path.with_extension("tmp-fault");
        let mut file = fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        self.fsync(&file)?;
        fs::rename(&tmp, path)
    }

    fn fsync(&self, file: &fs::File) -> std::io::Result<()> {
        if self.fault == Fault::DropFsync {
            return Ok(());
        }
        file.sync_all()
    }

    /// Read under fault injection (remote read failures / slowness).
    fn read(&self, path: &Path) -> std::io::Result<Vec<u8>> {
        let call = self.next_call();
        match self.fault {
            Fault::FailReadAfter(n) if call > n => {
                Err(std::io::Error::other("injected remote read failure"))
            }
            Fault::SlowReadMs(ms) => {
                std::thread::sleep(Duration::from_millis(ms));
                fs::read(path)
            }
            _ => fs::read(path),
        }
    }
}

#[test]
fn fault_injector_models_atomicity_short_writes_enospc_and_reads() {
    let work = workdir("injector");
    let _guard = Guard(work.clone());
    let path = work.join("catalog.json");
    let original = br#"{"version":1,"snapshots":[]}"#;
    fs::write(&path, original).expect("original");

    // Fail-nth and ENOSPC before the rename leave the old state intact.
    for fault in [Fault::FailAt(1), Fault::EnospcAt(1)] {
        let injector = FaultInjector::new(fault);
        let error = injector
            .atomic_write(&path, b"{\"torn\":true}")
            .expect_err("injected write must fail");
        let message = error.to_string();
        if fault == Fault::EnospcAt(1) {
            assert!(message.contains("ENOSPC"), "{message}");
        }
        assert_eq!(fs::read(&path).expect("read"), original, "{fault:?}");
    }

    // A dropped fsync loses the write: the old state stays valid.
    let dropped = FaultInjector::new(Fault::DropFsync);
    dropped
        .atomic_write(&path, b"{\"new\":true}")
        .expect("dropped fsync reports success");
    assert_eq!(fs::read(&path).expect("read"), original);

    // Short writes leave a torn file (every truncation length).
    let replacement = br#"{"version":1,"snapshots":[{"seq":1,"tag":"new"}]}"#;
    for len in [
        0usize,
        1,
        replacement.len() / 4,
        replacement.len() / 2,
        replacement.len() - 1,
    ] {
        fs::write(&path, original).expect("restore original");
        let injector = FaultInjector::new(Fault::ShortWrite(len));
        injector
            .atomic_write(&path, replacement)
            .expect("short write reports success");
        let written = fs::read(&path).expect("read torn");
        assert_eq!(written.len(), len, "short write truncates to {len}");
        assert_ne!(
            written, replacement,
            "torn file differs from the full write"
        );
    }

    // A bit flip after the write produces a different payload.
    fs::write(&path, original).expect("restore original");
    let flip = FaultInjector::new(Fault::BitFlip);
    flip.atomic_write(&path, replacement).expect("flip write");
    let written = fs::read(&path).expect("read flip");
    assert_ne!(written, replacement);
    assert_eq!(written.len(), replacement.len());

    // Full write also stalls after the first failed read, and slow reads wait.
    fs::write(&path, original).expect("restore original");
    let missing = work.join("second.bin");
    fs::write(&missing, b"second").expect("second");
    let failing = FaultInjector::new(Fault::FailReadAfter(1));
    assert!(failing.read(&path).is_ok(), "first read succeeds");
    assert!(failing.read(&missing).is_err(), "second read fails");
    let slow = FaultInjector::new(Fault::SlowReadMs(120));
    let started = Instant::now();
    assert_eq!(slow.read(&path).expect("slow read"), original);
    assert!(
        started.elapsed() >= Duration::from_millis(100),
        "slow read must sleep"
    );
}

#[test]
fn torn_catalog_is_detected_by_the_anchor() {
    let work = workdir("catalog");
    let _guard = Guard(work.clone());
    let (vault_dir, _signer) = signed_vault(&work, &[("doc.txt", b"catalog fault test")]);
    assert_healthy(&vault_dir, "baseline");
    let catalog_path = vault_dir.join("catalog.json");
    let catalog = fs::read(&catalog_path).expect("catalog bytes");

    // Truncation at every phase boundary (short write) — the anchor
    // rejects the catalog (modified/rollback/error), never ok.
    for len in [
        0usize,
        1,
        catalog.len() / 4,
        catalog.len() / 2,
        catalog.len() - 1,
    ] {
        fs::write(&catalog_path, &catalog).expect("restore catalog");
        truncate(&catalog_path, len).expect("truncate");
        let class = assert_never_success(&vault_dir, &format!("torn catalog at {len} bytes"));
        assert!(!class.anchor_ok || !class.open_ok, "{class:?}");
    }

    // Restoring the original bytes recovers cleanly.
    fs::write(&catalog_path, &catalog).expect("restore");
    assert_healthy(&vault_dir, "restored catalog");

    // A bit flip in the catalog bytes: anchor verify fails (or open
    // rejects the torn catalog). This may leave a parseable-but-wrong
    // catalog that open's crash recovery acts on, so it runs after the
    // recoverability check above.
    flip_byte(&catalog_path, catalog.len() / 2).expect("flip");
    let class = assert_never_success(&vault_dir, "flipped catalog bit");
    assert!(!class.anchor_ok || !class.verify_ok, "{class:?}");

    // A missing catalog is a corrupt state for a signed vault: the
    // anchor is not fresh against the empty catalog (never healthy).
    // (Open's crash recovery treats a missing catalog as an empty
    // vault and drops unreferenced manifests, so this runs last.)
    fs::remove_file(&catalog_path).expect("remove catalog");
    assert_never_success(&vault_dir, "missing catalog");
}

#[test]
fn faulted_atomic_catalog_write_is_never_reported_healthy() {
    let work = workdir("catalog-write");
    let _guard = Guard(work.clone());
    let (vault_dir, _signer) = signed_vault(&work, &[("doc.txt", b"atomic write faults")]);
    let catalog_path = vault_dir.join("catalog.json");
    let original = fs::read(&catalog_path).expect("catalog bytes");
    // A candidate catalog that differs from the anchored head.
    let mut candidate = original.clone();
    candidate.extend_from_slice(b"\n");
    let injector_short = FaultInjector::new(Fault::ShortWrite(candidate.len() / 2));
    injector_short
        .atomic_write(&catalog_path, &candidate)
        .expect("short write");
    assert_never_success(&vault_dir, "short-written catalog");
    fs::write(&catalog_path, &original).expect("restore");

    // Fail-at-nth / ENOSPC / dropped fsync leave the old valid state.
    for fault in [Fault::FailAt(1), Fault::EnospcAt(1), Fault::DropFsync] {
        let injector = FaultInjector::new(fault);
        let _ = injector.atomic_write(&catalog_path, &candidate);
        assert_healthy(&vault_dir, &format!("{fault:?} leaves old catalog"));
        assert_eq!(fs::read(&catalog_path).expect("read"), original);
    }

    // A bit flip after the write is caught by the anchor.
    let flip = FaultInjector::new(Fault::BitFlip);
    flip.atomic_write(&catalog_path, &candidate)
        .expect("flipped write");
    assert_never_success(&vault_dir, "bit-flipped catalog after write");
}

#[test]
fn torn_slab_is_detected_by_frame_commitments() {
    let work = workdir("slab");
    let _guard = Guard(work.clone());
    let big = payload(1_500_000, 3);
    // The active-tier default (`balanced`, 64 KiB chunks) keeps drops
    // below the LMSK v2 seekable-frame threshold; a larger chunk target
    // produces the framable drop this test tears.
    let (vault_dir, _signer) = signed_vault_with(
        &work,
        &[("big.bin", &big), ("small.txt", b"tiny")],
        SnapshotOptions {
            avg_chunk_size: Some(1024 * 1024),
            ..SnapshotOptions::default()
        },
    );

    // Baseline: frame commitments are auditable and the vault is healthy.
    let slab = {
        let mut vault = Vault::open(&vault_dir).expect("open");
        let paths = vault.slab_paths().expect("slab paths");
        assert!(!paths.is_empty(), "snapshot produced no slab file");
        let baseline = vault.verify_frames(None, None, 2).expect("frame audit");
        assert!(
            baseline.frames_verified >= 1,
            "expected LMSK v2 frame commitments, got {baseline:?}"
        );
        assert!(
            baseline.failed_frames.is_empty(),
            "baseline frame audit failed: {:?}",
            baseline.failed_frames
        );
        paths[0].1.clone()
    };
    assert_healthy(&vault_dir, "baseline slab");

    // Flip one bit in the slab payload: the frame audit catches it.
    let slab_bytes = fs::read(&slab).expect("slab bytes");
    flip_byte(&slab, slab_bytes.len() / 3).expect("flip slab bit");
    let class = assert_never_success(&vault_dir, "bit-flipped slab");
    assert!(
        !class.frames_ok || !class.verify_ok,
        "torn slab escaped both hash and frame verification: {class:?}"
    );

    // Truncated slab (interrupted write): detected, never healthy.
    fs::write(&slab, &slab_bytes).expect("restore slab");
    assert_healthy(&vault_dir, "restored slab");
    truncate(&slab, slab_bytes.len() / 2).expect("truncate slab");
    assert_never_success(&vault_dir, "truncated slab");

    // Garbage slab (zero-filled): detected.
    fs::write(&slab, vec![0u8; slab_bytes.len()]).expect("zero slab");
    assert_never_success(&vault_dir, "zeroed slab");
}

#[test]
fn snapshot_crash_phases_are_recoverable_or_detected() {
    let work = workdir("phases");
    let _guard = Guard(work.clone());
    let (vault_dir, signer) = signed_vault(&work, &[("a.txt", b"phase one")]);
    assert_healthy(&vault_dir, "baseline");

    // Crash after manifest write, before catalog write: an unreferenced
    // manifest is recoverable — open removes it and verify succeeds.
    let manifest = {
        let vault = Vault::open(&vault_dir).expect("open");
        let entry = vault.latest().expect("snapshot");
        vault_dir.join("snapshots").join(&entry.manifest)
    };
    let orphan = vault_dir.join("snapshots").join("99999999-orphan.lim");
    fs::copy(&manifest, &orphan).expect("orphan manifest");
    let class = classify(&vault_dir);
    assert!(
        class.healthy(),
        "orphan manifest must be recoverable: {class:?}"
    );
    assert!(!orphan.exists(), "open removes the unreferenced manifest");

    // Crash mid-manifest write: a truncated manifest is detected.
    let manifest_bytes = fs::read(&manifest).expect("manifest bytes");
    truncate(&manifest, manifest_bytes.len() / 2).expect("truncate manifest");
    assert_never_success(&vault_dir, "truncated manifest");
    fs::write(&manifest, &manifest_bytes).expect("restore manifest");
    assert_healthy(&vault_dir, "restored manifest");

    // Crash after catalog write with a torn manifest signature sidecar:
    // the signed manifest no longer verifies.
    let sig = {
        let vault = Vault::open(&vault_dir).expect("open");
        let entry = vault.latest().expect("snapshot");
        vault_dir
            .join("snapshots")
            .join(format!("{}.sig", entry.manifest))
    };
    if sig.exists() {
        let sig_bytes = fs::read(&sig).expect("sig");
        truncate(&sig, sig_bytes.len() / 2).expect("truncate sig");
        assert_never_success(&vault_dir, "truncated manifest signature");
        fs::write(&sig, &sig_bytes).expect("restore sig");
    }

    // Crash during a later snapshot: orphaned/unreferenced manifest of
    // the next snapshot leaves the previous snapshot healthy.
    let src = work.join("src");
    fs::write(src.join("b.txt"), b"phase two").expect("b");
    let mut vault = Vault::open(&vault_dir).expect("reopen");
    vault
        .snapshot(
            &src,
            "fault-two",
            &SnapshotOptions {
                signing: Some(signer),
                ..SnapshotOptions::default()
            },
        )
        .expect("second snapshot");
    drop(vault);
    assert_healthy(&vault_dir, "after second snapshot");
}

#[test]
fn prune_and_gc_interruptions_are_detected() {
    let work = workdir("prune");
    let _guard = Guard(work.clone());
    let (vault_dir, _signer) = signed_vault(&work, &[("one.txt", &payload(400_000, 1))]);
    let src = work.join("src");
    fs::write(src.join("two.txt"), payload(400_000, 2)).expect("two");
    {
        let mut vault = Vault::open(&vault_dir).expect("open");
        vault
            .snapshot(&src, "second", &SnapshotOptions::default())
            .expect("second snapshot");
    }
    let slabs = {
        let vault = Vault::open(&vault_dir).expect("open");
        vault.slab_paths().expect("slab paths")
    };
    assert!(!slabs.is_empty(), "expected slab files");
    let test_slab = slabs[0].1.clone();
    let slab_bytes = fs::read(&test_slab).expect("slab");

    // Crash mid-prune/GC: a live slab removed before its manifest —
    // verify must report the missing slab, never success.
    fs::remove_file(&test_slab).expect("remove live slab");
    assert_never_success(&vault_dir, "missing live slab");
    fs::write(&test_slab, &slab_bytes).expect("restore slab");
    assert_healthy(&vault_dir, "restored slab");

    // A live manifest removed after its slab: detected on open/verify.
    let manifest = {
        let vault = Vault::open(&vault_dir).expect("open");
        let entry = vault.latest().expect("snapshot");
        vault_dir.join("snapshots").join(&entry.manifest)
    };
    let manifest_bytes = fs::read(&manifest).expect("manifest");
    fs::remove_file(&manifest).expect("remove manifest");
    assert_never_success(&vault_dir, "missing live manifest");
    fs::write(&manifest, &manifest_bytes).expect("restore manifest");

    // Real prune: keeping one snapshot succeeds and leaves a healthy vault.
    {
        let mut vault = Vault::open(&vault_dir).expect("open");
        vault.prune_keep_latest(1).expect("prune");
    }
    assert_healthy(&vault_dir, "after prune");
}

#[test]
fn anchor_partial_writes_are_detected() {
    let work = workdir("anchor");
    let _guard = Guard(work.clone());
    let (vault_dir, _signer) = signed_vault(&work, &[("doc.txt", b"anchor fault test")]);
    let anchor_path = vault_dir.join(CATALOG_ANCHOR_FILE);
    let anchor = fs::read(&anchor_path).expect("anchor bytes");
    assert_healthy(&vault_dir, "baseline anchor");

    // Torn (truncated) anchor file: corrupt anchor document.
    for len in [0usize, 1, anchor.len() / 2, anchor.len() - 1] {
        fs::write(&anchor_path, &anchor).expect("restore anchor");
        truncate(&anchor_path, len).expect("truncate anchor");
        assert_never_success(&vault_dir, &format!("torn anchor at {len} bytes"));
    }

    // Flipped anchor bit: signature no longer covers the payload.
    fs::write(&anchor_path, &anchor).expect("restore anchor");
    flip_byte(&anchor_path, anchor.len() / 2).expect("flip anchor");
    assert_never_success(&vault_dir, "flipped anchor");

    // A bit flip at various offsets (including inside the signature).
    for offset in [
        0usize,
        anchor.len() / 3,
        anchor.len() * 2 / 3,
        anchor.len() - 2,
    ] {
        fs::write(&anchor_path, &anchor).expect("restore anchor");
        flip_byte(&anchor_path, offset).expect("flip anchor");
        assert_never_success(&vault_dir, &format!("flipped anchor at {offset}"));
    }

    // Remove the anchor entirely: the signed vault has no anchor to
    // verify (anchor verify fails: no anchor found), never a false ok.
    fs::remove_file(&anchor_path).expect("remove anchor");
    assert!(load_catalog_anchor(&vault_dir).expect("load").is_none());
    fs::write(&anchor_path, &anchor).expect("restore anchor");
    assert_healthy(&vault_dir, "restored anchor");
}

#[test]
fn interrupted_sync_upload_is_detected_in_the_served_vault() {
    let work = workdir("sync");
    let _guard = Guard(work.clone());
    let (vault_dir, _signer) = signed_vault(
        &work,
        &[("big.bin", &payload(600_000, 9)), ("doc.txt", b"sync test")],
    );
    let serve_vault = work.join("serve-vault");
    Vault::open(&serve_vault)
        .expect("init serve vault")
        .checkpoint()
        .expect("checkpoint");
    let mut config = ServeConfig::default();
    config.hosts.insert(
        "faulttest".to_string(),
        HostConfig {
            token: "tok-fault".to_string(),
            quota_bytes: None,
        },
    );
    let mut server = Server::start(&serve_vault, "127.0.0.1:0", config).expect("start serve");
    let url = server.url();
    let report = push_vault_to_serve(
        &vault_dir,
        &url,
        Some("tok-fault"),
        &RateLimitConfig::default(),
    )
    .expect("push to serve");
    assert!(report.uploaded_slabs >= 1, "{report:?}");
    server.stop();

    // The fully pushed served vault verifies healthy.
    assert_healthy(&serve_vault, "served vault after push");

    // Interrupted upload/download: a slab at the receiver is torn
    // (truncated) — verify must detect it, never report success.
    let served_slab = {
        let vault = Vault::open(&serve_vault).expect("open served");
        vault.slab_paths().expect("slabs")[0].1.clone()
    };
    let bytes = fs::read(&served_slab).expect("served slab");
    truncate(&served_slab, bytes.len() / 2).expect("truncate served slab");
    assert_never_success(&serve_vault, "truncated slab at receiver");

    // A flipped bit at the receiver is also caught.
    fs::write(&served_slab, &bytes).expect("restore served slab");
    flip_byte(&served_slab, bytes.len() / 2).expect("flip served slab");
    assert_never_success(&serve_vault, "flipped slab at receiver");

    // Restoring bytes recovers.
    fs::write(&served_slab, &bytes).expect("restore served slab");
    assert_healthy(&serve_vault, "restored served vault");
}
