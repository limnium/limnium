# Limnium threat model

Status: living document (open source project, pre-1.0). Scope: the
product monorepo — `limnium-core`, `limnium-cli` (`limnium`,
`limniumd`), `limnium serve` / `limnium agent`, and the vault formats
consumed from the `limnifs-*` engine (version pinned in `Cargo.toml`).
Companion policy: [SECURITY.md](../../SECURITY.md). Related design
notes: [encryption model](../design/encryption.md),
[multi-host](../multi-host.md), [providers](../providers.md),
[redundancy / Object Lock](../design/redundancy-por.md).

This document states what Limnium protects, against whom, where the
trust boundaries are, what hardening is on by default, and which gaps
remain before 1.0.

## 1. System overview, assets, and attackers

### Components and data flow

- **Vault** (`<vault>/`): flat content-addressed slab namespace,
  `snapshots/*.lim` thin manifests, `catalog.json`, `vault.idx` /
  `vault.wal`, `keys/`, `vault.key`, `serve.json`, `providers.json`,
  `daemon.json`, and operational metadata.
- **`limniumd`** (daemon): owns schedules, snapshots, restore
  orchestration, scrubs, retention. Clients (`limnium` CLI, GPUI app)
  talk to it over a local Unix domain socket / Windows named pipe with
  JSON lines.
- **`limnium` CLI**: offline vault operations and a daemon client.
- **`limnium serve`**: append-only HTTP/1.1 endpoint over a vault
  directory for remote `limnium agent` pushes and ranged restores.
  Plain HTTP by default; optional in-process TLS (`--tls-cert`/
  `--tls-key`, rustls + pure-Rust RustCrypto provider) with optional
  client-certificate mTLS (`--tls-client-ca`), live certificate/key/CA
  rotation on file change, and bearer tokens per client host.
- **`limnium agent`**: snapshots a source into a local staging vault
  and pushes new slabs + manifests to a `serve` endpoint.
- **Providers**: local-directory or HTTP(S) range endpoints declared in
  `<vault>/providers.json`; redundancy policy in
  `<vault>/redundancy.json`.
- **Engine**: `limnifs-core` / `limnifs-write` handle the wire format,
  content addressing, AEAD drop sealing, signing primitives, and
  parity/EC repair. It is format-only and air-gapped.

### Assets

1. **Backup data confidentiality** — file contents, paths, metadata.
2. **Backup integrity and availability** — ability to restore exact
   bytes and metadata, and to detect tampering/corruption.
3. **Key material** — vault master key, recipient (X25519) secret keys,
   manifest signing (Ed25519) secret keys.
4. **Credentials** — `serve` bearer tokens, provider/OAuth/SFTP/SMB/AI/
   webhook credential references, signing keys.
5. **Host integrity** — the daemon process and the user's filesystem.
6. **Release integrity** — source, binaries, and SBOM.

### Attacker capabilities considered

| # | Attacker | Capability |
|---|---|---|
| A1 | Unprivileged local user on the same host | Can read world-readable files, connect to world-accessible sockets, run processes as a different UID |
| A2 | Process running as the vault owner (same UID) | Full filesystem/process access (trusted boundary by definition: equivalent to the user) |
| A3 | Network attacker between agent/restore client and `serve` | Can read/modify/replay plain-HTTP traffic on the network path (mitigated by in-process HTTPS or a trusted TLS proxy) |
| A4 | Malicious or compromised storage provider / synced copy | Can read, alter, delete, or roll back vault objects it stores |
| A5 | Ransomware / malicious local process with vault write access | Can delete or overwrite vault files, manifests, configuration |
| A6 | Malicious snapshot content | Crafted manifests/slabs/metadata that target the restore or verify path |
| A7 | Compromised build/dependency | Malicious crate, build script, or CI artifact |

Out of scope: physical attacks and evil-maid hardware/OS compromise
(unless a Limnium control is explicitly claimed), kernel/hypervisor
compromise, side-channel attacks (timing of cryptographic operations
beyond token comparison, cache/power), and coercion of the key owner.
Secrets in process memory are not locked or zeroized by the product.

## 2. Vault confidentiality and integrity

### Confidentiality

- **Slabs/drops.** With a vault key attached, the engine seals drop
  payloads with XChaCha20-Poly1305 under a per-drop key and nonce
  derived with BLAKE3 `derive_key` from `master_key || drop_id`, bound
  with AAD `"limnifs/vault-drop/v1" || drop_id` (see
  [docs/design/encryption.md](../design/encryption.md) and the engine's
  `vault_crypto` module). The drop id is content-addressed over the
  plaintext, so ciphertext cannot be transplanted to another drop id
  without failing the AEAD tag.
- **No plaintext master key on disk.** Only wrapped envelope
  ciphertext is stored (`vault.key`, and legacy `keys/<recipient>.json`
  before migration). Recipient/signing secret keys live in user-held
  identity files outside the vault.
- **Unencrypted vaults.** Vault encryption is opt-in: `limnium init`
  without `--recipient` (or a vault that never had `key add`) stores
  slabs unencrypted. A vault with keys configured fails closed when no
  identity is supplied (`require_key_for_encrypted` covers snapshot,
  restore, verify, cat, sync, scrub, listing); without keys configured,
  data is plaintext on disk.
- **Sealed product metadata (opt-in, #253).** `limnium key seal-metadata`
  wraps product-owned snapshot metadata — every `snapshots/*.lim` thin
  manifest and `catalog.json` — in AEAD envelopes keyed by
  `BLAKE3("limnium vault metadata key v1" || master_key)`, so paths,
  sizes, modes, timestamps, tags, source paths, and drop ids are not
  visible at rest. The key is derived on unlock from the recipient
  identity (never stored); envelope-only rotation preserves the master
  key, so sealed metadata stays readable across `rewrap`/`key remove`.
  Plaintext is padded to 4 KiB blocks (sealed manifest size is a
  multiple of the block) so exact path-list/catalog lengths are not
  exposed. Manifest signatures still cover the plaintext bytes: readers
  decrypt first and verify the Ed25519 signature afterwards. Once the
  key state records `metadata_sealed: true`, a plaintext manifest or
  catalog is rejected (downgrade guard); sealed envelopes fail closed on
  a missing key, wrong key, or tampered bytes. Unsealed (legacy) vaults
  keep plaintext metadata and remain readable unchanged. Migration is
  crash-safe and resumable (`--dry-run`, `--rollback`): the seal flag is
  written last, and rollback authenticates every file before writing
  plaintext.
- **Metadata still plaintext (engine-side).** The engine-owned
  `vault.idx` / `vault.wal` (slab ids, drop ids, locators, storage
  class) stay plaintext — sealing the slab index requires an engine
  format change (`limnifs/limnifs#369` follow-on). `keys/state.json`,
  `keys/signers.json`, `serve.json`, `providers.json`, `journal.log`,
  daemon config, and the catalog anchor (digest/counts, no paths) are
  operational/key metadata and remain plaintext. Drop ids are hashes of
  plaintext and leak content equality. Slab bytes are sealed only when
  the engine key is configured; metadata sealing does not encrypt
  unkeyed slab bytes.
- **Metadata preservation is not confidentiality.** Cross-OS restoration
  keeps unknown `limnifs.meta.*` fields opaquely in the vault so a later
  restore on the source OS can be lossless; this is an integrity
  property.

### Integrity

- **Content addressing + verification.** Drops are keyed by BLAKE3
  `DropId`; every drop is verified on decode. `limnium verify` checks
  the full snapshot universe; `--frames` audits sampled LMSK v2
  per-frame commitments without downloading full slabs; scrub records
  coverage in the health journal. Parity/EC sidecars
  (`limnium parity create`, `limnium repair`) can reconstruct damaged
  data/parity shards.
- **Manifest authenticity.** With a signing identity (`--signing-key`
  / daemon schedule config), the BLAKE3 digest of the thin manifest is
  signed with Ed25519 by default (`.limsig` v1, 134 bytes) or, under the
  opt-in ML-DSA-65 manifest profile (#218: `--ml-dsa` or `vault.toml`
  `signing.mldsa = true` with an ML-DSA-65 signing key), with ML-DSA-65
  (FIPS 204 deterministic variant; scheme-tagged `.limsig` v2, 5300
  bytes), and stored as `snapshots/<manifest>.sig`. Verify/restore
  accept both schemes during the transition and require the signer
  public key (scheme + bytes) to be pinned in
  `<vault>/keys/signers.json`; untrusted signers, wrong-scheme pins, and
  tampered manifests/signatures are rejected. The ML-DSA profile is
  opt-in and never the default; without `--ml-dsa`/`signing.mldsa = true`
  an ML-DSA key is refused. Unsigned snapshots remain readable for
  backward compatibility, so pinning signatures is an operator policy:
  an attacker with vault write access can substitute an unsigned
  snapshot unless signatures are enforced by the operator's verification
  workflow.
- **Catalog anchor.** With a signing identity, every signed snapshot
  also writes `<vault>/catalog.anchor.json`: a canonical anchor payload
  (BLAKE3 of the `catalog.json` bytes, snapshot count, highest sequence
  number, signing time) signed with the same signing identity and
  `.limsig` layout as manifest signatures (Ed25519 v1, or ML-DSA-65 v2
  under the opt-in profile; the signer is pinned in
  `keys/signers.json`). `limnium anchor verify` checks the signature
  against the pinned signers and classifies the live catalog as
  `fresh`, `ahead`, `rollback` (catalog behind the anchor), or
  `modified`; `limnium anchor sign` re-signs after other catalog
  changes (prune re-anchors automatically when a signing key is
  configured). The vault index and `serve-stats.json` remain plaintext
  mutable state, and a rollback of the catalog *and* the local anchor
  together is only detected against an anchor copy stored offsite
  (`limnium anchor verify --file <offsite-anchor.json>`).
- **External transparency witness (#216).** `limnium anchor witness
  --url <witness>` submits the anchor digest to a witness outside the
  attacker's control and stores the signed receipt in
  `<vault>/catalog.anchor.receipts.json`; `limnium anchor verify
  --witness <dir|url>` checks receipts against the witness's signed
  tree head (RFC 6962 inclusion and consistency proofs) and compares
  the vault anchor with the latest witnessed anchor. Trust
  assumptions: the witness host and its Ed25519 key (`witness.key`) are
  a separate trust domain from the vault and its backups; the witness
  is append-only, so it can withhold service or present different
  views to different clients, but cannot forge receipts or rewrite a
  tree without failing consistency verification (shrunken tree,
  different root for the same size, or an inconsistent proof is
  reported as `split_view`). A rollback of the catalog *and* the local
  anchor together is reported as `rollback` because the vault anchor
  is behind the witnessed anchor. The witness key is pinned on first
  use and can be pinned explicitly with `--witness-key`; `anchor
  witness --dir` covers a synced second-host directory. Key-compromise
  recovery: the witness key only signs tree heads, never anchors or
  data — rotate it by starting a new witness (new key, fresh receipts)
  and keep verifying old receipts with their original pinned key; a
  compromised anchor-signing key is still bounded by the witness log
  (receipts record the anchor it signed) and by rotating the vault's
  signer (`keys/signers.json`).
- **Restore path safety.** Snapshot entry names are validated before
  joining a destination path (engine `validate_tree_name` rejects
  empty/`.`/`..`/separators; `serve` rejects unsafe and reserved names),
  so a crafted manifest cannot write outside the restore root.
- **Fidelity honesty.** Restore records every field it cannot
  materialize in the fidelity report (`--fidelity report`), and
  `--fidelity strict` refuses lossy restores before materializing (or
  fails on an apply-time refusal, e.g. a filesystem that rejects an
  ACL xattr). Metadata is never silently dropped from the vault.

### Verifiable storage: PoR, per-drop keys, and cryptographic erasure (#201)

Engine 0.4 surfaced PoR spot checks, per-drop key envelopes, and
cryptographic erasure. These are additive, opt-in product paths; the
default unencrypted and vault-level-encrypted write/read paths are
unchanged.

| Capability | Status | Trust / threat-model note |
|---|---|---|
| PoR `limnium por challenge\|respond\|verify` and scheduled sampled PoR in the daemon maintenance window | **enabled** (LMSK v2 drops with local `file:` slab copies) | spot check of possession at challenge time only; LMSK v1, monolithic, sealed (AEAD), and remote-only drops are skipped; response carries frame plaintext bounded by the challenged frames; local only (`provider_requests: 0`) — not a provider-side proof of possession and not a retention-over-time claim |
| `verify --deep --repair` and maintenance deep verify | **enabled** | engine `deep_verify_and_repair`; maintenance runs read-only; encrypted vaults and remote-only slabs fall back to locator-backed per-drop verification with the tier retrieval ceiling and cost gate |
| Per-drop key envelopes | **opt-in** (`init --recipient ... --per-drop-keys`, `key per-drop`) | every drop gets its own random 32-byte secret wrapped to the vault recipients at `<vault>/drop-keys/<xx>/<id>.lkey`; per-drop sealing disables LMSK v2 seekable containers for those drops; existing master-key-sealed drops in a mixed vault remain readable (envelope first, then master key); `key add`/`key remove`/`rewrap` rewrap envelopes; threshold master-key recovery (`key recover`) refuses while envelopes exist because drop secrets are not derived from the master key |
| `erase --drops <ids>` / `verify-erasure` | **opt-in** (requires per-drop key envelopes) | local key destruction only: plan + exact `--confirm <plan_id>`; legal holds (`retention.hold`) and WORM-locked manifests/slabs block the plan and execution; `slab_bytes_freed: 0`, `provider_operations: 0`; `verify-erasure` checks the hash-chained local `erasure.log` and that no recorded envelope remains in this vault directory |
| `signing-mldsa` / `key-wrap-pq` | **off** | opt-in Cargo features per owner policy; not enabled in the workspace build |

Threat-model limits of erasure (mirrored from the engine):

- **Key custody is the boundary.** Destroying a `.lkey` file removes the
  vault's only copy of that drop's secret; backups, replicas, remote
  provider copies, synced vault directories, or an already-unwrapped
  keyring can still decrypt. Erasure must be applied to every copy that
  can still decrypt (provider copies are never touched by `limnium
  erase`, which makes zero provider requests), and if a key may have been
  copied or exposed the data is compromised: rotate/re-encrypt rather
  than relying on erasure.
- **Metadata stays readable.** Paths, sizes, drop ids, tree structure,
  and slab records remain visible; only the drop content loses its key.
  Sealed metadata (#253) remains an independent opt-in keyed from the
  vault master key.
- **Content-addressed dedup.** Drops are shared across files and
  snapshots; erasing one drop's envelope breaks every file/snapshot that
  references it. The audit record lists the erased drop ids.
- **No secure-overwrite claim.** `.lkey` files are unlinked; modern
  filesystems do not guarantee physical overwrite. The slab ciphertext
  stays in place and no storage is reclaimed.
- **Single-writer audit log.** `erasure.log` assumes one writer at a
  time; the engine hash-chains entries, and `verify_erasure_log` checks
  the chain plus envelope absence.

## 3. Key management and HPKE envelopes

### Model

- **Master key**: 32 random bytes from the OS CSPRNG (`getrandom`),
  generated at `limnium init --recipient <pub>` or the first
  `limnium key add`. It is never written to disk in plaintext.
- **Envelope file** `<vault>/vault.key`: engine LVKE container —
  magic/version/AEAD id/recipient count header, per-recipient records,
  followed by a BLAKE3 checksum over the body. Four envelope versions:
  - **v1 (default, X25519)**: one record per recipient
    (`recipient` X25519 public key 32 B, ephemeral public key 32 B,
    length, wrapped key ciphertext 48 B); wrapped with the engine's
    HPKE-style `key_wrap` (X25519 + HKDF-SHA256 + XChaCha20-Poly1305).
  - **v2 (all-hybrid, `key rotate --pq`)**: `hybrid_ek` 1216 B
    (`ek_PQ || ek_T`), KEM ciphertext 1120 B (`ct_PQ || ct_T`), length,
    wrapped key 48 B; wrapped with the engine's `key_wrap_pq`
    `MLKEM768-X25519` hybrid KEM (FIPS 203 ML-KEM-768 + X25519,
    SHA3-256 `C2PRICombiner`, `limnifs-keywrap-v2` HKDF salt, AEAD AAD
    binding recipient key + KEM ciphertext).
  - **v3 (mixed/external)**: per-record algorithm id + optional key
    reference + public key + transcript + wrapped key; mixes X25519 and
    hybrid recipients in one file so classical and hybrid readers
    coexist during migration, and carries external-key hardware-custody
    records (#204) with a backend key reference.
  - **v4 (CNSA 2.0, #292)**: ML-KEM-1024 (FIPS 203, category 5)
    recipient records with an optional non-secret key reference, wrapped
    with `HKDF-SHA-384` and `AES-256-GCM` (associated data binds algorithm
    id, reference, encapsulation key, and ciphertext). Written only by
    `key rotate --cnsa2` / `crypto migrate --to cnsa2`; old readers and
    X25519/hybrid identities reject version 4 with a clean version error.
  The version is chosen from the recipient set (all X25519 → v1, all
  hybrid → v2, mixed → v3, all ML-KEM-1024 → v4); default paths never
  write v2/v3/v4 unless the operator opts in with a hybrid/CNSA 2.0
  recipient or `key rotate --pq|--cnsa2`. Mixing ML-KEM-1024 with
  classical/hybrid recipients is refused.

### Crypto-agility and downgrade rejection (#292)

- The algorithm registry + profiles (`classical` / `transition` / `cnsa2`)
  are declarative; `keys/state.json` records the active profile. Once
  set, envelope writes below the profile minimum (v1 X25519 under
  `transition`; anything but v4 ML-KEM-1024 under `cnsa2`) and manifest
  signing below the profile minimum (Ed25519 under `transition`,
  non-ML-DSA-87 under `cnsa2`) fail closed. `crypto migrate-plan`
  enumerates gaps and remediation commands; `crypto migrate --to cnsa2`
  rotates in place while preserving the master key (byte-exact restore).
- TLS key exchange is opt-in hybrid (`X25519MLKEM768` implemented in
  pure Rust over `fips203` + `x25519-dalek`): `serve --tls-kx
  hybrid-preferred|hybrid-required`, `serve.json` `tls_kx`,
  `$LIMNIUM_TLS_KX`, and `ClientTlsOptions.kx_policy` for every HTTP
  network path. `hybrid-required` refuses peers that cannot negotiate
  `X25519MLKEM768` (fail closed, no classical downgrade).
- Dual-signature transition sidecars (`--transition-signing-key`) carry
  two `.limsig` blobs over the same manifest so old Ed25519 and new
  ML-DSA-87 signers/verifiers coexist; at least one blob must be valid
  and signed by a pinned trusted key.
- `crypto inventory` is secret-free: it lists envelope versions,
  recipient algorithms and non-secret references, custody provider,
  signer schemes/fingerprints, signature counts, drop-envelope versions,
  recovery artifacts, and TLS settings without any key material.
- **State** `keys/state.json`: public metadata only (AEAD/key-wrap
  names — `x25519-…`, `mlkem768-x25519-…`, or `mixed-x25519-mlkem768-…`,
  generation, timestamps), plus — when hardware custody is bound
  (#204) — a `custody` block (provider, key reference, hardware and
  ephemeral P-256 public keys, derived X25519 recipient, `bound_ms`,
  `exportable: false`, and the device-bound backend blob: Secure Enclave
  `dataRepresentation` or TPM `TPM2B_PRIVATE`/`TPM2B_PUBLIC` pair).
  **Signers** `keys/signers.json`: pinned signer public keys — legacy
  bare 64-hex for Ed25519, scheme-prefixed `ml-dsa-65:<hex>` /
  `ml-dsa-87:<hex>` for ML-DSA (no secrets).
- **Hardware custody** (`limnium keys bind --to enclave|cng|tpm`,
  `unbind`, `status`, #204): the master key is re-wrapped by the engine
  external-key interface to an X25519 recipient whose scalar is
  `HKDF-SHA256(salt="limnium-hardware-custody-v1", Z)` from a P-256 ECDH
  shared secret with a non-exportable hardware key (macOS Secure
  Enclave via CryptoKit; Windows CNG Microsoft Platform Crypto Provider;
  Linux TPM 2.0 owner-hierarchy ECDH child key via a pure-Rust command
  layer over `/dev/tpmrm0`). Binding removes all software recipients;
  the identity file no longer unwraps. The hardware private key never
  leaves the Secure Enclave/TPM; the derived X25519 scalar exists only in
  process memory during an unwrap. `keys status` reports provider,
  `bound`, and `exportable` (`false` for hardware custody; `true` for
  software identity files). Recovery is unchanged: threshold shares
  reconstruct the master key without the hardware, `key recover` drops
  the old hardware recipient and clears custody, and the operator
  re-binds on the new device.
- **Identity files** (user-held, never in the vault):
  `limnium key generate --out` writes X25519 secret material with
  owner-only permissions (`0600`); `key generate --pq --out` writes a
  hybrid `MLKEM768-X25519` identity (`algorithm: "mlkem768-x25519"`,
  32-byte seed, 1216-byte public key) likewise; `key generate-signing
  --out` writes an Ed25519 PKCS#8 PEM and `--ml-dsa` an
  `ML-DSA-65 PRIVATE KEY` PEM, `--ml-dsa-87` an `ML-DSA-87 PRIVATE KEY`
  PEM; `key generate --cnsa2 --out` writes an ML-KEM-1024 identity
  (`algorithm: "ml-kem-1024"`, 64-byte seed, 1568-byte public key).
  `key unwrap --out` writes the master key
  hex to an owner-only file; without `--out` it prints to the terminal
  (operator hygiene: avoid shell history/pipes to untrusted
  destinations).
- **Permissions**: `<vault>/keys/` is created `0700`; `vault.key`,
  `keys/state.json`, `keys/signers.json`, and identity/signing files
  are written/restricted `0600` on Unix. The engine writes `vault.key`
  with default permissions, so the product tightens it after every
  init/add/rewrap/remove.
- **Rotation**: `limnium rewrap`, `limnium key remove`, and
  `limnium key rotate --pq` rewrite only the tiny envelope files (never
  slab bytes); the master key is preserved so previously sealed drops
  stay readable. `remove` deletes the recipient's envelope and
  increments `generation`; removing the last recipient is refused (the
  vault would become unrecoverable). `key rotate --pq` re-wraps every
  recipient with hybrid `MLKEM768-X25519` envelopes in a version-2
  `vault.key` (the hybrid recipients are given with
  `--recipient <mlkem768-x25519:hex>`; an already-hybrid vault reuses
  its recipients), bumping the generation. `rewrap` preserves the
  envelope version (v1/v2/v3). Mixed-reader vaults use version 3 so an
  X25519 recipient and a hybrid recipient each unwrap the same master
  key; removing the classical recipient collapses to v2 and removing the
  last hybrid recipient collapses to v1. Legacy per-recipient JSON
  envelopes are migrated to `vault.key` and deleted so a removed
  recipient cannot keep unwrapping.

### Failure modes (covered by tests)

- Wrong/non-recipient identity, missing identity for an encrypted vault,
  removed recipient, or identity removed from envelopes → fails closed
  with a clear error; no partial restore/verify.
- Corrupted or truncated `vault.key` (bad magic, checksum mismatch) →
  rejected before unwrap.
- Tampered envelope ciphertext with a recomputed file checksum → HPKE
  AEAD unwrap fails closed. For hybrid v2/v3 records any single-byte
  change in the wrapped key, ML-KEM ciphertext, X25519 ephemeral half,
  or recipient key fails the hybrid AEAD tag or encapsulation-key
  validation.
- Envelope version mismatch/downgrade → an X25519-only identity/reader
  rejects a version-2/3 hybrid `vault.key` with a clean version error;
  unknown envelope versions (`unsupported envelope version N`) and
  relabeled files (v2 bytes marked v1 or vice versa) fail closed. A
  version-4 CNSA 2.0 envelope is rejected by non-ML-KEM-1024 identities
  and old readers; profile `transition`/`cnsa2` rejects weaker writes.
- Unknown/malformed `keys/state.json` version or JSON → rejected, not
  treated as an unencrypted vault.
- Identity file with mismatched public key, wrong secret length, or an
  unknown algorithm (not `x25519` / `mlkem768-x25519`) → rejected on
  load.
- Signing profile mismatch → an ML-DSA signing key without `--ml-dsa` /
  `signing.mldsa = true` (or the profile enabled with an Ed25519 key) is
  rejected by `backup`, the daemon, `schedule`, and `copy`; ML-DSA
  manifests signed by an unpinned or wrong-scheme key are rejected.
- Missing key for sealed data → restore/verify/cat/sync/list fail
  closed rather than returning partial plaintext.
- Hardware custody: tampered/malformed `custody` record, backend
  provider mismatch, missing hardware/shim/TPM device, or an X25519
  recipient mismatch in `vault.key` → fails closed with a clear error;
  the failed bind leaves the vault and its software recipients unchanged.
  Recovery shares restore without the hardware and remove the stale
  device binding; a bound device that loses its TPM state (cleared TPM)
  fails closed and requires recovery.

### External-key custody (#293)

- **Backends.** PKCS#11, KMIP 2.x, AWS KMS (`ECC_NIST_P256` key
  agreement / `DeriveSharedSecret`), Azure Key Vault and Managed HSM,
  GCP KMS, and Vault Transit are modelled by a per-provider API spec
  (`externalkeys::api_spec`) behind the engine's `ExternalKeyHandle` /
  `ExternalKeyRecipient` seam. The backend creates a P-256 key, exports
  only the public point, and answers ECDH; the shared secret derives the
  X25519 recipient scalar exactly like local hardware custody, so KMS
  recipients and software recipients coexist in version-3 `vault.key`
  envelopes. The private key never enters the Limnium process, state
  files, errors, or logs.
- **Mock / live.** The in-process mock KMS (`LIMNIUM_KMS_MOCK_DIR`)
  implements the full operation set for every provider, persists a mock
  server-side store with private key material, and supports failure
  injection (`LIMNIUM_KMS_FAIL`: `unavailable`, `denied`, `timeout`).
  Live deployments configure the provider endpoint and a credential
  **reference** (`env:NAME`, `file:PATH`, `keychain:SERVICE/ACCOUNT`)
  through `LIMNIUM_KMS_CREDENTIAL_REF`; raw secrets are refused and are
  never echoed, logged, or persisted.
- **Bindings and rotation.** `limnium keys bind --to <provider>` wraps
  the master key to the KMS-derived recipient (version-3 record with the
  non-secret key reference); `keys rotate-custody` rotates the backend
  key version, derives a fresh recipient, and rewrites `vault.key`
  (master key unchanged; stale key versions are rejected explicitly);
  `keys unbind --identity <file>` deletes the KMS key and restores a
  software recipient. Mixed software + KMS vaults restore through either
  path; on backend outage the product falls back to a supplied software
  identity unless policy forbids it.
- **Custody policy.** `keys policy set --require-external` requires
  external/hardware custody for unlock and rotation (software identities
  and mixed-vault fallback are refused; unbind is refused until the
  policy is cleared). `--require-external-signing` requires the bound
  external KMS signer; file-based signing keys and unsigned snapshots are
  refused.
- **External signing.** `keys signer bind --to <provider>` creates or
  attaches an ML-DSA-87 key in the KMS and stores only the provider,
  non-secret reference and public key (pinned in `keys/signers.json`).
  Manifests are signed through `ExternalKeyHandle`, producing a
  version-3 `.limsig` sidecar with the key reference; verification uses
  only the pinned public key and works offline with the KMS removed.
- **Recovery.** Threshold recovery shares and recovery kits are
  independent of the KMS: they reconstruct the master key without the
  HSM, and the operator re-binds or unbinds on a replacement host.

### Browser restore portal (`serve --ui`, #214)

- `limnium serve --ui` (or `"ui": true` in `serve.json`) serves an
  embedded, dependency-free single-page app at `/ui` plus a read-only
  JSON API at `/ui/api/*`: snapshots, one-level folder listing, `find`
  search, content-aware versions, bounded text preview (64 KiB; binaries
  and non-UTF-8 refused), single-file download, and on-the-fly stored
  ZIP / USTAR TAR folder downloads (128 MiB / 4096-file caps).
- The static assets and the locale catalog (`/ui/api/i18n`, built from
  the repository's existing locale catalogs) are public and carry no
  vault data; the HTML is served with a strict CSP (`default-src
  'none'`, same-origin script/style/connect only) and the SPA makes no
  external requests (no CDN).
- Every other `/ui/api/*` route sits behind the same bearer/Basic host
  authentication as the rest of `serve`, and honors the existing
  download rate limiter. The portal is read-only: every non-`GET`
  request under `/ui` and `/ui/api` is refused with `405`, no delete,
  write, restore-to-server, or settings endpoint exists, and vault data
  is read through a shared-lock read-only `Vault` handle (the server
  never modifies vault data; its own `serve-stats.json` and
  `serve-audit.jsonl` bookkeeping are the only writes).
- Every download (`/ui/api/file`, `/ui/api/download`) is appended to
  `<vault>/serve-audit.jsonl` (timestamp, host token name, snapshot,
  path, format, file count, byte count); if the audit write fails the
  request fails rather than serving unaudited bytes.
- Threat assumptions: bearer tokens are the same secret class as for
  the repo/WebDAV endpoints (use `--tls-cert`/`--tls-key` or a TLS
  reverse proxy on untrusted networks; tokens are scoped per
  configured host). An attacker with a valid host token can read every
  snapshot in the served vault through the portal — the same access the
  repo endpoints already grant that token.
### Residual risks

- **No key escrow/recovery.** Losing all recipient identities and
  signing keys loses access to sealed data permanently. This is by
  design; keep identity backups offline and separate.
- **Envelope/state rollback.** An attacker with vault write access can
  replace `vault.key` and `keys/state.json` with an older copy. If a
  removed recipient's old envelope is replayed together with the old
  state, that recipient can unwrap again. Storage freshness is not
  authenticated; keep key-state/history copies offline or on immutable
  storage and rotate if a removal matters adversarially.
- **File checksum is integrity, not authentication.** Anyone can
  rewrite `vault.key` with a valid checksum; the result is a denial of
  service, not key disclosure (AEAD protects the wrapped key).
- **Same master key for all sealed drops** — per-slab/subkey rotation
  is future engine work; rewrap is envelope-only today.
- **Post-quantum posture is opt-in.** Default vaults use v1 X25519 key
  wrap and Ed25519 manifest signatures, both of which a future quantum
  adversary could break (harvest-now-decrypt-later confidentiality and
  signature forgery once a cryptographically relevant quantum computer
  exists). Hybrid `MLKEM768-X25519` envelopes protect new key wraps once
  the operator runs `limnium key rotate --pq` (the master key is
  re-wrapped, not changed, so data confidentiality relies on the new
  hybrid envelope); the opt-in ML-DSA-65 manifest profile protects new
  snapshots. Until the owner enables both, the default remains
  classical. A mixed v3 vault keeps an X25519 record for each classical
  recipient until that recipient is rotated/removed.
- **Unencrypted metadata** (engine `vault.idx`/`vault.wal`, operational
  config; see §2) and **process memory**: secrets are held in normal
  process memory (no mlock/zeroize guarantee). The metadata key is
  derived from the master key in memory on unlock and never written to
  disk; `keys/state.json` stores only the public `metadata_sealed`
  flag.
- **Witness availability and first-use pinning.** An unreachable
  witness blocks `anchor verify --witness` (it fails closed); a
  malicious witness can refuse submissions or show split views across
  clients — verify reports any inconsistency with signed receipts, and
  pinning `--witness-key` keeps the witness identity fixed. A receipt
  is only as strong as the witness's key custody; compromise of
  `witness.key` allows rewriting that witness's history (use a second
  witness or rotate the key).

## 4. Daemon IPC authentication and ACLs

### Transport and access control

- `limniumd` listens on `<vault>/limniumd.sock` (Unix domain socket,
  macOS/Linux) or `\\.\pipe\limnium-<fnv1a64>` (Windows named pipe
  derived from the canonicalized, lowercased vault path). No network
  listener.
- There is **no application-level authentication or per-command
  authorization**. Every same-UID client that can connect is trusted
  with the full command set (backup, restore, schedule changes,
  shutdown, verify, consolidate). This mirrors the local-user trust
  model of a personal backup agent; it assumes the vault owner's OS
  account is the security boundary.
- On Unix, the socket is created **owner-only (`0600`)** immediately
  after bind, independent of the process umask; failure to restrict it
  aborts daemon startup. On Windows the named pipe uses the default
  security descriptor, which restricts connections to the creating
  user's session.
- The vault directory should be private to the user (`0700`, e.g.
  under `~/.limnium`). If the directory is group/world-traversable or
  shared with other users, permissions on the socket and vault files
  are the only barrier; do not share a vault directory between OS
  users.
- Requests are single JSON-line messages over one connection; unknown
  commands and malformed JSON return an error reply rather than
  panicking or executing partial work.

### Threats and mitigations

- **Other local users (A1)** cannot connect to a `0600` socket inside a
  user-owned directory, and cannot read key/identity files (`0600`).
  There is a small window between `bind` and `chmod 0600` where a
  racing local user could attempt to connect; mitigate by keeping the
  vault directory `0700` (which denies access before the socket mode is
  applied).
- **Same-UID malware (A2)** is inside the trust boundary by design: it
  can issue any IPC command and read the vault/identity files. No
  product mechanism claims to defend against a compromised user
  account.
- **Peer-credential verification** (`SO_PEERCRED` / `getpeereid`) is
  not performed; filesystem ACLs enforce the boundary. This is a
  candidate hardening if the daemon is ever run in a shared directory
  model.
- **Damage is bounded by validation**: request handlers use the same
  vault APIs as the CLI; snapshot/restore paths are validated;
  concurrent writers are serialized by the vault lock.

## 5. `serve` and agent bearer tokens

### Protocol and authentication

- `limnium serve` is a std-only HTTP/1.1 server (default bind
  `127.0.0.1:7878`). Plain HTTP is the default; setting both
  `--tls-cert` and `--tls-key` (or `serve.json` `tls_cert`/`tls_key`)
  enables in-process TLS (rustls 0.23 with the pure-Rust RustCrypto
  provider) on every route, validating the PEM chain and
  `PKCS#8`/`PKCS#1`/`SEC1` private key (including key/cert match) at
  startup and advertising `ALPN` `http/1.1`. Setting `--tls-client-ca`
  (or `serve.json` `tls_client_ca`) adds optional client-certificate
  authentication (mTLS) via rustls's `WebPkiClientVerifier` with the
  PEM CA certificates as trust anchors; with a client CA configured, a
  valid client certificate is required at the TLS handshake.
  `--tls-require-client-cert`/`require_client_cert` states the
  requirement explicitly (implied by the CA; rejected without one). A
  TLS reverse proxy (ACME/Let's Encrypt, Tailscale, or the platform web
  server) may still be used instead or in front. Clients (`limnium
  agent` / remote restore / target probe) accept both `http://` and
  `https://` endpoints and verify the certificate in-process against
  the OS native trust store (`rustls-native-certs`, hostname/IP
  checked, no skip-verify switch). `--tls-ca <pem>` adds
  private/enterprise CA trust anchors (validated; added to the OS store,
  not replacing it), and `--tls-client-cert`/`--tls-client-key` present
  an mTLS client certificate on `limnium agent`, `limnium restore
  --from <url>`, and `limnium target add --serve-url <url>` (validated
  pair; target pairing stores paths only — never key contents — and
  reuses them for `target test` and daemon scheduled pushes). Library
  callers use `ClientTlsOptions` with `HttpClient::new_with_tls` (or
  `with_client_auth` + `with_ca_file`). Tokens and vault bytes travel
  in cleartext on the wire when plain `http://` is used; use `https://`
  (in-process or proxy), Tailscale, or a private network.
- **TLS configuration and limits.** Certificate/key paths are
  operator-supplied files and are required together; missing,
  malformed, encrypted, mismatched files, and invalid/missing client
  CA files fail startup before the socket binds with errors naming
  files and reasons only (never key material). Keep
  the private key file owner-only (`0600`); certificate files are
  public. Certificate/key and client-CA files are re-checked on each
  accepted connection by size and mtime; a valid change is loaded and
  swapped in for new connections without restart, while an invalid
  update keeps the previous configuration active, logs a warning, and
  is recorded in `tls_info` (`reload_failures` / `last_reload_error`).
  There is no `SIGHUP` handler, no background watcher, and no OCSP/CRL
  checking. mTLS (when configured) is an additional gate: bearer tokens
  remain required on every protected route and `/health` stays
  unauthenticated behind the handshake. TLS connections share the same
  120 s read/write timeouts, header/body caps, and `Connection: close`
  behavior as plain HTTP; a plain HTTP request sent to a TLS port fails
  the handshake and gets no HTTP response.
- **Bearer tokens** are configured per client host in
  `<vault>/serve.json` (`hosts` map: name → `{token, quota_bytes}`) or
  via `limnium serve --token name=token[:quota]` (repeatable). Every
  route except `GET /health` requires `Authorization: Bearer <token>`
  and returns `401 Unauthorized` with
  `WWW-Authenticate: Bearer realm="limnium"` otherwise.
- **Token handling.** Scheme match is case-insensitive; tokens are
  compared exactly (no prefix matching), each configured token is
  compared in constant time with no early host exit, empty tokens
  never authenticate, and 401 bodies do not echo the credential.
  Query-string tokens are not accepted.
- **Authorization scope.** A token identifies a host, which has a
  byte quota (`quota_bytes`, enforced on upload with `403`). There is
  no per-host read/write namespace or per-snapshot ACL: any valid host
  token can read the served vault's catalog/index/locate data, fetch
  slabs by name, upload content-addressed objects within quota, and
  push manifests. Serve is intended for a vault owner's trusted
  devices, not multi-tenant hosting.
- **Append-only and CAS.** `DELETE` is refused with `405`; no client
  route removes data. `PUT` of a slab/manifest is content-addressed
  append-only: identical bytes return `200`, different bytes for an
  existing name return `409`. Names are restricted to a safe character
  set and reserved vault/config names (`serve.json`, `vault.idx`,
  `catalog.json`, `serve.*`, `vault.*`, …) are refused; path traversal
  is rejected. `serve.json` is written `0600` on Unix because it
  carries tokens.
- **Agent / remote restore clients** send the bearer token from
  `--token`; it is kept in memory and not written into the vault.
  Command-line tokens can appear in process listings/shell history on
  some systems; prefer a `0600` `serve.json` passed with `--config`.
- **Health probe** `GET /health` is unauthenticated and reveals only
  that the service is `limnium-serve`.
- **Request limits**: bounded header line size (64 KiB), body cap
  (1 GiB), connection read/write timeout (120 s), bounded chunked
  decoder; each connection is `Connection: close`. No rate limiting or
  DoS protection is built in.

### Residual risks

- Token compromise grants full vault read/write-within-quota access
  via the served endpoint, including reading all stored snapshots.
  Use high-entropy per-host tokens, rotate them, and scope network
  exposure (loopback/private network, in-process TLS, or a TLS proxy
  with access controls).
- Plain `http://` has no transport confidentiality, so a network
  attacker (A3) can steal tokens and read/modify traffic. Use
  in-process HTTPS (`--tls-cert`/`--tls-key`), a trusted TLS reverse
  proxy (`https://` is verified by clients), Tailscale, or loopback.
  In TLS mode certificate/key/client-CA rotation is automatic on file
  change (size+mtime checked per new connection) and mTLS is available
  with `--tls-client-ca`, but there is no OCSP stapling/CRL checking,
  no automatic ACME client, and no verified-client-certificate identity
  binding beyond the handshake (the bearer token remains required).
- The HTTP server is a small custom std implementation; fuzzing and
  external review are planned before 1.0. Do not expose it directly to
  the public internet without TLS (in-process or reverse proxy) and
  access controls in front.
- `serve-stats.json` and upload names leak host activity metadata.
- **Sealed-metadata vaults over `serve` (#253).** A sealed vault requires
  the server's recipient identity (`serve.json` `identity` or
  `--identity`); `serve` refuses to start without it rather than
  exposing plaintext or returning undecryptable manifests. With the key
  configured, `GET /manifests/<name>` returns plaintext to authenticated
  clients and `PUT /manifests/<name>` stores the sealed envelope
  (plaintext wire bytes are sealed on disk; already-sealed envelopes
  that open under the vault key are accepted), and `catalog.json` is
  sealed on disk. Remote clients therefore still receive plaintext
  manifest bytes over the wire — use TLS/loopback; the bearer token is
  unchanged. An unsealed server rejects sealed manifest envelopes. The
  agent staging vault must stay unsealed (it pushes plaintext manifests
  that the sealed serve endpoint seals).
- **OTLP export (#202)** is off by default and sends nothing unless
  `daemon.json` configures `otlp`. When enabled it pushes counts,
  bytes, seconds, and fixed-label enums (never paths, hostnames, or
  secrets) to the configured collector; endpoint and header values may
  be `env:NAME` references so bearer tokens stay out of config, header
  values are never logged, control characters are rejected, and TLS
  (`https://` collectors) is verified against the OS trust store. The
  collector is a configured trust destination — treat its endpoint and
  credentials as you would the monitoring system itself.

## 6. Provider credentials and remote endpoints

- **Current state**: `providers.json` endpoints are local-directory
  roots (`LocalDir`), read-only HTTP(S) range base URLs (`Http`),
  S3-compatible buckets (`S3`, SigV4 — #89), `WebDAV` collections
  (`WebDav`, Basic auth — #105), SFTP (`#105`), SMB2/3 shares (`Smb`,
  named-account NTLM — wave 19), or OAuth consumer storages.
  Credentials — S3/WebDAV keys, OAuth client secrets, SFTP
  passwords/keys/passphrases, SMB passwords, AI API keys, serve bearer
  tokens, and alert webhook URLs — are stored **only as credential
  references**:
  `env:VAR`, `file:PATH`, or `keychain:SERVICE/ACCOUNT` (and/or a
  credentials-file path) — never as secret values; resolved credentials
  have redacted `Debug` output and error messages name references,
  variables, or paths only. The OS keychain backend is
  `LimniumKeychain.dylib` (`Security.framework` `SecItemCopyMatching` /
  `SecItemAdd` / `SecItemUpdate` / `SecItemDelete`, generic passwords)
  on macOS, the freedesktop.org Secret Service
  (`org.freedesktop.secrets` over the session D-Bus, pure-Rust `zbus`)
  on Linux, and Windows Credential Manager generic credentials
  (`CredReadW`/`CredWriteW`/`CredDeleteW`) on Windows; unsupported
  platforms and unavailable/locked keychains return an explicit error
  with no plaintext fallback. S3, `WebDAV`, and read-only HTTP-range
  provider clients accept both `http://` and `https://`; HTTPS runs
  in-process over rustls 0.23 with the pure-Rust RustCrypto provider
  and the OS native trust store (`rustls-native-certs`), verifying the
  endpoint host via SNI/hostname (or IP SAN) checks. There is no
  skip-verify switch. Read-only HTTP-range provider endpoints accept
  optional serde-defaulted `ca_file` (extra private/enterprise CA trust
  anchors), `client_cert`, and `client_key` (mTLS; both or neither)
  path fields in `providers.json` — validated (readable PEM, key/cert
  match) before use, with errors naming files and reasons only and
  paths (never key contents) stored; plain `http://` remains accepted
  and rejects TLS options.
- **Handling**: prefer `https://` endpoints (verified in-process) or
  terminate TLS and any additional provider auth in front of the
  endpoint (private network/VPN/Tailscale, reverse proxy, or
  object-store gateway), or rely on the reference-based env/file/
  keychain credentials for S3/WebDAV/SFTP/SMB/OAuth. Never embed
  credentials in URLs or `providers.json` — the file is plaintext vault
  metadata.
  Limit env files and the credentials file to the API user (vault
  metadata never contains the values). Keychain entries are stored with
  the OS user's keychain protection (macOS `AfterFirstUnlockThisDeviceOnly`,
  not iCloud-synced; Linux Secret Service default collection attributes
  `service`/`account`; Windows `CRED_PERSIST_LOCAL_MACHINE` target
  `limnium:SERVICE/ACCOUNT`). `limnium secret set` reads the value from
  STDIN only (no terminal prompt, no echo, never logged); macOS may
  prompt once for access to items created by another tool.
- **Remote restore / agent**: the only Limnium-managed credential is
  the `serve` bearer token (§5); it is not persisted in the vault and
  not logged. The product HTTP client (`serve` clients / agent / remote
  restore) and the S3/WebDAV/HTTP-range provider transports implement
  TLS in-process for `https://` endpoints. SMB does not use TLS: it
  rides SMB2/3 over TCP with request signing verified by the `smb2`
  client on named-account sessions (unsigned guest sessions are refused
  by default via `require_signing`), and `require_encryption` refuses a
  session without SMB3 encryption. The engine's tiered `http:`
  locator (`limnifs_core::http_locator`) still speaks plain HTTP;
  terminate TLS in a proxy, Tailscale, or a private network for that
  locator.
- **Threats**: `providers.json` is operator-controlled and plaintext;
  an attacker with vault write access can repoint a provider at a
  malicious server. Content addressing, BLAKE3 drop verification, AEAD
  tags, and manifest signatures prevent forged content from being
  accepted (the malicious endpoint can only cause denial of service or
  expose plaintext metadata it already had access to). Provider-side
  credentials should be least-privilege and never allow deleting
  Object Lock-protected history.
- **Keychain backend threats**: the OS keychain protects entries at rest
  and gates access per user/application; a same-UID process can read
  entries it is allowed to access (same trust boundary as the env/file
  references). The macOS shim is loaded from `Contents/Frameworks` via
  `dlopen` with an ABI-version check and has no link-time dependency;
  the Linux backend speaks the session-bus Secret Service `plain`
  algorithm over the local same-user D-Bus socket (no network exposure);
  Windows uses the user's credential store. No keychain backend falls
  back to plaintext on failure.
- **Future requirement**: any future credential storage must use the OS
  keychain or environment/file references (never vault metadata,
  manifests, or logs), with least privilege and rotation; document it
  here before shipping. (Provider/OAuth/SFTP/SMB/AI/webhook credential
  references follow this rule: env/file/keychain references only,
  redacted `Debug`/errors.)

## 7. Supply chain, SBOM, and release integrity

### Current controls

- `Cargo.lock` pins the full dependency graph; the engine crates are
  consumed from crates.io at a pinned version (`limnifs-* = 0.4.13`) and
  are never modified in this repository.
- `cargo-deny` enforces the license boundary (permissive licenses only;
  no GPL anywhere in the tree, with a small documented exception list
  for the pinned GPUI dependency tree) and denies unknown registries
  and git sources (`deny.toml`).
- CI (`.github/workflows/cli.yml`) gates every PR on `cargo fmt`,
  clippy with `--all-targets --all-features -- -D warnings`, tests on
  macOS/Linux/Windows with all features, MSRV 1.91, and the license
  scan. `unsafe_code = deny` at the workspace level; the few platform
  FFI blocks carry audited allowances and SAFETY comments.
- The engine is format-only and air-gapped; product paths invoke no
  subprocesses; deterministic output honors `SOURCE_DATE_EPOCH` in
  image-producing code.
- The owner-gated release workflow (`.github/workflows/release.yml`)
  implements the mechanical release gates below: a `resolve` job
  validates the version and existing `vX.Y.Z` tag, a `deny` job runs
  `cargo-deny` on the release commit, packaging builds use Rust pinned
  to 1.100.1 and `Cargo.lock` (`--locked`) honoring `SOURCE_DATE_EPOCH`,
  the CycloneDX SBOM (`syft`) is attached to the release and checksummed
  in `SHA256SUMS`, and every packaging job attests Sigstore
  build-provenance (`actions/attest-build-provenance`) before attaching
  artifacts (macOS is Developer ID signed and notarized; verification
  instructions live in `docs/release.md`). Every workflow action is
  pinned to a commit SHA, and workflows declare minimal `permissions`
  (`contents: read` by default; write scopes only in the release
  packaging jobs).
- `.github/workflows/assurance.yml` gates every PR on the machine-checkable
  assurance controls: `scripts/assurance-checks.py` (RFC 9116
  `security.txt`, audit pack presence/honesty, SHA-pinned Actions,
  permissions, secret scan), deterministic SBOM generation + validation
  (`scripts/sbom.py` / `scripts/validate-sbom.py`), RustSec triage
  (`scripts/rustsec-triage.py --cargo-deny`), dependency review,
  zizmor/actionlint workflow lint, and a non-publishing OpenSSF
  Scorecard run on main. The supply-chain overview is
  [`supply-chain.md`](supply-chain.md).

### Release-pipeline gates before 1.0

The mechanical gates below are now implemented by the release workflow;
remaining before 1.0: signed release tags (owner-side), platform
signing for Linux/Windows, reproducible-build verification recorded per
release, and the independent review (§11).

1. **SBOM**: generate and publish a CycloneDX SBOM for the workspace
   crates, binaries, and the resolved dependency graph (including the
   `limnifs-*` versions), attached to each release and checksummed.
2. **Signed releases**: sign release artifacts with verifiable
   provenance (e.g. Sigstore keyless OIDC attestations or platform
   code signing), and sign release tags; publish checksums and
   verification instructions. Consumers must be able to verify that
   the binary matches the tagged source and SBOM.
3. **Reproducible builds**: build from a clean tagged tree with the
   pinned toolchain and `Cargo.lock`, honor `SOURCE_DATE_EPOCH`, and
   verify artifact hashes across independent builds where feasible.
4. **Advisory + license scan on release**: run `cargo-deny` (RUSTSEC
   advisory check + license scan) on the release commit, re-deriving
   any ignored advisory list (currently limited to the pinned GPUI
   tree) rather than extending it.
5. **Least-privilege CI**: minimal `permissions` in workflows, pinned
   action versions, no long-lived publish credentials in PR-triggered
   contexts.

Threats covered: typosquat/hijacked dependencies, compromised
maintainer publish tokens, tampered release binaries, and compromised
CI runners.

## 8. Backup tampering, ransomware, and Object Lock

### Built-in defenses

- **Append-only history**: snapshot manifests are thin immutable
  files; prune only removes snapshots/slabs that the configured
  retention/refcount policy marks unreferenced (with a dry-run plan and
  legal holds).
- **Content addressing + verification**: slab names carry content
  hashes; drop payloads are BLAKE3-verified on read; `verify` and
  `scrub` detect corruption; parity/EC repair can reconstruct damaged
  slabs.
- **Manifest signing**: Ed25519 (default) or opt-in ML-DSA-65 (FIPS
  204) signatures over the manifest bytes with scheme-pinned signer keys
  detect tampering or substitution of snapshots when signing is
  configured.
- **`serve` is append-only**: no `DELETE` route, `PUT` refuses
  overwriting different bytes with `409`, and clients only hold their
  own bearer token. Maintenance/prune is a server-side filesystem
  action, never a client protocol action.
- **Object Lock policy model** (`limnium` redundancy, #21): the
  redundancy configuration records provider Object Lock capability and
  `object_lock { mode: none | governance | compliance, retention_days }`;
  snapshot manifests on providers flagged `object_lock` are required to
  be uploaded with the provider's bucket Object Lock (S3/B2 Object
  Lock), which prevents deletion/rewrite of history even by
  compromised credentials within the retention window. The flag is
  policy metadata consumed by the provider/upload layer; the operator
  (and upload tooling) must actually apply Object Lock and retention on
  the bucket, and use credentials that cannot bypass it.
- **Append-only serve endpoint** on a separate always-on machine gives
  a second failure domain the ransomware-struck laptop cannot reach.

### Threats and residual risks

- **Local vault is mutable by an attacker/ransomware with the user's
  write access (A5).** Encryption does not stop deletion/encryption of
  slabs or manifests; an attacker can also delete `catalog.json`,
  corrupt `vault.key` (denial of service), or replace config files.
  Mitigations: offsite/immutable replicas, `serve` on another host,
  multi-provider redundancy, Object Lock buckets, separate credentials
  (the backup client must not hold delete/overwrite permissions on
  Object Lock-protected buckets), and periodic offline copies.
- **Rollback**: an attacker with write access can restore an older
  catalog/vault state or replay old manifests. Signed manifests prevent
  content forgery but do not prove freshness. The signed catalog anchor
  (`catalog.anchor.json`, refreshed by every signed snapshot and by
  `limnium anchor sign`) records the signed catalog digest, snapshot
  count, and highest sequence, and `limnium anchor verify` reports
  `rollback`/`modified` when the live catalog is behind or diverges;
  rolling back the catalog and the local anchor together is detected
  against an anchor copy kept offsite (`limnium anchor verify --file`).
  Object Lock + versioned storage and offsite anchor copies remain the
  freshness anchors for the vault state itself.
- **Object Lock is policy + provider-side, not enforced by Limnium's
  local filesystem.** There is no local WORM/immutable file mode;
  `prune` is a legitimate owner action. The upload integration must
  pass provider retention headers and the operator must verify bucket
  configuration.
- **Malicious snapshot content (A6)** cannot escape the restore root
  (path validation) and cannot forge hashes/AEAD tags; it can still
  cause resource exhaustion or lossy metadata application unless
  `--fidelity strict` is used. Treat snapshots from untrusted sources
  with scrutiny.

### Hydration cache (#256)

- **Owner-only**: `<vault>/hydration/` is created with 0700 permissions
  and every index/range file with 0600 on Unix (tightened again on open).
- **Sealed on encrypted vaults**: `unlock_with_identity` installs an
  AEAD subkey derived from the master key (HMAC-SHA256 domain
  separation); cached ranges are written as `LHSC` envelopes with a
  fresh 24-byte nonce and AAD binding `(slab id, offset, len)`. A
  tampered, truncated, or legacy plaintext entry under a sealed cache
  is dropped and treated as a miss — never served as data. A locked
  handle does not serve sealed bytes.
- **Purge and wipe**: `limnium cache purge` (and `clear()`) deletes
  every indexed range, orphan `.cache`/temp files, and resets the index;
  `set_wipe_on_close` purges on handle drop for ephemeral read-only
  handlers. Unencrypted vaults still store ranges unsealed (0600).
- **Residual risk**: the cache is a cache — tampering can force a
  re-fetch but cannot forge slab bytes, because the paged slab reader
  verifies frame hashes before use.

### Air-gap export (A4, A5)

- **Marked volume only**: exports require the random id marker
  `limnium-export-id` on the volume; the mount path alone never
  identifies a disk, so a wrong or remounted path fails closed.
- **Credentials stay on the host**: `daemon.json`, `providers.json`,
  `serve.json`, `targets.json`, `ai.json`, `hydration/`, and private key
  material (`keys/` except the public `keys/signers.json`, `*.pem`,
  `*.key`) are never copied; every skipped path is recorded.
- **Verify before publish**: a set is written to `.partial/`,
  SHA-256-verified, restore-verified (sample or full), and only then
  renamed; a failure removes the partial set and leaves prior sets
  intact.
- **Rotation is bounded**: only complete `Limnium-Export-*` sets
  (`export.json` present) are ever deleted.
- **Residual risk**: SHA-256 sums detect corruption and naive tampering
  but are not a signature; an attacker with the disk can replace a set
  wholesale unless snapshots are signed and the catalog anchor plus an
  offsite anchor copy are checked. An unencrypted vault's export is
  unsealed at rest and says so in its README.

### 8.1 Sensitive-data classification (DSPM, #299)

`limnium classify` is an opt-in, on-device classification and DLP layer.
It does not change the vault format, encryption, or snapshot trust
boundaries; it adds a local derived inventory and policy enforcement.

- **Assets**: the classification inventory (paths, categories, counts,
  keyed fingerprints) and classification policy decisions. Matched
  secret values are processed in memory only and are never persisted.
- **No secret leakage**: detectors run locally (pure Rust, no network,
  no subprocess, no telemetry). Redaction replaces every matched span
  with `[REDACTED:<rule>]`; reports/inventory/alerts only carry counts,
  metadata, and `[REDACTED:…]` markers. Tests scan every vault file and
  every stdout/stderr/JSON byte for the fixture secrets.
- **Encryption at rest**: the inventory (`classification/index.lmc`)
  is an XChaCha20-Poly1305 JSON envelope with AAD
  `limnium/classification/index/v1`. The key is a random 32-byte
  device-local file (`classification/key`, `0600`). A missing/wrong
  key or tampered envelope fails closed (`unreadable`). Because the key
  lives beside the index on the same host, an attacker with full
  read access to the vault directory can read the redacted inventory
  (paths/categories/counts); they still cannot derive matched values
  from it (only HMAC fingerprints). On encrypted/sealed vaults the
  surrounding vault data keeps its existing protections.
- **Fingerprints** are HMAC-SHA256 keyed by the classification key
  over category, rule, and sorted unique values, so a stolen index
  cannot be dictionary-attacked offline.
- **Resource bounds**: per-file `--max-file-bytes` (default 4 MiB) and
  total `--budget` (default 128 MiB) bound reads; binary/NUL payloads
  are skipped; symlinks are never followed during live scans.
- **Policy enforcement** (`policy.json` `classification`): search
  snippets redacted or classified hits blocked; portal/share downloads
  (`/ui/api/*`) redacted or `403`; raw air-gap exports refused when
  matching findings exist (cannot be redacted safely); MCP/agent reads
  redacted or refused. Blocks raise `data_exfiltration` alerts;
  sensitive data in `unexpected_paths` raises `sensitive_data` alerts.
  Alerts and errors never contain matched values.
- **Residual risks**: a user who can write `policy.json` or
  `classification/` can weaken DLP (same trust boundary as other vault
  config); the inventory is a point-in-time derived cache and is
  `stale` after new snapshots until re-scanned; entropy heuristics and
  custom regexes can have false positives/negatives (mitigated by
  confidence values, Luhn/mod-97/format checks, and explicit fixtures).

### 8.2 Governed agentic operations and MCP governance (#296)

AI agents are treated as an insider-risk surface. The governance layer
adds scoped MCP tokens, approvals, a hash-chained audit trail, local
agent inventory, checkpoints, and byte-exact rollback.

- **MCP auth and scopes**: bearer secrets are 256-bit random `lmt_…`
  values; only SHA-256 hashes are stored (`<vault>/mcp-tokens.json`,
  0600). Authentication compares all records in constant time. Scopes
  restrict capability (read/write/destructive), tool allowlist,
  snapshot ids, snapshot-relative path prefix, and workspace roots;
  `tools/list` only advertises allowed tools and every `tools/call`
  re-checks scope. With tokens configured and no/invalid token the
  server denies all tool calls; with no tokens configured and no token
  the server is the backward-compatible read-only `local` principal.
  HTTP `/mcp` always requires a bearer token (401 otherwise).
- **Transport**: stdio is the default. HTTP is plain `POST /mcp`;
  non-loopback binds are refused unless `--allow-remote` is passed, and
  documents that plain HTTP has no transport encryption (use a loopback
  tunnel or reverse proxy with TLS for anything else). `GET /health`
  exposes only server name/version.
- **Approvals**: destructive tools (`restore`, `rollback`) are dry-run
  by default and return a single-use, time-bounded approval id bound to
  `(principal, tool, canonical argument digest[, plan_id])`
  (`<vault>/mcp-approvals.json`, 0600). Replay, wrong principal/tool/
  arguments/plan, expiry, and a workspace that changed after the dry
  run are rejected. Approvals are consumed before policy checks so a
  refused call cannot be replayed.
- **Policy and legal holds**: destructive targets inside the vault
  directory, snapshot sources under a legal hold, `agents.block_destructive`,
  `agents.blocked_paths`, and destinations outside `agents.allowed_workspaces`
  are refused (`VaultError::PolicyRefused`). `restore` auto-checkpoints
  the destination first (default) so the destination can be reverted.
- **Agent Rewind byte-exactness**: checkpoints copy workspace bytes to
  `<vault>/agents/checkpoints/<id>/` with SHA-256/mode/mtime manifests
  and a tree digest. Rewind validates `--confirm <plan_id>` against the
  live workspace digest, creates a vault-backed undo checkpoint of the
  pre-rollback state first, removes added entries, restores
  deleted/modified bytes/modes, and verifies the resulting tree digest.
  Symlinks are never followed during scans; a workspace inside the
  vault is refused.
- **Audit trail**: every MCP tool call, HTTP auth, and agent
  guard/rewind appends a SHA-256 hash-chained JSON record
  (`<vault>/agent-audit.jsonl`, `prev_hash` from 64 zeroes, canonical
  JSON hashed with the previous hash). Records carry digests, counts,
  and sanitized details only — never argument values, file contents,
  tokens, or secrets. Appends are file-locked and fsynced;
  `verify_audit`/`--verify` reports tampering or sequence/prev-hash
  breaks.
- **Inventory**: discovery reads known agent config/prompt/permission
  files under explicit roots (default `$HOME`) without following
  symlinks, bounded in depth/file count/size. It records environment
  variable **names** only, never values; prompts are summarized into
  capability flags (shell/write/network), not copied.
- **Classification over MCP**: `classification.mcp` redacts or blocks
  sensitive content in `read_text`/`search`; blocks raise
  `data_exfiltration` alerts. Alerts/audit never contain matched values.
- **Residual risks**: a user who can write `mcp-tokens.json`,
  `policy.json`, or the audit file can weaken or forge governance (same
  vault-directory trust boundary as other config); checkpoint copies
  are unencrypted when the vault itself is unencrypted (run on an
  encrypted volume/vault for at-rest confidentiality); local tokens are
  bearer secrets and must be stored like passwords; the approval TTL
  allows a captured approval id to be used once within its TTL if the
  arguments still match; classification heuristics can miss values
  (defense in depth alongside token scopes).

## 9. Hardening defaults and operating recommendations

- **Air-gapped by default.** No network calls during snapshot,
  restore, verify, prune, or offline CLI use; the engine is format-only.
  Network features (`serve`, `agent` / remote restore, HTTP provider
  endpoints) are opt-in and explicit.
- **Loopback by default.** `serve` binds `127.0.0.1:7878` unless
  overridden; `limniumd` uses a local socket/pipe only. Bind `serve` to
  loopback or a private interface, never a public one without TLS
  (in-process `--tls-cert`/`--tls-key`, optionally with
  `--tls-client-ca` mTLS) and access controls.
- **Filesystem permissions.**
  - vault directory: `0700` owned by the running user (e.g.
    `~/.limnium`);
  - `vault.key`, `keys/state.json`, `keys/signers.json`, identity and
    signing key files, `serve.json`, and the `serve` TLS private key
    file: `0600` (enforced by the product on Unix for new writes; the
    TLS key is operator-managed); `keys/` directory: `0700`;
  - daemon socket: `0600` (enforced after bind regardless of umask);
  - never share a vault directory across OS users; run `limniumd` as
    the logged-in user, never as root.
- **Secrets hygiene.** Keep recipient/signing identities and their
  backups offline and outside the vault; rotate identities if a vault
  is exposed; use high-entropy `serve` tokens and rotate them; prefer
  `serve.json` (`0600`) over `--token` command-line values; avoid
  printing key material to shell history.
- **Integrity workflow.** Enable manifest signing
  (`--signing-key`), run `limnium verify` / scrub periodically, test
  restores, use `--fidelity strict` when metadata must be exact, and
  keep an offsite/immutable copy (append-only `serve`, or Object Lock
  enabled buckets with retention).
- **No external telemetry, no subprocesses in default product paths, audited
  `unsafe` only.** The daemon's `telemetry` lines are local stdout
  events; nothing is sent off-host. `unsafe_code` is denied
  workspace-wide with targeted, SAFETY-commented platform FFI blocks.
  The opt-in privileged scan helper below, the documented platform
  helpers (power/throttle queries, Linux snapshot session helpers, user
  command hooks) are the only documented subprocess paths.

### Opt-in privileged scan helper (#160)

Scanning protected folders (`~/Library`, `/System`, other users' homes)
normally reports permission-denied errors and a `privilege_hint`; it never
escalates implicitly. The only elevated path is an explicit user action:

- **macOS app:** **Scan as administrator…** appears only for a live scan
  report with permission-denied evidence when the audited Objective-C shim
  `packaging/macos/privilege/LimniumPrivilege.m`
  (`Contents/Frameworks/LimniumPrivilege.dylib`, `dlopen()`ed by
  `limnium-app/src/privilege.rs`) is available. The shim requests
  `kAuthorizationRightExecute` through Authorization Services (the standard
  macOS administrator dialog) and launches only the bundled
  `Contents/Helpers/limnium space scan --json-out <temp> … -- <path>` with
  an explicit argv vector — no shell, no user-controlled executable. The
  scan stays read-only (no vault or live-file mutation); the temp report
  directory is user-only (`0700`), parsed, and removed; the app marks the
  report with `space_scan_elevated` plus an **ELEVATED SCAN — read-only**
  badge. Dismissing the prompt or an unavailable shim shows a toast and
  keeps the previous results.
- **Credential hygiene:** the shim never logs or persists credentials; every
  call creates a fresh `AuthorizationRef` and frees it with
  `kAuthorizationFlagDestroyRights` so no rights survive the call. Error and
  helper-output buffers are bounded in memory and never written to disk.
- **Non-macOS:** documented manual flow only — `sudo limnium space scan
  <path>` on Linux and an Administrator terminal on Windows; there is no
  in-app elevation.
- **Residual risk:** `AuthorizationExecuteWithPrivileges` is deprecated
  since macOS 10.7 (still functional on macOS 14) and is isolated behind the
  shim so a future `SMJobBless`/launchd privileged-helper migration touches
  only the shim and `privilege.rs`; the elevated helper runs the bundled CLI
  with full root rights (the app only builds read-only scan arguments), and
  the admin-dialog path itself needs a manual GUI check beyond compile/
  `dlopen` probes. `--json-out` and the UI eligibility/marking helpers are
  unit-tested.

### Linux snapshot sessions (#195)

Crash-consistent capture on Linux snapshots the source filesystem before
reading it. The snapshot is a local consistency aid, not a trust
boundary—the vault stays the durable copy.

- **btrfs** (`--linux-snapshot btrfs` or `sources.<n>.linux.snapshot`):
  a read-only subvolume snapshot through the `BTRFS_IOC_SNAP_CREATE`
  ioctl in the source's parent directory (audited `unsafe`, SAFETY-
  commented, Linux-only). Requires the source to be a btrfs subvolume
  and root / `CAP_SYS_ADMIN`; the helper runs as whichever user runs
  `limniumd` / `limnium backup` (never elevates). The snapshot is
  destroyed through `BTRFS_IOC_SNAP_DESTROY` at session end; a crash
  leaves a `.limnium-session-<pid>-<ms>` subvolume that the operator can
  list and delete.
- **zfs / lvm helpers** (`zfs:<cmd>`, `lvm:<cmd>`): the operator names
  the helper executable in the policy. `zfs` runs `list`, `snapshot`,
  `destroy` with fixed argument shapes; `lvm` runs `<cmd> snapshot
  <source> <name>` (stdout is the read-only snapshot path) and `<cmd>
  release <path>`. Helper binaries are **trusted configuration** — the
  policy string is operator-controlled, never remote input, and the
  daemon runs with the operator's privileges. A malicious helper is
  equivalent to code execution as the daemon user (same boundary as
  command hooks, #196).
- **Fail-closed on explicit policy.** An explicitly requested provider
  that cannot create a snapshot fails the backup with a clear error
  rather than silently reading torn live data. `auto` (the Linux
  default) probes the filesystem type and falls back to live reads with
  the reason recorded. Policy strings are validated at schedule/policy
  load time.
- **Audit trail.** The session outcome (`provider`, `status`, `detail`)
  is stored in the snapshot's `snapshot_session` catalog entry and the
  daemon `snapshot` telemetry event, so operators can see which
  snapshots were consistent.
- **Residual risk:** a local attacker with write access to a snapshot
  mount could influence what is captured; the btrfs snapshot is created
  read-only and destroyed automatically, and vault content verification
  (BLAKE3 drop ids) still catches torn/corrupt data. The btrfs ioctl
  path is validated by a privileged loopback loop in CI (`linux-snapshot`
  job) in addition to unit tests.

### Windows VSS shadow copies (#194)

Crash-consistent capture on Windows creates a VSS shadow copy before
reading a source, so open and exclusively locked files are read from a
point-in-time view. The shadow copy is a local consistency aid, not a
trust boundary — the vault stays the durable copy.

- **Provider** (`--windows-vss required|preferred|off` or
  `sources.<n>.windows.vss`; default `preferred` on Windows): calls
  `CreateVssBackupComponentsInternal` and `VssFreeSnapshotPropertiesInternal`
  exported by `vssapi.dll` and dispatches the `IVssBackupComponents` COM
  vtable from a `#[repr(C)]` layout matching the SDK headers (audited
  `unsafe`, SAFETY-commented, Windows-only, `unsafe_code = "deny"` with
  a module-level allowance like the Linux btrfs ioctl path). No C
  dependency and no new crate features beyond `windows`
  `Win32_Storage_Vss`.
- **Lifecycle.** Every step that returns an `IVssAsync` is waited on
  (bounded 300 s timeout) and its status checked; `PrepareForBackup`
  failure and session drop call `AbortBackup`, normal finish calls
  `BackupComplete`, and the COM object is released plus `CoUninitialize`
  balanced exactly once. Shadow copies are non-persistent
  (`VSS_CTX_BACKUP` / `VSS_BT_COPY`) and auto-released when the backup
  components are released.
- **Privileges.** VSS requires Administrator / `SeBackupPrivilege` /
  `SeManageVolumePrivilege`. The SCM service (`limniumd --service-run`,
  installed with `sc.exe`, runs as LocalSystem) holds them; a direct
  `limnium backup` must run from an Administrator terminal. The
  elevated space-scan helper is a separate read-only directory-size scan
  and neither grants nor forwards snapshot privileges — the VSS session
  runs in-process under whichever identity runs the daemon or CLI.
- **Fail-closed on explicit policy.** `required` fails the snapshot with
  a clear error when VSS cannot create a shadow copy; `preferred` falls
  back to live reads and records the reason plus locked files found by a
  bounded preflight walk in `snapshot_session` (`provider = "live"`,
  `status = "fallback"`, `locked_files`). Policy strings are validated at
  schedule/policy load time.
- **Audit trail.** Catalog `snapshot_session` records `provider = "vss"`,
  `status = "created"`, `vss: true`, `shadow_copy_id`, `snapshot_set_id`,
  and `snapshot_device`, and is emitted in daemon `snapshot` telemetry.
- **Residual risk.** VSS writers and the shadow-copy provider are OS
  components outside the vault's trust boundary; a compromised writer or
  provider can influence captured bytes, which BLAKE3 drop verification
  still detects as torn/corrupt content against the manifest. The VSS
  path is exercised by a Windows CI test that snapshots an exclusively
  locked file and asserts the restored bytes and `vss: true`.
### Foreign repository parsers (#205)

Attaching or importing existing backup repositories (restic phase 1 and
Borg 1.x phase 2) feeds untrusted bytes into Limnium: a repository may be
corrupt, tampered with, or deliberately crafted.

- **Authenticated reads (restic).** Pack blobs are verified with
  Poly1305-AES (ciphertext MAC) before AES-256-CTR decryption, then the
  decrypted/uncompressed plaintext SHA-256 is compared with the blob ID;
  unpacked files (`config`, snapshots, indexes) are checked against the
  SHA-256 of their ciphertext file name and their own Poly1305-AES MAC;
  key files must authenticate under the scrypt-derived user key before
  the master key is accepted.
- **Authenticated reads (Borg 1.x).** Segment entries are CRC32-checked
  when fetched; encrypted object envelopes are authenticated with
  HMAC-SHA256 or BLAKE2b-256 (over IV + ciphertext) before AES-256-CTR
  decryption, and every decrypted/uncompressed object is checked against
  its keyed HMAC-SHA256/BLAKE2b-256 ID hash (SHA-256 for `none`).
  Manifest and archive metadata TAMs (`HKDF_HMAC_SHA512`) are verified
  whenever present and required for key-protected repositories; key files
  and repokeys must authenticate under the PBKDF2-HMAC-SHA256 user key
  and match the repository ID before key material is accepted.
- **Bounded parsers.** Key/index/snapshot/tree/data-blob sizes, tree
  depth, total node count, content-search prefix size/budget, and scrypt
  parameters are bounded before allocation or derivation. For Borg:
  segment/entry/object sizes (20 MiB object cap), msgpack depth, node
  and container counts, archive/item stream and item counts,
  decompressed chunk output (20 MiB, covering lz4/zlib/xz/zstd/obfuscate
  nesting), PBKDF2 iterations, and key-file sizes are bounded. Restored
  node names and item paths containing `/`, `\`, NUL, `.` or `..` (and
  absolute Borg paths) are rejected, so an untrusted repository cannot
  escape the restore destination, and restored outputs never follow
  pre-existing symlinks.
- **Time Machine bounds.** Sparsebundle band size/virtual size/band
  count, HFS+ volume size, B-tree node size/node count/record count,
  catalog record and fork extent counts, file size (512 MiB attached-read
  cap), and plist size/object/depth limits are bounded; catalog names and
  request paths reject `.`/`..`/separators/NUL; B-tree leaf chains and
  directory-hard-link chains are cycle-checked; symlinked intermediate
  directories are never followed. APFS-formatted sparsebundles are
  detected and refused with mount-first guidance rather than parsed.
- **Secrets.** Attachments store only credential references
  (`env:VAR`, `file:PATH`, `keychain:SERVICE/ACCOUNT`) in
  `<vault>/attachments.json` (mode `0600`); resolved passwords are held
  only in memory for the operation and never logged or persisted. Borg
  key-file attachments store only the key-file path, and Time Machine
  attachments store only the backup path (no password).
- **No third-party code execution.** The readers are pure Rust (no
  `restic`/`borg`/`tmutil`/`hdiutil` subprocess) and open repositories
  read-only; they never write to or lock the foreign repository.
- **Fuzzing.** The same parser entry points are exercised by the
  `restic_repo`, `borg_repo`, and `time_machine_repo` fuzz targets
  through
  `limnium_core::untrusted::{restic,borg,time_machine}_untrusted_parsers`.

## 10. Known gaps summary

| Area | Gap | Status / mitigation |
|---|---|---|
| Metadata confidentiality | Product-owned manifests and catalog opt-in sealed (`limnium key seal-metadata`); engine `vault.idx`/`vault.wal`, journal, and operational config remain plaintext; drop ids leak equality | Seal metadata + vault encryption for paths/sizes; engine slab-index encryption future (#369 follow-on); claim only data confidentiality, not full metadata zero-knowledge |
| Sealed metadata coverage | `vault.idx`/`vault.wal` (engine-owned), `journal.log`, locator files, `serve-stats.json`, and `serve-index.json` remain plaintext; anchor witness verify, compliance report, and recovery plan have no identity flag yet for sealed catalogs | Documented; seal product-owned manifests + catalog now; engine/index work tracked under #369 follow-on |
| Unencrypted default | `limnium init` without `--recipient` stores unencrypted slabs | Explicit opt-in; document and use `--recipient` for encryption |
| Post-quantum | Defaults stay classical: v1 X25519 envelopes and Ed25519 manifest signatures; hybrid `MLKEM768-X25519` envelopes (`key rotate --pq`, v2/v3 mixed) and ML-DSA-65 manifest signatures (`--ml-dsa` / `signing.mldsa = true` with an ML-DSA-65 key) are opt-in; engine `key-wrap-pq`/`signing-mldsa` features compiled in for the opt-in paths | Owner opt-in: `limnium key generate --pq`, `limnium key rotate --pq --recipient <mlkem768-x25519:hex> ...`, `limnium key generate-signing --ml-dsa` + `signing.mldsa = true`; Ed25519 manifests still verify during transition; defaults unchanged |
| Key recovery | No escrow; lost identities lose sealed data | By design; offline identity backups + threshold recovery shares (`key split`/`key recover`) |
| Hardware key custody | Opt-in per vault (#204): bind replaces software recipients with a Secure Enclave (macOS), CNG platform TPM (Windows), or TPM 2.0 (Linux) key; protects a copied vault directory + stale identity files. Not user-presence/biometric gated; does not defend against same-UID code execution on the unlocked device; Linux requires an empty TPM owner-hierarchy auth; software recipients added later (`key add`) can still unwrap; no hardware on Windows CI runners | `limnium keys bind --to <provider>` / `keys status` (reports `exportable: false`) / `keys unbind`; recovery from shares unchanged then re-bind; hardware tests self-skip with explicit reasons when the device/TPM is absent |
| Key freshness | `vault.key`/`state.json` rollback/replay not authenticated | Offline/immutable key-state backups; future signed state |
| Daemon IPC | No app-level auth or peer-credential check; same-UID trust | Socket `0600` + `0700` vault dir; never share vault dir across users |
| `serve` transport | Plain HTTP by default (token/bytes cleartext on wire); optional in-process TLS with mTLS (`--tls-client-ca`) and size/mtime-triggered cert/key/CA reload | Use `--tls-cert`/`--tls-key`/`--tls-client-ca` (`https://` verified by clients; client `--tls-ca`/`--tls-client-cert`/`--tls-client-key` add private CA trust and mTLS identity; mTLS adds a handshake gate) or TLS proxy/Tailscale/loopback; `0600` key; constant-time token compare |
| Provider transport | `serve` supports in-process HTTPS on server and clients; the engine's `http:` locator still speaks plain HTTP; S3/WebDAV/HTTP-provider clients support in-process HTTPS (rustls + pure-Rust RustCrypto provider + OS native trust store; HTTP-range endpoints also support `ca_file` extra trust anchors and `client_cert`/`client_key` mTLS); SMB2/3 uses request signing (required by default) and optional SMB3 encryption | Use `https://` for `serve` and S3/WebDAV/HTTP providers; keep SMB `require_signing` on and enable `require_encryption`; TLS proxy for the engine `http:` locator; no secrets in `providers.json` (TLS option paths only) |
| `serve` authz | Token grants whole served vault within quota; no per-host ACL | Trusted-device model; per-host tokens + quotas; rotate |
| Provider credentials | References only: `env:VAR`, `file:PATH`, `keychain:SERVICE/ACCOUNT` (and/or a credentials-file path; never values), redacted `Debug`/errors; OS keychain backends on macOS/Linux/Windows with no plaintext fallback; HTTP range has no auth | Out-of-band env/file/keychain with least privilege; never put secrets in `providers.json`; fallback error if the OS keychain is unavailable |
| Ransomware / local tampering | Local vault mutable; no local WORM | Offsite append-only `serve`, multi-provider redundancy, Object Lock (operator/provider-enforced) |
| Rollback | Catalog and vault index unsigned; old state replay possible | Signed catalog anchor (`catalog.anchor.json` + `limnium anchor verify`; verify an offsite copy with `--file`); signed manifests; immutable/offsite copies |
| Process memory | No mlock/zeroize guarantee for secrets | Accepted pre-1.0; review item |
| Privileged scan helper | Opt-in macOS elevation uses deprecated `AuthorizationExecuteWithPrivileges` and runs the bundled `limnium` helper (read-only `space scan` args only) as root | Explicit user click → standard Authorization dialog, no shell, bundled helper only, temp report `0700` + deleted, no persisted credentials; migrate to `SMJobBless`/launchd helper before 1.0 review |
| Supply chain | Release workflow + SBOM + checksums + Sigstore build-provenance attestations + SHA-pinned actions + pinned release toolchain; signed release tags, Linux/Windows platform signing, and per-release reproducible-build verification remain follow-ups | Mechanical gates in §11; independent review still required before 1.0 (§11) |
| Independent review | Not yet performed | Required before 1.0 (§11) |

## 11. Pre-1.0 security review and release-integrity gates

Recorded requirement (issue #109): an independent security review or
penetration test must be completed before declaring 1.0, and the
release pipeline must produce signed releases and an SBOM.

### Independent review / pen-test plan

- **Status**: planned, not yet performed (as of 2026-12-16). The
  audit readiness pack (scope, control matrix, crypto data-flow
  diagrams, evidence pack, and publication process) is
  [`audit-readiness.md`](audit-readiness.md); the report publication
  template is [`audit-report-template.md`](audit-report-template.md).
- **Scope for the review**:
  1. Vault confidentiality/integrity model and key management: HPKE
     envelope format (`vault.key`, versions 1 X25519 / 2 hybrid
     `MLKEM768-X25519` / 3 mixed), `key_wrap` / `key_wrap_pq`, drop
     sealing/AAD binding, generation/rotation/removal semantics,
     identity files (classical and hybrid), failure modes, downgrade /
     version rejection, manifest signing (Ed25519 and opt-in ML-DSA-65),
     rollback risks.
  2. Daemon IPC boundary: socket/named-pipe permissions, same-UID trust
     assumptions, request parsing, path validation in restore/sync.
  3. `serve` / agent: bearer token handling, constant-time compare,
     HTTP parser and request-smuggling surface, quota enforcement,
     append-only/CAS invariants, name/traversal checks, TLS server
     certificate/key loading and TLS-proxy assumptions.
  4. Restore/metadata path: crafted manifests/slabs, symlink/hardlink
     handling, path traversal, xattr/ACL application, strict fidelity
     semantics.
  5. Provider credentials and remote endpoint design (as shipped,
     including the `env:`/`file:`/`keychain:` reference layer, the macOS
     Keychain ObjC shim, the Linux Secret Service `zbus` backend, and
     the Windows Credential Manager FFI boundary).
  6. Supply chain and release pipeline: lockfile, license boundary,
     build reproducibility, SBOM and signing/provenance verification,
     CI permissions.
  7. Fuzzing coverage of manifest/slab/HTTP/IPC parsers (or a review of
     existing fuzz targets and bounds).
- **Process**: engage an independent external reviewer before the 1.0
  release candidate; provide this threat model, architecture notes, and
  source; triage findings by severity; fix critical/high findings with
  regression tests before 1.0; triage mediums with fixes or accepted,
  documented risk; re-test fixes; publish a review attestation/summary
  and record it here and in [SECURITY.md](../../SECURITY.md).
- **Exit criteria for 1.0**: no open critical or high findings; all
  medium findings fixed or accepted in writing; review report
  referenced; release gates below verified.

### Release pipeline gates (required before 1.0)

- [x] Release workflow builds from a clean tagged tree with the pinned
      toolchain and `Cargo.lock`, honoring `SOURCE_DATE_EPOCH`.
- [x] CycloneDX SBOM generated for workspace crates, binaries, and the
      full resolved dependency graph, published with the release and
      checksummed.
- [x] Release artifacts carry verifiable provenance (Sigstore build
      attestations via `actions/attest-build-provenance`; macOS is
      Developer ID signed and notarized) and checksums are published
      with verification instructions (`docs/release.md`).
- [ ] Release tags are signed (owner-side signed tag / verified tag
      protection).
- [ ] Reproducible-build verification (independent rebuild hash
      comparison) recorded per release where feasible. Automated by
      `.github/workflows/reproducibility.yml` (#197: four fresh rebuilds
      of an existing tag, `reproducibility.json`/`REPRODUCIBILITY.md`,
      mismatch fails the run); tick this with a link once a tagged run
      has produced a matching report.
- [x] `cargo-deny` advisory + license scan run on the release commit;
      ignored-advisory list re-derived (currently GPUI-pin-only), not
      extended.
- [x] CI workflow permissions minimized and actions pinned; no
      long-lived publish credentials in PR-triggered contexts.
- [x] Release checklist includes updating this threat model and
      SECURITY.md supported-versions table.
