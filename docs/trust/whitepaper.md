# Limnium security and trust whitepaper

Limnium is a backup and multi-tier access system built around a flat,
content-addressed vault with verifiable integrity, client-side
encryption, and air-gapped defaults. This whitepaper summarizes the
cryptography, vault format, threat model, verification and recovery
design, privacy posture, and supply-chain controls. Every claim here is
backed by the public repository and its tests; the honest limitations
section lists what Limnium does **not** claim.

> **Status.** Limnium is pre-1.0. No independent security audit or
> penetration test has been completed; no SOC 2, ISO 27001, or other
> certification is claimed. The audit readiness pack, control matrix,
> and report template are public in `docs/security/`.

## Design goals

- **Beat the incumbents on their own axes:** sub-file deduplication,
  Merkle-verified integrity with parity repair, client-side encryption,
  multi-tier storage (NVMe to cold object storage and Glacier Deep), and
  random-access restore of any file from any snapshot.
- **Air-gapped by default:** snapshot, restore, verify, and prune never
  touch the network. Network access exists only for explicitly
  configured features (`serve`, `agent`, provider endpoints, opt-in AI).
- **Verifiable evidence:** signed manifests, a signed catalog anchor,
  a hash-chained WORM audit log, proof-of-retrievability spot checks,
  verify-coverage accounting, restore drills, and signed compliance
  evidence packs.
- **Determinism and honesty:** identical inputs produce identical image
  bytes (`SOURCE_DATE_EPOCH`, path remapping, sorted outputs), missing
  benchmark tools are reported as skipped, and no audit, customer, or
  certification is fabricated.

## Architecture

```text
                 ┌──────────────── user host (same-UID boundary) ────────────────┐
 limnium CLI ──► local IPC socket / named pipe (0600) ──► limniumd daemon         │
 Limnium app ──┘                                         │                        │
                                                          ▼                        │
                 ┌──────── vault directory ─────────────────────────────┐         │
                 │ slabs (content-addressed drops)   snapshots/*.lim    │◄────────┘
                 │ catalog.json   vault.idx / vault.wal   keys/        │
                 │ vault.key   policy.json   worm-lock.json   anchors   │
                 └───────────────────────────┬──────────────────────────┘
                                             │ explicit, opt-in only
                 limnium serve (HTTP/1.1 + optional TLS/mTLS, bearer tokens)
                 limnium agent (append-only pushes to serve)
                 remote providers (S3, WebDAV, HTTP(S), SFTP, SMB, GCS, Azure)
```

- **`limniumd`** owns schedules, event journals, snapshot execution,
  restore orchestration, scrubs, and retention. The CLI and desktop app
  are clients of its local IPC (Unix socket / Windows named pipe) and a
  feature is drivable from the CLI.
- **Flat snapshot model:** one vault is one content-addressed slab
  namespace; snapshots are thin manifests with no per-snapshot layer
  chains, so drop lookup is O(1) at any snapshot depth.
- **Engine boundary:** the `limnifs-*` crates (separate repository,
  consumed from crates.io at a pinned version) own the wire format,
  content addressing, AEAD sealing, signing primitives, and parity
  repair. They are format-only and air-gapped; product policy lives in
  this repository.

## Cryptography

| Purpose | Primitive / construction |
|---|---|
| Drop payload encryption | XChaCha20-Poly1305 AEAD with per-drop key and nonce derived from the master key and drop id (BLAKE3 `derive_key`), AAD-bound to the drop identity |
| Per-drop key envelopes (opt-in) | Random per-drop key wrapped to vault recipients in `drop-keys/` for cryptographic erasure |
| Master-key wrapping | X25519 HPKE-style envelopes (`vault.key` v1); opt-in hybrid X25519 + ML-KEM-768 (`MLKEM768-X25519`) v2/v3 envelopes |
| Manifest signatures | Ed25519 over the BLAKE3 digest of the thin manifest (`.limsig` v1, default); opt-in ML-DSA-65 (`.limsig` v2) |
| Catalog anchor | Ed25519-signed catalog digest and head (`catalog.anchor.json`) for rollback/tamper detection |
| Audit chain | Hash-chained, optionally signed WORM audit log (`worm-lock.json`) |
| Hashing | BLAKE3 for content and digests; SHA-256 where interoperability requires it (SigV4, TSA hashes) |
| Transport TLS | rustls with the pure-Rust RustCrypto provider; OS native trust store; optional private CA and mTLS |

### Key lifecycle

- A 32-byte master key is generated from the OS CSPRNG and wrapped to
  each recipient as an envelope in `vault.key`. Recipient and signing
  secret keys live only in user-held identity files (owner-only
  permissions), never inside the vault. The plaintext master key is
  never written to disk.
- **Rotation** (`limnium key rotate`) rewraps the small envelopes only —
  never slab bytes and never the master key itself, because previously
  sealed drops must remain readable. **Post-quantum** rotation
  (`limnium key rotate --pq`) creates hybrid envelopes; old X25519-only
  readers reject v2/v3 envelopes with a clean version error. Post-quantum
  profiles remain **opt-in**; defaults stay X25519 and Ed25519.
- **Hardware custody** (`limnium keys bind --to enclave|cng|tpm`)
  replaces software recipients with a version-3 external-key recipient
  derived from a non-exportable device key (macOS Secure Enclave,
  Windows CNG platform TPM, Linux TPM 2.0), so a copied vault directory
  plus stale identity files no longer unwrap the master key.
- **Recovery** supports offline identity backups and opt-in threshold
  (M-of-N) recovery shares (`limnium key split` / `key recover`).
  There is no key escrow.

## Vault integrity and verifiable storage

- **Content addressing:** every drop is addressed by its content hash;
  every slab has a Merkle root; each snapshot manifest records the tree
  and drop set. Decoding verifies every drop's BLAKE3 digest.
- **Verify coverage:** `limnium verify` (full or seeded sample),
  frame-level LMSK v2 audits (`limnium verify --frames --sample N`),
  and `limnium scrub` record accumulated coverage in `coverage.json`.
- **Proof of retrievability:** per-frame BLAKE3 commitments back a
  chance/response/verify spot-check protocol (`limnium por ...`), and
  selective disclosure proofs (`limnium prove`) show file membership or
  predicates without revealing the whole tree.
- **Redundancy and repair:** Reed-Solomon parity sidecars (`.ec`)
  allow shard recovery; multi-provider replica placement and 3-2-1 audit
  live in `providers.json` / redundancy policy.
- **Rollback and tamper detection:** signed catalog anchors plus an
  external transparency witness (`limnium-witness`) detect a rolled-back
  or modified catalog; WORM/Object-Lock integration pins manifests and
  slabs on supported providers.
- **Cryptographic erasure:** in per-drop-key vaults, `limnium erase`
  destroys the drop key envelopes and appends a hash-chained record to
  `erasure.log`; `limnium verify-erasure` audits the log and confirms
  the envelopes are absent. Ciphertext bytes, metadata, and remote or
  external copies are not erased.

## Recovery

- **Restore drills:** `limnium drill` deterministically samples files
  from a snapshot, restores them into an isolated scratch directory,
  verifies BLAKE3 content and metadata, self-verifies an EROFS export,
  reports RPO/RTO timing, and cleans up.
- **Recovery media:** `limnium recovery media` builds a self-contained
  recovery kit (binaries, runbook, checksums, restore scripts) that is
  verified before use; `limnium recovery plan` explains the steps.
- **Crash consistency:** slabs and their WAL registration are durable
  before a snapshot manifest commits; a crash leaves at most an orphaned
  slab (reclaimed by prune), never a torn snapshot. A crash-consistency
  fault-injection matrix runs in CI alongside soak tests.
- **Fuzzing:** every parser that consumes bytes Limnium does not
  control is reachable through `limnium_core::untrusted` and fuzzed
  nightly with libFuzzer; a failing run attaches the artifact and is
  triaged under the vulnerability policy.

## Privacy, sovereignty, and data-subject requests

- **No telemetry.** Limnium does not collect or transmit telemetry or
  analytics. Optional metrics export, webhook alerts, AI assistance, and
  semantic search are opt-in and configured by the user.
- **Air-gapped default** with explicit opt-in for every network path;
  air-gap export to detachable media is supported.
- **Client-side encryption** when a vault key is configured; sealed
  metadata (`limnium key seal-metadata`) hides product-owned manifest
  and catalog metadata (engine index files remain plaintext — see
  limitations).
- **Data residency policy:** `limnium residency apply` installs a
  policy declaring the home region, allowed regions, air-gap mode, and
  per-provider/per-source region, read/write, and 30-day egress-budget
  rules. Provider operations are evaluated before any data moves and
  every decision (allowed or denied) is appended to a hash-chained
  egress ledger. The policy enforces the operator-declared provider
  region; it cannot verify physical infrastructure location.
- **DSR / eDiscovery:** `limnium dsr search|export|delete|verify`
  searches snapshots, exports matched files (content or metadata-only)
  with a manifest, and plans or executes cryptographic erasure across
  snapshots with a decision report and hash-chained DSR ledger. Legal
  holds refuse deletion by default; an explicit
  `--override-legal-hold --justification` is recorded. DSR deletion
  requires per-drop-key vaults and cannot reach remote replicas or
  external backups.

## Compliance posture (honest)

Limnium provides self-assessment control mappings and machine-generated
evidence bundles for ISO/IEC 27001:2022 Annex A, SOC 2 Trust Services
Criteria, NIS2 Article 21, DORA, GDPR, and the EU AI Act
(`limnium compliance pack --framework ...`, signed and verifiable
offline or against the live vault with drift detection). Each bundle
lists machine-evaluable evidence checks, explicit **gaps** for
capabilities Limnium does not provide (for example no built-in
SSO/RBAC/MFA, selective deletion limited to per-drop-key vaults,
provider-region enforcement relying on operator declarations), and
manual/owner **attestations**.

No certification, audit opinion, or legal opinion is claimed. The
independent security audit and penetration test required before 1.0 has
not been performed; the scope, control matrix, evidence pack, and
report publication template are in `docs/security/audit-readiness.md`
and `docs/security/audit-report-template.md`.

## Supply chain and release integrity

- Pinned `Cargo.lock` and toolchain, `--locked` builds, pure-Rust
  CLI/daemon graph with `unsafe_code = "deny"`.
- `cargo-deny` license and advisory gates; RustSec triage helper;
  coordinated vulnerability disclosure with private GitHub advisories
  and RFC 9116 `security.txt`.
- CycloneDX SBOM generated in release (pinned `syft`), validated, and
  checksummed; deterministic dry-run SBOM from `cargo metadata --locked`.
- Sigstore build-provenance attestations for release artifacts; SHA-pinned
  GitHub Actions; dependency review; zizmor/actionlint; scheduled OpenSSF
  Scorecard.
- Reproducible-build verification: two independent clean rebuilds of the
  Linux/Windows archives compared byte-for-byte; the macOS Mach-O payload
  compared through `scripts/reproduce-release.sh`. SLSA Build Level 3 is
  the documented target and has not been formally assessed.
- Optional AI model provenance: no model is bundled or downloaded by
  default; the on-device embedding model is pinned by revision and
  SHA-256 and fails closed on tampering.

## Honest limitations and non-goals

- `limnium init` without `--recipient` stores unencrypted vault bytes;
  vault metadata (manifests, catalog, engine index/WAL) is plaintext
  even with encryption unless `limnium key seal-metadata` is used, and
  engine index files remain plaintext.
- Post-quantum envelopes and ML-DSA manifests are opt-in; defaults are
  classical X25519/Ed25519.
- There is no key escrow; lost identities lose sealed data. Hardware
  custody is not user-presence/biometric gated and does not defend
  against same-UID code execution on an unlocked device.
- Daemon IPC has no application-level login: the trust boundary is the
  OS user and filesystem permissions. `serve` defaults to plain HTTP;
  enable in-process TLS/mTLS or terminate TLS in a proxy.
- Local vault files are mutable; offsite/immutable copies (append-only
  `serve`, Object Lock) are operator responsibilities. Sealed-data
  metadata coverage is incomplete.
- Secrets in process memory are not locked or zeroized pre-1.0.
- Symbolic links, ACLs, and extended attributes follow platform
  fidelity rules; strict fidelity is opt-in.
- Release tags are not yet signed; Linux/Windows artifacts are not
  platform-signed; independent audit and formal SLSA assessment are
  pending. Out of scope: physical/evil-maid attacks, kernel or
  hypervisor compromise, side channels beyond constant-time token
  comparison, and coercion of the key owner.

## References

- Threat model and trust boundaries: `docs/security/threat-model.md`
- Encryption design: `docs/design/encryption.md`
- Verifiable storage: `docs/verifiable-storage.md`
- Audit readiness pack: `docs/security/audit-readiness.md`
- Supply chain and SBOM: `docs/security/supply-chain.md`
- Vulnerability disclosure: `SECURITY.md`, `docs/security/vulnerability-disclosure.md`
- Compliance packs, residency, and DSR: `docs/compliance.md`
- Benchmark methodology and scorecard: `docs/trust/benchmark-methodology.md`
- Recovery and air-gap: `docs/universal-restore.md`, `docs/air-gap.md`
- Trust and transparency kit index: `docs/trust/README.md`
