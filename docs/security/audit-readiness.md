# Independent security audit readiness pack

**Status: the independent security audit / penetration test has NOT been
performed yet.** This document and the companion
[audit report template](audit-report-template.md) are the readiness
material an external auditor receives. Nothing here claims a completed
review, a finding-free audit, or a certification. The current status is
also recorded in [SECURITY.md](../../SECURITY.md) and
[the threat model §11](threat-model.md#11-pre-10-security-review-and-release-integrity-gates);
update those documents only when an actual report is published.

## 1. Engagement objective

Obtain an independent third-party security review / penetration test of
Limnium before the 1.0 release, as required by the pre-1.0 gates:

- find vulnerabilities in the vault cryptography, key management,
  daemon IPC, `serve`/`agent` protocol, restore/metadata parsing, and
  provider credential handling;
- assess the supply chain, build/release pipeline, and reproducibility
  controls;
- confirm whether the controls in §5 are implemented and testable, and
  record residual risks the project accepts.

Exit criteria for 1.0 (from the threat model): no open critical or high
findings; every medium finding fixed or accepted in writing; the report
referenced from this repository; release gates verified. The engagement
contract, auditor identity, schedule, and budget are **owner-gated**:
this repository only prepares the inputs and the publication template.

## 2. Scope

In scope (the product monorepo at a tagged release or commit):

1. **Vault confidentiality and integrity** — HPKE envelope format
   (`vault.key` v1 X25519, v2 hybrid `MLKEM768-X25519`, v3 mixed),
   per-drop key envelopes, AEAD drop sealing and AAD binding, key
   generation/rotation/removal, downgrade and version rejection,
   manifest signing (Ed25519 and opt-in ML-DSA-65), catalog anchors,
   rollback detection.
2. **Daemon IPC** — Unix socket / Windows named pipe permissions,
   same-UID trust, JSON-line request parsing, path validation.
3. **`serve` / `agent`** — bearer-token handling and constant-time
   compare, HTTP/1.1 parser and request-smuggling surface, append-only
   and CAS invariants, quotas, path/traversal checks, in-process TLS
   (`--tls-cert`/`--tls-key`/`--tls-client-ca`) and reload behavior.
4. **Restore and metadata paths** — crafted manifests/slabs/metadata,
   symlink/hardlink handling, traversal, xattr/ACL application, strict
   fidelity, retained restore-share tokens, the browser restore portal.
5. **Provider credentials and remote endpoints** — `env:`/`file:`/
   `keychain:` reference layer, macOS Keychain Objective-C shim, Linux
   Secret Service backend, Windows Credential Manager FFI boundary,
   S3/WebDAV/HTTP/SFTP/SMB/GCS/Azure transports and TLS configuration.
6. **Supply chain and release pipeline** — `Cargo.lock`, license
   boundary (`deny.toml`), SBOM generation and validation, Sigstore
   build-provenance attestations, reproducible-build verification,
   SHA-pinned GitHub Actions, workflow permissions, advisory triage.
   See [supply-chain.md](supply-chain.md).
7. **Fuzzing and parser bounds** — the `limnium_core::untrusted`
   parsers and the `fuzz/` targets, plus the crypto/storage conformance
   tests.

Out of scope (unless separately contracted): the `limnifs-*` engine
source (separate repository `limnifs/limnifs`, consumed from crates.io;
the engine's own review is coordinated there), platform kernel/OS
security, physical attacks, side-channel hardware, social engineering.

## 3. System overview and crypto data flow

### 3.1 Components and trust boundaries

```mermaid
flowchart LR
    subgraph Host["User host (same-UID trust boundary)"]
        CLI["limnium CLI"]
        APP["Limnium app (GPUI)"]
        D["limniumd daemon"]
        SOCK{{"Local IPC socket / named pipe (0600)"}}
        V[("Vault directory\n slabs, manifests, catalog,\n keys/, vault.key")]
        ID[("User-held identity files\n recipient/signing keys")]
        CLI --> SOCK
        APP --> SOCK
        SOCK --> D
        CLI -->|direct offline ops| V
        D --> V
        ID -. unlock / sign .-> D
        ID -. unlock / sign .-> CLI
    end

    subgraph Net["Network (opt-in only)"]
        SRV["limnium serve\n(HTTP/1.1 + optional TLS/mTLS;\n bearer tokens per host)"]
        AG["limnium agent"]
        PROV["Remote providers\nS3/WebDAV/HTTP/SFTP/SMB/GCS/Azure/etc."]
    end

    D -- "agent push / restore" --> SRV
    AG -- "append-only pushes" --> SRV
    SRV --> V
    D -- "explicit tier / replica ops" --> PROV
    CLI -- "explicit provider ops" --> PROV
```

Trust boundaries: the host account is trusted (A2); the network and
remote providers are untrusted (A3, A4); crafted vault content is
untrusted (A6); the build/dependency graph is untrusted until verified
(A7). Air-gapped by default: snapshot, restore, verify, and prune never
touch the network.

### 3.2 Key wrap and manifest signing data flow

```mermaid
sequenceDiagram
    participant U as User / identity file
    participant W as Vault writer
    participant V as vault.key / vault/
    participant R as Reader / verifier

    U->>W: X25519 / MLKEM768-X25519 recipient public keys
    W->>W: generate 32-byte master key (OS CSPRNG)
    W->>V: vault.key envelope v1 (X25519) | v2 (hybrid) | v3 (mixed)
    Note over V: secret recipient keys stay in identity files, never in vault.\nOptional hardware custody: non-exportable device key (v3 record).

    W->>W: per-drop key = BLAKE3 derive(master || drop_id)\n(or random per-drop key wrapped in drop-keys/)
    W->>V: AEAD-sealed drops (XChaCha20-Poly1305, AAD-bound)
    W->>V: thin manifest + .limsig (Ed25519 default; ML-DSA-65 opt-in)
    W->>V: catalog.json + signed catalog.anchor.json

    R->>V: read vault.key envelope + identity / hardware key
    R->>R: unwrap master key, reject unknown/older envelope versions
    R->>V: fetch manifest + .limsig + pinned signers (keys/signers.json)
    R->>R: verify manifest signature and BLAKE3 digests
    R->>R: verify anchor (rollback / modified detection), then decode drops
```

### 3.3 Threat-model cross reference

Assets, attacker capabilities (A1–A7), mitigations, and residual risks
are enumerated in [threat-model.md](threat-model.md). The summary of
known gaps is §10 there; the pre-1.0 gates are §11.

## 4. What the auditor receives (evidence pack)

Everything below is reproducible from the repository at the audited
commit with the pinned toolchain (`rust-toolchain.toml`, MSRV 1.91 for
the workspace; engine crates declare 1.85) and no network credentials:

| Item | Path / command |
|---|---|
| Threat model, assets, attacker model, residual risks | `docs/security/threat-model.md` |
| Encryption and format design | `docs/design/encryption.md`, `limnifs` format spec (external) |
| Security policy, disclosure process, response targets | `SECURITY.md`, `docs/security/vulnerability-disclosure.md` |
| Supply chain, SBOM, provenance, reproducibility | `docs/security/supply-chain.md`, `docs/release.md` |
| Release integrity workflow and reproducible builds | `.github/workflows/release.yml`, `.github/workflows/reproducibility.yml`, `scripts/reproduce-release.sh`, `scripts/reproducibility-report.py` |
| CI gates (fmt, clippy pedantic `-D warnings`, tests 3 OS, MSRV, `cargo-deny`, fuzz, soak, fault matrix) | `.github/workflows/*.yml` |
| Fuzz targets and corpora | `fuzz/`, `fuzz/README.md`, `limnium_core::untrusted` |
| Deterministic evidence verifiers | `scripts/assurance-checks.py`, `scripts/sbom.py`, `scripts/validate-sbom.py`, `scripts/rustsec-triage.py` |
| Compliance evidence and control mapping | `docs/compliance.md`, `limnium compliance report`, `limnium compliance pack` |
| Benchmark harness and committed results | `bench/vault-bench.py`, `bench/results/` |
| Architecture notes | `docs/design/`, `docs/providers.md`, `docs/replication.md`, `docs/multi-host.md`, `docs/air-gap.md`, `docs/verifiable-storage.md` |
| Known gaps and accepted risks | `docs/security/threat-model.md` §10–§11 |

Commands an auditor can run locally (build once, then targeted):

```sh
cargo fmt --all -- --check
cargo clippy --workspace --exclude limnium-app --all-targets --all-features -- -D warnings
cargo test --workspace --exclude limnium-app --all-features
cargo deny check
python3 scripts/assurance-checks.py
python3 scripts/sbom.py --out /tmp/sbom.cyclonedx.json
python3 scripts/validate-sbom.py /tmp/sbom.cyclonedx.json
python3 scripts/rustsec-triage.py --deny-toml deny.toml
gh attestation verify <release-asset> --repo limnium/limnium
gh workflow run reproducibility.yml -f version=<X.Y.Z>
scripts/reproduce-release.sh v<X.Y.Z>
```

Vault evidence commands (on a test vault or the auditor's own fixture):

```sh
limnium verify --seq latest --frames --sample 64
limnium drill --sample 8
limnium anchor verify --file <offsite-copy>      # rollback detection
limnium worm audit --json                        # WORM locks + audit chain
limnium compliance report --period 90d --sign --markdown report.md
limnium compliance pack --framework iso27001 --sign
limnium erase --drops <drop-id> --dry-run        # hold/WORM refusals
limnium key rotate --pq --recipient ...          # envelope v2/v3 paths
```

Test-environment guidance: no production data is needed; the suites
create temporary vaults and deterministic fixtures. Hardware-custody
tests (`#204`) use swtpm in CI and self-skip when a platform TPM is
absent; the `linux-snapshot` and `vm-export` jobs need root/qemu in CI.
Fuzzing needs nightly (`cargo +nightly fuzz run <target>`).

## 5. Control matrix

Each row states the control, where it is implemented, and how an auditor
verifies it. Status is the honest current state.

| # | Control area | Implementation | Verification / evidence | Status |
|---|---|---|---|---|
| C1 | Client-side encryption of drop payloads | `limnifs-*` AEAD sealing (XChaCha20-Poly1305, per-drop key + nonce, AAD binding), `limnium-core/src/vaultkeys.rs`, `vault.rs` | `cargo test -p limnium-core`, `crypto_cli`, encryption design doc | Implemented; **unencrypted default** unless `--recipient` (documented) |
| C2 | Master-key envelope formats and downgrade rejection | `vault.key` v1/v2/v3, hybrid X25519+ML-KEM-768, `key rotate --pq`, `key add`, external-key v3 records | `limnium-core/tests/*` for v2/v3; `pq_cli`, `key_custody_cli`, hardware custody tests | Implemented; PQ profiles opt-in by owner policy |
| C3 | Manifest authenticity | `.limsig` v1 Ed25519 over manifest BLAKE3 digest; opt-in `.limsig` v2 ML-DSA-65; pinned signers `keys/signers.json` | `limnium verify`, `limnium anchor verify`, signer-pin tests | Implemented; default Ed25519 |
| C4 | Rollback and tamper detection | Signed catalog anchor (`catalog.anchor.json`), witness receipts, WORM audit chain (`worm-lock.json`), Object Lock integration | `limnium anchor verify`, `limnium worm audit`, `limnium-witness`, `worm_s3_cli` | Implemented; anchor/witness copies must be offsite (operator step) |
| C5 | Verifiable storage / erasure | Per-drop key envelopes, PoR challenge/respond/verify, cryptographic erase (`limnium erase` + `erasure.log`), deep verify/repair | `limnium por`, `limnium erase --dry-run`, `limnium verify-erasure`, `verifiable_storage_cli` | Implemented; erasure requires per-drop-key vault; ciphertext bytes remain |
| C6 | Restore correctness | Deterministic `limnium drill` (BLAKE3 + metadata + EROFS verification), sampled/full `limnium verify` | `limnium drill`, `drill_cli`, crash/fault-matrix CI | Implemented |
| C7 | Daemon IPC boundary | Owner-only socket/pipe (`0600` socket, `0700` vault dir), same-UID trust, JSON RPC | `limniumd` integration tests, threat-model §4 | Implemented; no app-level auth by design (filesystem permission boundary) |
| C8 | `serve`/`agent` authentication and transport | Per-host bearer tokens (constant-time compare), quotas, append-only CAS invariants, optional TLS/mTLS with live reload, scoped restore share tokens | `serve_cli`, `serve_tls`, `serve_token_cli`, `secret_cli` | Implemented; plain HTTP default (loopback/private/TLS-proxy guidance) |
| C9 | Provider credential handling | `env:`/`file:`/`keychain:` references only, redacted `Debug`/errors, platform keychain backends | `credentials`, `secret_cli`, `diagnostics_cli` | Implemented; never stores secret values in config |
| C10 | Untrusted input parsing | All byte-parsing entry points routed through `limnium_core::untrusted`; fuzz targets for WebDAV/HTTP/SSH/SFTP/ssh_config/Matroska/TIFF/audio/policy/anchor | `fuzz/`, `.github/workflows/fuzz.yml`, `cargo test` parser suites | Implemented; nightly bounded fuzzing in CI |
| C11 | Air-gap default and opt-in network | Snapshot/restore/verify/prune never touch the network; network features explicit (`serve`, `agent`, providers) | `airgap_cli`, `docs/air-gap.md`, threat-model §8 | Implemented |
| C12 | Supply-chain integrity | `Cargo.lock` pin, `cargo-deny` license/advisory scan (`deny.toml`), SHA-pinned Actions, minimal workflow permissions, RustSec triage, zizmor/actionlint; GitHub dependency review is prepared but owner-gated (needs dependency graph/GHAS) | `.github/workflows/cli.yml`, `.github/workflows/assurance.yml`, `scripts/assurance-checks.py` | Implemented; dependency review owner-gated; no C dependency in CLI/daemon graph |
| C13 | SBOM and build provenance | CycloneDX SBOM generated in release (`syft`, pinned version), validated (`scripts/validate-sbom.py`), checksummed, attested (`actions/attest-build-provenance`); deterministic generator for dry-runs (`scripts/sbom.py`) | `docs/security/supply-chain.md`, release workflow, `validate-sbom.py --self-test` | Implemented; SLSA target documented, **not formally assessed** |
| C14 | Reproducible builds | `SOURCE_DATE_EPOCH`, path remapping, pinned toolchain, deterministic archives; two-job rebuild comparison for Linux/Windows; Mach-O payload comparison for macOS | `.github/workflows/reproducibility.yml`, `scripts/reproducibility-report.py`, `scripts/reproduce-release.sh` | Implemented; per-release report published when the owner runs the workflow (tag creation owner-gated) |
| C15 | Vulnerability disclosure | Private GitHub advisory channel, response targets, disclosure process, advisory template, RustSec triage script | `SECURITY.md`, `docs/security/vulnerability-disclosure.md`, `docs/security/advisory-template.md`, `.well-known/security.txt` | Implemented; CVE requests via GitHub CNA when warranted |
| C16 | Fuzzing / crash consistency | Nightly libFuzzer targets; soak, fault-injection matrix CI | `.github/workflows/fuzz.yml`, `fault-matrix.yml`, `soak.yml` | Implemented |
| C17 | Independent audit / pen test | Not performed | This readiness pack + template | **Open — owner-gated** |
| C18 | Signed release tags, Linux/Windows platform signing, branch protection | Not implemented | Threat model §11 | **Open — owner-gated** |
| C19 | AI model provenance (opt-in semantic search) | Pinned `minishlab/potion-base-2M` revision + SHA-256 per file; fail-closed `limnium-model.json`; no default download | `limnium-core/src/embedding.rs`, `supply-chain.md` §6 | Implemented; model fetched only on explicit `limnium semantic` use |

## 6. Known gaps and accepted risks

The full list is [threat-model.md §10](threat-model.md#10-known-gaps-summary).
Highlights an auditor should test rather than assume:

- `limnium init` without `--recipient` produces an unencrypted vault
  (explicitly opt-in); vault metadata (manifests, catalog, index) is
  plaintext unless `limnium key seal-metadata` is used.
- Post-quantum envelopes and ML-DSA manifests are opt-in; defaults are
  classical X25519/Ed25519.
- No key escrow; lost identities lose sealed data (threshold recovery
  is opt-in).
- Daemon IPC has no application-level login (same-UID trust).
- `serve` defaults to plain HTTP; TLS must be enabled in-process or at a
  reverse proxy.
- Local vault is mutable; offsite/immutable copies (append-only `serve`,
  Object Lock) are operator responsibilities.
- Release tags are not yet signed; Linux/Windows artifacts are not
  platform-signed (checksums + Sigstore build provenance instead).
- No independent audit has been performed.

## 7. Report publication process

1. The auditor delivers a draft report under the engagement
   confidentiality terms; the owner triages findings with the maintainers.
2. Critical/high findings are fixed with regression tests (and a
   security advisory under
   [vulnerability-disclosure.md](vulnerability-disclosure.md) if
   customer data was affected). Medium findings are fixed or accepted in
   writing; re-test confirms fixes.
3. The owner decides what to publish (full report, executive summary,
   or attestation letter) and approves the exact text. Use
   [audit-report-template.md](audit-report-template.md) — it starts in
   `Status: NOT YET PERFORMED` and must be filled only from the actual
   delivered report, never from expectations.
4. When published, link the report from `SECURITY.md`,
   `docs/security/threat-model.md` §11 (tick the checkbox), this
   document's status line, and the public trust center page. Record the
   date, scope, auditor, and open findings honestly.

**Owner-gated steps** (not automated in this repository): selecting and
contracting the auditor, granting source/test access, scheduling the
engagement, signing the attestation, publishing the report, signed
release tags, branch-protection settings, and platform code-signing
certificates.
