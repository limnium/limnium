# Security Policy

Limnium is a backup and multi-tier access system that stores encrypted
vaults, exposes a local daemon IPC, and can serve append-only vault
endpoints over HTTP. We take security reports seriously and welcome
coordinated disclosure from researchers and users.

The full threat model, trust boundaries, hardening defaults, and the
pre-1.0 security review / release-integrity plan live in
[`docs/security/threat-model.md`](docs/security/threat-model.md).
Companion documents:

- [`docs/security/audit-readiness.md`](docs/security/audit-readiness.md) —
  independent audit scope, control matrix, and evidence pack (the audit
  itself has **not** been performed yet);
- [`docs/security/supply-chain.md`](docs/security/supply-chain.md) —
  SBOM, build provenance, reproducible builds, and model provenance;
- [`docs/security/vulnerability-disclosure.md`](docs/security/vulnerability-disclosure.md)
  and [`docs/security/advisory-template.md`](docs/security/advisory-template.md) —
  maintainer runbook and GHSA/CVE template;
- [`.well-known/security.txt`](.well-known/security.txt) — RFC 9116
  contact/policy metadata (published at
  `https://limnium.com/.well-known/security.txt`);
- [`docs/security/audit-report-template.md`](docs/security/audit-report-template.md) —
  publication template for the audit report once it exists.

## Supported versions

Limnium is pre-1.0 (`0.1.x`). Security fixes target the tip of the
`main` branch and the most recent published build; there are no
long-term-support branches yet.

| Version | Supported |
|---|---|
| `main` (development) | Yes — fixes land here first |
| latest `0.1.x` | Yes — fixes are backported when a release branch exists |
| older `0.1.x` / pre-release snapshots | No |

The format engine (`limnifs-*` crates) is a separate repository
([`limnifs/limnifs`](https://github.com/limnifs/limnifs)) with its own
security policy; vulnerabilities in the engine or wire format can be
reported here and we will route them, or directly to that repository's
policy.

## Reporting a vulnerability

**Do not open a public GitHub issue, discussion, or pull request for a
suspected vulnerability.**

Use GitHub's private vulnerability reporting on this repository:

1. Open <https://github.com/limnium/limnium/security/advisories/new>
   (or the repository's **Security → Report a vulnerability** button).
2. Include:
   - affected component (`limnium-core`, `limnium-cli`, `limniumd`,
     `limnium serve`, the GPUI app, docs/scripts, or the dependency
     graph) and version/commit;
   - a description of the issue and its security impact;
   - reproduction steps or a proof-of-concept (keep it minimal and
     non-destructive; do not access data that is not yours);
   - any suggested fix or mitigation you have in mind.
3. If the issue is in a third-party dependency, report it to us first
   (we will coordinate with the upstream maintainers) or directly to
   that project as appropriate.

Please give us a reasonable opportunity to fix the issue before
disclosing it publicly. We will credit reporters in the advisory unless
you prefer to remain anonymous.

### Safe harbor

We consider security research conducted in good faith on your own
systems or vaults, without violating others' privacy or causing
denial-of-service or data loss, to be authorized research. We will not
pursue legal action for good-faith reports that follow this policy. Do
not test against servers, vaults, or data you do not own.

## Response targets

These are best-effort targets, not contractual SLAs:

| Stage | Target |
|---|---|
| Acknowledge receipt | within 3 business days |
| Initial triage and severity assessment | within 10 business days |
| Fix or mitigation plan for critical/high issues | within 30 days |
| Coordinated public disclosure | within 90 days of the report, or sooner once a fixed release is available |

We will keep you updated through the private advisory thread and
coordinate a disclosure date with you. If we agree a report is not a
vulnerability or is out of scope, we will explain why.

## Disclosure process

1. **Private report** via GitHub Security Advisory (above).
2. **Triage** — confirm the issue, assess severity and affected
   versions, and agree a fix and disclosure plan with the reporter.
3. **Fix** — developed on a branch with a regression test, reviewed,
   and merged. No public issue/PR is used while the report is embargoed.
4. **Release and advisory** — a patched release is published, a GitHub
   Security Advisory (and a CVE where warranted) is published, and the
   reporter is credited unless they decline.
5. **Follow-up** — the threat model and regression tests are updated so
   the same class of issue does not recur.

## Security model at a glance

- **Client-side encryption**: with a vault key configured, drop
  payloads are AEAD-sealed with per-drop keys derived from the master
  key and content-addressed drop id; the master key is never written to
  disk in plaintext. Without vault encryption configured (the default
  `limnium init`), vault bytes are stored unencrypted; vault metadata
  (manifests, catalog, index) is plaintext today even with encryption
  configured. See [docs/design/encryption.md](docs/design/encryption.md).
- **Key handling**: a 32-byte master key is wrapped to each recipient
  as an X25519 HPKE-style envelope in `<vault>/vault.key` (envelope
  version 1, the default). Opt-in post-quantum envelopes wrap the same
  master key with hybrid X25519 + ML-KEM-768 (`MLKEM768-X25519`) records:
  version 2 for all-hybrid vaults (`limnium key rotate --pq`) and
  version 3 for mixed classical + hybrid recipients (`limnium key add`
  with a hybrid key) and external-key hardware-custody records. Old
  X25519-only readers/identities reject v2/v3 with a clean version
  error. Recipient and signing secret keys live only in user-held
  identity files (written owner-only), never in the vault. Hardware key
  custody (`limnium keys bind --to enclave|cng|tpm`, `unbind`,
  `status`, #204) replaces software recipients with a version-3
  external-key recipient derived from a non-exportable device key
  (macOS Secure Enclave, Windows CNG platform TPM, Linux TPM 2.0) so a
  copied vault directory plus stale identity files no longer unwrap the
  master key; recovery from threshold shares is unchanged. See
  [docs/design/encryption.md](docs/design/encryption.md).
- **Manifest signing**: the default manifest signature is Ed25519 over
  the BLAKE3 digest of the thin manifest (`.limsig` v1); the opt-in
  ML-DSA-65 manifest profile (`limnium backup --ml-dsa` or
  `vault.toml` `signing.mldsa = true`, with an ML-DSA-65 signing key
  from `limnium key generate-signing --ml-dsa`) signs new snapshots
  with ML-DSA-65 in the scheme-tagged `.limsig` v2 layout. Ed25519
  manifests continue to verify during the transition, signers are
  pinned by scheme in `keys/signers.json`, and the default stays
  Ed25519. The engine's `signing-mldsa` feature is compiled in for the
  opt-in path only; the profile is never enabled by default.
- **Local daemon IPC**: `limniumd` listens on a local Unix socket /
  Windows named pipe only. There is no application-level login: the
  trust boundary is filesystem permissions. On Unix the socket is
  created owner-only (`0600`) regardless of umask, and the vault
  directory should be private to the user (`0700`).
- **`limnium serve` / agent**: HTTP/1.1 with per-client bearer tokens
  (constant-time comparison, required on every route except `/health`),
  append-only semantics, and per-host byte quotas. Optional in-process
  TLS (`--tls-cert`/`--tls-key`, rustls + pure-Rust RustCrypto
  provider) wraps every route; `--tls-client-ca` adds client-certificate
  (mTLS) verification at the handshake, and certificate/key/client-CA
  files are reloaded on change without restart (invalid updates keep
  the previous configuration and log a warning). Clients verify the
  server against the OS native trust store (no skip-verify switch) and
  can add a private/enterprise CA trust anchor with `--tls-ca <pem>`
  (validated; added in addition to the OS store) and present an mTLS
  client certificate with `--tls-client-cert`/`--tls-client-key`
  (validated pair; paths — never key contents — may be stored in
  `providers.json` or `targets.json`). Plain HTTP remains the
  default: bind to loopback/private networks or terminate TLS in a
  reverse proxy.
- **Supply chain**: pinned lockfile, license boundary (`cargo-deny`), CI
  on three OSes plus MSRV, `unsafe` denied with audited targeted
  allowances. The release workflow generates a CycloneDX SBOM
  (`scripts/validate-sbom.py` validates it), publishes checksums, and
  attests build provenance; independent rebuilds of Linux/Windows
  archives are compared by `.github/workflows/reproducibility.yml`. The
  SLSA target is documented but not formally assessed, signed release
  tags and Linux/Windows platform signing remain owner-gated, and the
  independent review is still required before 1.0 (see the threat model
  and [`docs/security/supply-chain.md`](docs/security/supply-chain.md)).

## Hardening defaults

- Air-gapped by default: snapshot, restore, verify, and prune never
  touch the network. Network access exists only for explicitly
  configured features (`serve`, `agent` / remote restore, HTTP provider
  endpoints).
- `serve` binds `127.0.0.1:7878` by default; keep it on loopback or a
  private interface, and use in-process TLS (`--tls-cert`/`--tls-key`,
  optionally `--tls-client-ca` for mTLS) or a TLS reverse proxy for any
  untrusted network.
- Run `limniumd` as the logged-in user (never root) and keep the vault,
  key, and identity files in private directories.
- Configure manifest signing (`--signing-key`) and keep the signing key
  and recipient identity files offline/separate from the vault. For
  post-quantum protection, opt in explicitly: generate hybrid
  identities (`limnium key generate --pq`), rotate with
  `limnium key rotate --pq --recipient <mlkem768-x25519:hex> ...`, and
  enable the ML-DSA-65 manifest profile (`signing.mldsa = true` /
  `--ml-dsa` with an ML-DSA-65 signing key).
- Use `--fidelity strict` when metadata exactness matters; verify
  restores with `limnium verify`.
- For ransomware resistance, keep an offsite/immutable copy (append-only
  `limnium serve`, or an Object Lock bucket for snapshot manifests) and
  do not let the backup client's credentials delete objects.

## Fuzzing

Every parser that consumes bytes Limnium does not control — WebDAV
`PROPFIND` requests and multistatus replies, HTTP status lines, headers
and chunked bodies, SSH identification lines and `KEXINIT` payloads, SFTP
packets, `ssh_config`, bandwidth pause windows, the Matroska/ISOBMFF/TIFF
and audio headers behind perceptual hashing, `policy.json`, and catalog
anchors — is reachable through `limnium_core::untrusted` and fuzzed
nightly on Linux and macOS by [`.github/workflows/fuzz.yml`](.github/workflows/fuzz.yml)
(`fuzz/`, see [`fuzz/README.md`](fuzz/README.md)). A failing run attaches
the libFuzzer artifact; reproduce it with
`cargo +nightly fuzz run <target> fuzz/artifacts/<file>` and triage it
like any other vulnerability under this policy. Fuzz targets use no
`unsafe`; the workspace keeps `unsafe_code = "deny"`.

## Pre-1.0 security gates

Before the 1.0 release:

- an independent third-party security review / penetration test is
  required (plan, scope, control matrix, and evidence pack recorded in
  [`docs/security/audit-readiness.md`](docs/security/audit-readiness.md),
  with the publication template in
  [`docs/security/audit-report-template.md`](docs/security/audit-report-template.md)),
  with critical/high findings fixed and verified; **this review has not
  been performed yet**;
- the release pipeline must publish a CycloneDX SBOM for the workspace
  and binaries, sign release artifacts (and tags) with verifiable
  provenance, and record reproducible-build checks (mechanical
  controls are in [`docs/security/supply-chain.md`](docs/security/supply-chain.md);
  signed tags and platform signing remain owner-gated).

These gates are tracked in
[`docs/security/threat-model.md`](docs/security/threat-model.md#11-pre-10-security-review-and-release-integrity-gates).
