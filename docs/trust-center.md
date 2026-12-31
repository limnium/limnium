# Limnium trust center (public source)

This is the repository source for the public trust center. The website
(`limnium.github.io`) mirrors the status table and links below; the
documents here are canonical. Every row states what exists today —
nothing claims a completed audit, certification, or customer.

## Security status

| Item | Status | Evidence |
|---|---|---|
| Threat model and trust boundaries | Public | [`docs/security/threat-model.md`](security/threat-model.md) |
| Independent security audit / pen test | **Not yet performed** (owner-gated engagement; readiness pack prepared) | [`docs/security/audit-readiness.md`](security/audit-readiness.md), report template [`docs/security/audit-report-template.md`](security/audit-report-template.md) |
| Vulnerability disclosure policy | Published | [`SECURITY.md`](../SECURITY.md), [`docs/security/vulnerability-disclosure.md`](security/vulnerability-disclosure.md), [`.well-known/security.txt`](../.well-known/security.txt) |
| Advisory process and templates | Documented | [`docs/security/advisory-template.md`](security/advisory-template.md) |
| SBOM (CycloneDX) | Generated in release (pinned `syft`), validated, checksummed, attested; deterministic dry-run generator | [`docs/security/supply-chain.md`](security/supply-chain.md) §2 |
| Build provenance (Sigstore) | Produced by the release workflow for release artifacts | [`docs/security/supply-chain.md`](security/supply-chain.md) §3, [`docs/release.md`](release.md) |
| Reproducible builds | Verification workflow for Linux/Windows archives; Mach-O payload comparison for macOS | [`docs/release.md`](release.md#reproducible-builds) |
| SLSA assessment | Target documented (Build L3); **not formally assessed** | [`docs/security/supply-chain.md`](security/supply-chain.md) §3 |
| Compliance evidence | `limnium compliance report` / `limnium compliance pack` and control mappings; **no certifications claimed** | [`docs/compliance.md`](compliance.md) |
| AI model provenance (opt-in) | Pinned revision + SHA-256; no model bundled or downloaded by default | [`docs/security/supply-chain.md`](security/supply-chain.md) §6 |
| Benchmark methodology and committed results | Published with committed JSON, honest skipped entries | [`bench/results/README.md`](../bench/results/README.md) |
| Encryption design and formats | Public | [`docs/design/encryption.md`](design/encryption.md), [`docs/verifiable-storage.md`](verifiable-storage.md) |
| Known gaps and accepted risks | Public | [`docs/security/threat-model.md`](security/threat-model.md) §10–§11 |

## Reporting a vulnerability

Use GitHub private vulnerability reporting:
<https://github.com/limnium/limnium/security/advisories/new>. Do not open
a public issue, discussion, or pull request. Response targets and the
coordinated disclosure process are in [`SECURITY.md`](../SECURITY.md).

## What we do not claim

- No independent security audit or penetration test has been completed.
- No SOC 2, ISO 27001, NIS2, DORA, GDPR, or EU AI Act certification or
  attestation has been issued. Compliance packs are self-generated
  evidence bundles that state gaps explicitly; they are not an audit
  opinion.
- No customer case studies, analyst rankings, or benchmark numbers are
  fabricated; unmeasured tools are reported as skipped.

## Owner-gated items

The following require the repository owner and are deliberately not
automated: contracting and publishing the independent audit, signed
release tags, Linux/Windows platform code signing, branch-protection
settings, external announcements/PR, and mirroring
`.well-known/security.txt` / this page into the website repository.
