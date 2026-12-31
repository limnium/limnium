# Press kit and release-notes templates

Templates for media outreach and release communication. Outbound
messages, embargoes, and any quote attributed to a maintainer are
owner-gated: draft, review the exact text with the owner, and send only
after approval. No fabricated customers, audits, certifications, or
benchmark numbers.

## Limnium boilerplate (verified facts only)

> Limnium is an open-source (Apache-2.0) backup and multi-tier access
> system for macOS, Windows, and Linux. It stores encrypted,
> content-addressed snapshots in a flat vault, verifies data with
> BLAKE3- and Merkle-based integrity checks plus Reed-Solomon parity,
> and restores any file from any snapshot. Limnium is air-gapped by
> default and collects no telemetry. The project is pre-1.0; an
> independent security audit is planned but has not been completed, and
> no compliance certifications are claimed.

Keep this paragraph in sync with `docs/trust/whitepaper.md` and
`docs/security/threat-model.md`; do not add claims that are not there.

## Key facts sheet

| Fact | Source |
|---|---|
| License | Apache-2.0 (`LICENSE`) |
| Platforms | macOS 14+, Windows, Linux (CLI, daemon, GPUI app) |
| Current version | workspace `Cargo.toml` (pre-1.0, 0.1.x) |
| Repositories | `limnium/limnium` (product), `limnifs/limnifs` (engine) |
| Security policy | `SECURITY.md`; private reporting via GitHub advisories |
| Cryptography | `docs/design/encryption.md`, `docs/trust/whitepaper.md` |
| Benchmarks | `bench/SCORECARD.md` + `bench/results/` (committed runs only) |
| Supply chain | `docs/security/supply-chain.md` (SBOM, provenance, reproducible builds) |
| Compliance posture | `docs/compliance.md` (self-assessment mappings; no certifications) |
| Audit status | **Not yet performed** — `docs/security/audit-readiness.md` |
| Media contact | GitHub repository (open an issue for press inquiries); a direct press email is owner-gated and not published |

## Press release template

```text
FOR IMMEDIATE RELEASE | [date — owner-approved]

Limnium releases version X.Y.Z
[One factual sentence on what changed; link the release notes.]

[Two or three factual paragraphs: capability, availability, verification
evidence (checksums, SBOM, provenance, reproducible-build report).]

"Optional approved quote from the project owner or a consenting partner."

About Limnium
[Use the boilerplate above.]

Links
- Repository: https://github.com/limnium/limnium
- Release notes: [GitHub release URL]
- Security whitepaper: [rendered whitepaper URL / repo path]
- Benchmarks: [scorecard URL]
- Media contact: [owner-approved channel]
```

## Release notes template

```markdown
# Limnium X.Y.Z

Released: YYYY-MM-DD · commit `[sha]` · tag `vX.Y.Z` (owner-created)

## Highlights
- [User-visible change, with issue/PR link]

## Added
-

## Changed
-

## Fixed
-

## Security
- [Advisories fixed, if any — link GHSA/CVE; otherwise state "No known
  security fixes in this release."]

## Verification
- Checksums: `SHA256SUMS`, `SHA256SUMS-linux`, `SHA256SUMS-windows`
- SBOM: `sbom.cyclonedx.json` (validated; attested with build provenance)
- Verify: `gh attestation verify <artifact> --repo limnium/limnium`
- Reproducible build: [report link / workflow run, or "not run for this release"]
- macOS: signed + notarized; Linux/Windows: unsigned (checksums + attestation)

## Known issues / limitations
- [Link to open issues or threat-model gaps]

## Upgrade notes
- [Breaking changes, if any; format compatibility fixture link]
```

## Transparency report template

See [`transparency-report-template.md`](transparency-report-template.md).
Publish only owner-approved sections; include security advisories,
release/integrity statistics, and incidents honestly.

## Review checklist before any external post

- [ ] Every number links to a committed result or public artifact.
- [ ] No claim of completed audit, certification, or customer without
  proof/consent.
- [ ] No personal data, secrets, or internal notes (including agent
  memory files) in the text.
- [ ] Owner approved the exact wording and channel.
- [ ] Press contact/quote approved by the named person.
