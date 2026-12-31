# Transparency report template

> **Status: TEMPLATE.** Fill from verified records only (GitHub security
> advisories, release/workflow history, incident notes). Never publish a
> section you cannot source. Owner approves the exact text before
> publication. Limnium collects no telemetry, so we do not report user
> uptime or usage metrics.

## Reporting period

`YYYY-MM-DD` to `YYYY-MM-DD` · prepared by `[maintainer]` · approved by
`[owner]` on `[date]`

## Security advisories

| Advisory | Component | Severity (CVSS) | Affected | Fixed in | Status | Credit |
|---|---|---|---|---|---|---|
| *(GHSA/CVE links)* | | | | | published / embargoed / none | |

- Reports received privately: `[N]`
- Confirmed vulnerabilities fixed: `[N]` (critical `[n]`, high `[n]`,
  medium `[n]`, low `[n]`)
- Reports closed as not-a-vulnerability / out of scope: `[N]`
- Median time to acknowledge / fix: `[days]` (targets: 3 business days
  acknowledge, 10 business days triage, 30 days fix critical/high, 90
  days coordinated disclosure — see `SECURITY.md`)

If there were no advisories, state "No security advisories were
published in this period" — do not imply the absence of vulnerabilities.

## Dependency and supply-chain

- RustSec advisories triaged: `[N]` (ignored with reason: `[N]`; see
  `deny.toml` and `scripts/rustsec-triage.py`).
- SBOM generated and validated for releases: `[versions]`.
- Build-provenance attestations published: `[versions]`.
- Reproducible-build verification reports: `[workflow run links]` or
  "not run for releases in this period".
- Dependency-review / Scorecard findings: `[summary or link]`.

## Incidents

Template for each incident affecting Limnium infrastructure
(repositories, release pipeline, website). Technical incidents inside a
user's vault (e.g. a failed verify) are local and not reported here.

### INC-YYYY-NN: `[title]`

- **Date / duration:** `[start — end, UTC]`
- **What happened:** `[factual description]`
- **Impact:** `[what was affected; explicitly say what was not]`
- **Detection:** `[how it was found]`
- **Response:** `[containment, remediation, timeline]`
- **Follow-up:** `[issues/PRs, advisory links, preventive changes]`
- **User action required:** `[e.g. rotate a token / upgrade version]` or
  "None"

If there were no incidents, state "No incidents were recorded in this
period."

## Release and integrity

| Version | Date | SBOM | Provenance | Reproducible report | Notes |
|---|---|---|---|---|---|
| `X.Y.Z` | | yes/no | yes/no | link / not run | |

## Transparency commitments and limits

- No telemetry or user analytics are collected by Limnium; this report
  covers security disclosures, supply-chain controls, and incidents
  affecting project-managed infrastructure, not user vault usage.
- No independent security audit, SOC 2, ISO 27001, or other
  certification is claimed unless a real report is linked.
- Benchmark numbers are published only from committed runs
  (`bench/SCORECARD.md`); unmeasured items remain marked as skipped.

## Verification

- Advisories: <https://github.com/limnium/limnium/security/advisories>
- Release artifacts and attestations: GitHub Releases +
  `gh attestation verify`
- Supply chain controls: `docs/security/supply-chain.md`
