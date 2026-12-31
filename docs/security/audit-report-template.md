# Independent security review report (publication template)

> **Status: NOT YET PERFORMED.** This file is a template. Do not fill
> it in, publish it, or link it as a completed audit until an external
> auditor has delivered the actual report and the owner has approved the
> published wording. The project's current status is "Independent
> security review pending" (see `docs/security/audit-readiness.md`).

## Publication checklist (complete before publishing)

- [ ] The auditor's final report (or approved executive summary) exists
      as a file or immutable link.
- [ ] The owner approved the exact published text.
- [ ] Every field below comes from the delivered report; no expected
      results, no assumptions, no invented findings or dates.
- [ ] Open findings are listed with severity and status; accepted risks
      are signed off in writing.
- [ ] `SECURITY.md`, `docs/security/audit-readiness.md`, and
      `docs/security/threat-model.md` §11 are updated to reference the
      published report (and the §11 checkbox ticked).
- [ ] The trust center page links to the published report.

## Report fields

| Field | Value |
|---|---|
| Auditor / firm | *(from engagement)* |
| Auditor contact / attestation signer | *(from engagement)* |
| Audit type | *(security review / penetration test / both)* |
| Scope commit or tag | *(exact commit SHA / release tag)* |
| Scope summary | *(from report — see readiness pack §2 for the offered scope)* |
| Out of scope | *(from report)* |
| Start and end dates | *(from report)* |
| Report version / classification | *(from report)* |
| Published document | *(URL or committed path, added only after approval)* |
| Summary | *(one paragraph from the report)* |

## Findings summary

Use the report's own severities. If the report has no findings in a
category, say so explicitly — do not leave the row blank and do not
infer a clean result.

| Severity | Total | Fixed & re-tested | Accepted (written) | Open |
|---|---|---|---|---|
| Critical | | | | |
| High | | | | |
| Medium | | | | |
| Low / informational | | | | |

## Findings detail

For each finding reported by the auditor:

### FINDING-<id>: <title>

- **Severity:** *(from report)*
- **Component / scope area:** *(from report)*
- **Status:** fixed / accepted / open
- **Affected versions:** *(from report)*
- **Description:** *(from report, redacted only where publication
  requires it; note the redaction)*
- **Remediation:** *(what changed, with commit/PR references and
  regression tests)*
- **Verification:** *(re-test evidence from the auditor or reproducer
  commands)*

## Auditor attestation

*(Quote or link the auditor's attestation letter/summary exactly as
provided. Do not paraphrase it into a stronger claim than it makes.)*

## Project response

- Release containing the fixes: *(version/tag — owner-gated)*
- Advisory(s): *(GHSA/CVE links, if any — see
  `docs/security/advisory-template.md`)*
- Residual risks accepted: *(list or link to threat-model §10)*
