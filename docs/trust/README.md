# Trust, transparency, and community kit

Public evidence and templates for trust, distribution, and community
programs. Everything here is honest about status: no independent audit
has been completed, no certifications or customers are claimed, and
benchmarks come only from committed runs with skipped tools disclosed.

| Document | Purpose |
|---|---|
| [`whitepaper.md`](whitepaper.md) / [`whitepaper.html`](whitepaper.html) | Security and trust whitepaper (generated deterministically from Markdown) |
| [`benchmark-methodology.md`](benchmark-methodology.md) | Reproducible benchmark methodology and quarterly refresh checklist |
| [`../../bench/SCORECARD.md`](../../bench/SCORECARD.md) | Public benchmark scorecard generated from committed results |
| [`design-partner-program.md`](design-partner-program.md) | Design-partner recruitment, onboarding, feedback, and consent runbook |
| [`case-study-template.md`](case-study-template.md) | Case-study/testimonial template + illustrative (non-customer) scenarios for the five audiences |
| [`analyst-briefing.md`](analyst-briefing.md) | Gartner/IDC/Forrester/GigaOm-style briefing pack and capability matrix |
| [`press-kit.md`](press-kit.md) | Boilerplate, press release + release-notes templates, media checklist |
| [`transparency-report-template.md`](transparency-report-template.md) | Transparency report template (advisories, supply chain, incidents) |
| [`community.md`](community.md) | Tutorials, migration guides, demo labs, contribution/governance/CLA pointers |

Related security documents live in `docs/security/` (threat model, audit
readiness pack, supply chain, disclosure policy) and `docs/compliance.md`
(control mappings + evidence packs).

## Honest claims policy

- Never publish a completed audit, certification, customer, analyst
  ranking, or benchmark number that is not backed by a real artifact or
  committed run.
- Templates and illustrative scenarios are labeled as such and must not
  be presented as real customers.
- External posts, releases, analyst briefings, and press contact are
  owner-gated: draft and route for approval before sending.
- Do not leak private notes, personal data, or secrets into any
  public artifact.

## Checks

`scripts/check-trust-kit.py` validates the kit (required docs, honesty
markers, scorecard/whitepaper freshness) and runs in
`.github/workflows/trust.yml` together with
`bench/scorecard.py --check` and `scripts/build-whitepaper.py --check`.
