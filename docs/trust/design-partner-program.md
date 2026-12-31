# Design-partner program runbook

The design-partner program pairs Limnium's maintainers with a small
number of real users across the five audiences so that product decisions
and public evidence are grounded in genuine use — never in invented
customers.

> **Honesty rule.** No participant is described as a customer, endorser,
> or case study unless they gave explicit written consent to the exact
> published text. Until then, use the illustrative scenarios in
> [`case-study-template.md`](case-study-template.md), which are clearly
> marked as non-customer examples.

## The five audiences

| Audience | Typical setup | What to learn | Reference scenario |
|---|---|---|---|
| Personal / creators | One Mac or PC, external drive + cloud | Time to first restore, photos/video libraries, iCloud/Time Machine replacement, UX friction | Personal archive (illustrative) |
| Developers / homelab | Linux/macOS servers, NAS, Docker, Git/LFS, big build artifacts | CLI automation, daemon/IPC, remote `serve`/`agent`, key handling, CI/container workflows | Homelab + dev workstation (illustrative) |
| SMB / IT | Mixed macOS/Windows, NAS/object storage, compliance-lite needs | Fleet onboarding, alerting, retention/holds, audit evidence, backup verification | Small team shared drive (illustrative) |
| Regulated / sovereign | EU public sector or regulated SMB, air-gap or in-region object storage | Residency policy, air-gap export, WORM/Object Lock, compliance packs, audit readiness | Regulated EU team (illustrative) |
| Archives / long-term | Large cold archives, tapes/offline media, provenance | Long-term restore, parity repair, verification at scale, format stability | Multi-year archive (illustrative) |

## Recruitment and onboarding

1. **Recruit deliberately** from public issue trackers, community
   channels, and direct outreach. Record the audience, environment, and
   consent status (no personal data in public repositories).
2. **Onboarding call (30–45 min):** set up a vault with their data (or a
   representative copy), agree what feedback is useful, and explain the
   no-telemetry/air-gap defaults and the known limitations in the
   threat model and whitepaper.
3. **Shared feedback channel:** a private channel or scheduled check-in.
   Never ask partners to paste secrets or production data; use
   `limnium diagnostics` (redacted) and temporary test vaults.
4. **Feedback cadence:** week 1 (setup + first restore), week 4 (policy,
   retention, verification), week 12 (recovery drill and review).
5. **Exit:** a short debrief; opt-in to continue or be referenced with
   written consent.

## Feedback capture

Track feedback in issues (public, sanitized) or private notes with:

- audience and environment summary (no names, no paths, no secrets);
- task attempted and outcome (worked / friction / broken);
- severity for the user and link to an existing issue if any;
- whether it changes docs, UX, or roadmap priority.

Do not publish partner identities, data, or quotes without written
consent. Do not use partner feedback as a marketing claim without the
same consent.

## Turning feedback into evidence

- Bugs/regressions → GitHub issue with a minimal reproduction; fix with
  a regression test.
- Docs gaps → tutorial/quickstart update under `docs/`.
- Verified deployment stories → optional case study or testimonial using
  [`case-study-template.md`](case-study-template.md); mark the consent
  level (named, anonymized, or not published) and the exact approval.
- Benchmark partnerships → run `bench/vault-bench.py` with the partner's
  consent and publish only sanitized, reproducible results via
  [`benchmark-methodology.md`](benchmark-methodology.md).

## Outreach and communications checklist

- [ ] Audience and scenario selected.
- [ ] Recruitment message approved by the owner before sending.
- [ ] Partner consent recorded (scope: feedback only, anonymized, named).
- [ ] Any public artifact reviewed by the partner and the owner.
- [ ] No unverified customer, audit, certification, or benchmark claim
  added to docs, website, or press material.
