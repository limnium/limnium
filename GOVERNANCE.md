# Limnium governance

Limnium is an open-source project (Apache-2.0) with a maintainer model.

## Roles

- **Owner:** holds final decision authority for releases, version
  numbers, tags, licensing, security disclosure publication, external
  communications (press, analysts, design partners), repository
  settings (branch protection, signing), and any certification or audit
  engagement. Owner-gated actions are marked as such in issues and docs.
- **Maintainers:** triage issues, review and merge pull requests that
  meet the engineering laws in `CLAUDE.md` and the contribution rules in
  `CONTRIBUTING.md`, and maintain CI and documentation.
- **Contributors:** anyone submitting issues, docs, tests, or code under
  the contribution guidelines.
- **Security reporters:** coordinated privately through GitHub private
  vulnerability reporting (`SECURITY.md`); credited in advisories unless
  they prefer otherwise.

## Decision process

- Technical decisions are proposed and discussed in public issues or
  pull requests; rationale is recorded in the issue/PR and, for durable
  design changes, in `docs/` or the threat model.
- Consensus among maintainers is preferred; the owner decides when
  there is disagreement or when an owner-gated decision is required.
- Security-sensitive changes follow `SECURITY.md` and are fixed with
  regression tests; advisories are published after the owner approves
  the exact text.
- Roadmap priorities live in the public issue tree (#1 umbrella and
  tracked program issues). Nothing is committed to a release date
  without owner approval.

## Releases and versions

- Version numbers, release tags, and publishing are the owner's
  decision. Automation never creates or pushes tags.
- Releases flow through the repository release workflow (checksums, SBOM,
  provenance attestations, reproducible-build verification) and follow
  `docs/release.md`.

## Licensing, CLA, and conduct

- Code and documentation are licensed under Apache-2.0. Contributions
  are accepted inbound = outbound; no separate CLA is required today.
- Be respectful and constructive in issues, reviews, and discussions;
  do not include personal data, secrets, or private notes in public
  channels. Good-faith security research is covered by the safe harbor
  in `SECURITY.md`.
