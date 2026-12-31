# Community, tutorials, and contribution program

This page collects the community-facing material: tutorials and
quickstarts by audience, migration guides, demo labs, contribution and
governance basics, and good-first-issue templates.

## Tutorials and quickstarts by audience

| Audience | Start here | Then |
|---|---|---|
| Personal / creators | `README.md` Quickstart + `docs/icloud.md` (device/Photos/continuous sync) | `docs/retention-tiers.md`, `docs/universal-restore.md`, `docs/recovery-media` via `limnium recovery` |
| Developers / homelab | `README.md` Quickstart, `docs/policy.md`, `docs/providers.md` | `docs/multi-host.md`, `docs/replication.md`, `docs/serve-ui.md`, `limnium --help` / `limnium completions` |
| SMB / IT | `docs/use-cases.md`, `docs/onboarding-alerts-diagnostics.md`, `docs/compliance.md` | `docs/ransomware.md` (WORM/holds), `limnium compliance report`, `limnium drill` |
| Regulated / sovereign | `docs/air-gap.md`, `docs/compliance.md`, `docs/verifiable-storage.md` | `limnium residency`, `limnium compliance pack --framework ...`, `docs/security/audit-readiness.md` |
| Archives / long-term | `docs/retention-tiers.md`, `docs/verifiable-storage.md`, `docs/universal-restore.md` | `limnium tier`, `limnium repair`, `limnium drill`, `scripts/format-fixture.sh` |

## Migration guides

- `docs/migration.md` — restic, borg, and Time Machine attach/import.
- `docs/time-machine.md` — Time Machine backups and migration.
- `docs/icloud.md` — replacing iCloud Photos/device backup workflows.
- `docs/consolidate` workflow in `README.md` — recovering from multiple
  partial sources.

## Demo scripts and labs

Suggested reproducible labs (run against temporary vaults; no cloud
account required):

1. **First backup and restore** — `limnium init --recipient ...`,
   `limnium backup <dir>`, `limnium verify`, `limnium restore latest --to <dest>`.
2. **Incremental and dedup** — modify a few files, back up again, compare
   `limnium status` reduction and `limnium verify --json`.
3. **Verify, drill, and repair** — `limnium verify --frames --sample 64`,
   `limnium drill`, `limnium parity create`, simulate a bad shard and
   `limnium repair`.
4. **Ransomware resistance** — `limnium hold add <seq>`, `limnium worm audit`,
   `limnium anchor sign --out offsite.json`, `limnium anchor verify --file`.
5. **Compliance evidence** — `limnium compliance report --sign`,
   `limnium compliance pack --framework iso27001 --sign`,
   `limnium compliance verify-pack`.
6. **Residency and DSR** — `limnium residency apply`, `residency check --strict`,
   `limnium dsr search|export|delete` on a per-drop-key vault.
7. **Remote serve/agent** — `limnium serve` on loopback with TLS, an
   agent push from a second vault, scoped share tokens.
8. **Recovery** — `limnium recovery plan`, `limnium recovery media`,
   verify the kit, restore on a clean directory.

See the corresponding `docs/*.md` pages and CLI tests under
`limnium-cli/tests/` for exact flags.

## Contribution guide

- Read `CLAUDE.md` (engineering laws), `SECURITY.md` (vulnerability
  reporting — never a public issue for a suspected vulnerability), and
  `CONTRIBUTING.md` at the repository root.
- Every change goes through a pull request from a topic branch; never
  commit or push to `main`, never push tags.
- Build and test locally: `cargo fmt --all -- --check`,
  `cargo clippy --workspace --exclude limnium-app --all-targets --all-features -- -D warnings`,
  `cargo test --workspace --exclude limnium-app`,
  `cargo deny check` (pure Rust, MSRV 1.85, no new C dependencies).
- Documentation, tests, and changelog/release notes accompany behaviour
  changes. New CLI commands must have tests, docs, and locale entries
  when their top-level `about` is localized.
- Be honest: no fabricated benchmarks, customers, audits, or claims.

## Governance

See `GOVERNANCE.md`: the repository owner is the final decision-maker
for releases, versions, external communications, and licensing;
maintainers review and merge PRs; decisions are recorded in issues/PRs.

## Licensing and CLA policy

Limnium is licensed under Apache-2.0. Contributions are accepted under
the repository's license on an inbound = outbound basis; no separate
contributor license agreement is currently required. If the owner later
adopts a CLA or DCO requirement, it will be published in
`CONTRIBUTING.md` and this page before it is enforced. Never add AI or
automation co-author trailers or attribution to commits or PRs.

## Good-first issues

Use `.github/ISSUE_TEMPLATE/good-first-issue.md` when filing a
well-scoped starter task: include the goal, files/areas involved,
acceptance criteria, test plan, and any owner-gated considerations.
Good first issues should be self-contained, non-destructive, and
reviewable in one sitting; see `docs/trust/` for docs-only examples.
