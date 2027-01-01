# Contributing to Limnium

Thanks for helping build Limnium. The full engineering laws live in
`CLAUDE.md`; this file summarizes the contribution process.

## Ground rules

- **Branch → pull request only.** Never commit or push to `main`, never
  push tags. Version numbers and releases are the owner's decision.
- **Review before merge.** Every change needs a PR with a clear
  description and green CI (`fmt`, clippy pedantic `-D warnings`, tests
  on macOS/Linux/Windows, MSRV 1.91, `cargo-deny`, plus the assurance
  and trust checks where relevant).
- **Pure Rust, no C dependencies.** MSRV 1.91, `unsafe_code = "deny"`
  with narrow audited allowances only where unavoidable. Network access
  is opt-in; no telemetry.
- **Determinism.** Identical inputs produce identical bytes; honor
  `SOURCE_DATE_EPOCH`; no unkeyed iteration order in outputs.
- **Tests and docs.** Add tests for behavior changes and update the
  relevant `docs/` page, CLI help/locales (when a top-level command's
  `about` changes), and release notes.
- **No fabricated evidence.** Never claim an audit, certification,
  customer, or benchmark result that is not backed by a real artifact
  or committed run. Benchmarks list skipped tools honestly; security
  claims point to the threat model and tests.
- **Vulnerabilities are private.** Do not open a public issue or PR for
  a suspected vulnerability; follow `SECURITY.md`.

## Development quickstart

```sh
export PATH="$HOME/.cargo/bin:$PATH"   # rustup toolchain as pinned in rust-toolchain.toml
cargo build --workspace                # limnium-app (GPUI) is macOS-first
cargo fmt --all -- --check
cargo clippy --workspace --exclude limnium-app --all-targets --all-features -- -D warnings
cargo test --workspace --exclude limnium-app
cargo deny check
python3 scripts/check-trust-kit.py     # docs/bench/trust kit checks
```

Use a private `CARGO_HOME` or the default toolchain cache as documented
in the repository instructions. Keep builds targeted on busy machines.

## Commit and PR hygiene

- Stage explicit file paths only (never `git add -A` / `git add .`);
  verify `git diff --cached --name-only` contains no `.claude/` state
  and only intended files.
- Do not add AI/automation attribution (`Co-authored-by`, "Generated
  with ...", bot identities). Author with your real git identity.
- PR descriptions should start with `Closes #N.` when applicable, state
  what changed, verification evidence, and any owner-gated gaps.
- Use `--body-file` for PR/issue bodies containing code or backticks.

## Licensing and CLA

Limnium is Apache-2.0. By contributing, you agree your contribution is
licensed under Apache-2.0 (inbound = outbound). No separate CLA is
currently required; if the owner adopts one it will be documented here
and in `docs/trust/community.md` before enforcement.

## Governance and community

See `GOVERNANCE.md` and `docs/trust/community.md` (tutorials, migration
guides, demo labs, good-first-issue template).

## Reporting security issues

See `SECURITY.md`: use GitHub private vulnerability reporting
(<https://github.com/limnium/limnium/security/advisories/new>). Never
open a public issue, discussion, or PR for suspected vulnerabilities.
