---
name: Good first issue
about: A well-scoped, self-contained starter task
title: "[good first issue] "
labels: good first issue
---

## Goal

<!-- One or two sentences describing the outcome. -->

## Context

<!-- Why this matters, links to docs/related issues. -->

## Files / areas

<!-- e.g. docs/trust/, scripts/, limnium-cli/src/... -->

## Acceptance criteria

- [ ] Behavior implemented and tested (or docs updated and checked)
- [ ] `cargo fmt --all -- --check` and clippy (if Rust changed)
- [ ] Relevant docs updated (`docs/`, `README.md`, locales if a top-level CLI about changed)
- [ ] No fabricated claims / no `.claude/` state / no AI attribution

## Notes for contributors

- Read `CONTRIBUTING.md` and `CLAUDE.md` first.
- Branch from `main`, open a PR (never push to `main` or tags).
- Tests use real instances/fixtures, not doubles.
- Security issues are private: follow `SECURITY.md`, never open a public issue.
