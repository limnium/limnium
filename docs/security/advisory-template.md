# GitHub Security Advisory / CVE draft template

> Use this template for private GitHub Security Advisory drafts and (when
> warranted) CVE requests. Fill every field from verified facts; do not
> publish while the report is embargoed. The owner must approve the exact
> published text before it goes public. Remove this note and all
> bracketed placeholders before publishing.

## Advisory metadata

| Field | Value |
|---|---|
| Advisory ID | GHSA-`xxxx-xxxx-xxxx` *(assigned by GitHub)* |
| CVE | *(requested via GitHub CNA; write `None` if not warranted)* |
| Title | `[component]: [impact in one line]` |
| Severity | `Critical` / `High` / `Medium` / `Low` — CVSS v4.0 `X.X` (`CVSS:4.0/...`) |
| Affected versions | `>= 0.x.y, < 0.x.z` *(use exact crate/release versions)* |
| Patched versions | `0.x.z` |
| Weakness (CWE) | CWE-`NNN` |
| Reported by | `@handle` (or `Anonymous`) |
| Fix commit(s) / PR | `<sha>` / `#<pr>` (link in the private advisory only until published) |
| Published | `YYYY-MM-DD` |

## Summary

One or two sentences stating what is wrong and what an attacker can do.

## Impact

- **Who is affected:** *(e.g. vaults created with `--per-drop-keys`;
  `limnium serve` on a specific configuration)*
- **What an attacker can achieve:** *(confidentiality / integrity /
  availability impact, prerequisites, user interaction)*
- **What is not affected:** *(explicitly state scope limits so readers
  do not over- or under-react)*

## Affected components

- Crate/binary and version range.
- Configuration or feature flag required.

## Technical details

Root cause, relevant code path, and why the mitigation/data flow fails.
Include reproduction steps or a minimal proof of concept that does not
touch other people's data. If publishing reduced details, state what was
redacted and why.

## Proof of concept

```sh
# Minimal, non-destructive reproduction against a temporary vault.
```

## Workarounds / mitigations

- *(e.g. upgrade to a patched version; disable a feature; rotate a key;
  verify a specific artifact)*

## Fix

What changed (commit/PR), why it closes the issue, and the regression
test added.

## Verification

How a user can verify the fix (release/checksum/attestation link,
verification command, test name).

## Credits and references

- Reporter credit (unless declined).
- Related advisory / threat-model entry / upstream issue.
- Release notes link.

## Timeline

| Date (UTC) | Event |
|---|---|
| `YYYY-MM-DD` | Report received privately |
| `YYYY-MM-DD` | Triage and severity assessment completed |
| `YYYY-MM-DD` | Fix merged and regression test added |
| `YYYY-MM-DD` | Patched release published |
| `YYYY-MM-DD` | Advisory published |
