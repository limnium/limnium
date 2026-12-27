# Signed compliance report (#210)

All the evidence an auditor asks for already lives in the vault — the
signed WORM audit chain, the verify-coverage ledger, legal holds, the
retention policy, snapshot cadence, and the catalog anchor. `limnium
compliance` gathers and cross-checks that evidence into one typed
document, names the policy it was evaluated against, signs it with the
vault's Ed25519 identity, and verifies it later — recomputing the summary
from the live vault and listing every value that drifted since.

```sh
limnium compliance report --period 90d --out report.json \
  --markdown report.md --pdf report.pdf --sign            # gather + sign
limnium compliance verify report.json                      # signature + drift
```

The report reads `catalog.json`, `daemon.json`, `policy.json`,
`health.json`, `coverage.json`, `worm-lock.json`, and
`catalog.anchor.json` **without opening (or locking) the vault**, so it
can be produced while `limniumd` is running. It is a direct-only command
(no `--daemon`): it never changes vault state, except that `--sign` pins
the signing key in `keys/signers.json` exactly like manifest and anchor
signing do.

## What the report contains

| Section               | Source of truth                                        | Contents |
|-----------------------|--------------------------------------------------------|----------|
| `policy`              | `policy.json`, or the in-memory migration of legacy configs | name, origin (`file` / `migrated`), BLAKE3 digest of the resolved policy JSON, RPO, GFS/keep-latest/path-rule summary, WORM mode + retention days, provider count |
| `snapshots`           | `catalog.json`                                         | total, in-period count, highest/latest sequence, signed counts, logical bytes in period, widest gap between consecutive snapshots (carry-in from the last snapshot before the period), newest 500 in-period sequence numbers |
| `rpo`                 | derived from `catalog.json` + policy RPO               | newest-snapshot age at report time, widest gap, `within_target` (age ≤ 1 RPO), `at_risk` (age or gap > 2 RPOs — the daemon's own threshold) |
| `holds`               | `daemon.json` `retention.hold`                         | held sequence numbers and any that no longer resolve to a catalog entry |
| `integrity.coverage`  | `coverage.json`                                        | accumulated verify coverage (`verified ∩ live universe / live universe`), drops ever verified, ledger update time |
| `integrity.health`    | `health.json`                                          | last verify/scrub run (verified, failed, sampled, plaintext bytes, mode) and the last frame-level audit |
| `integrity.worm`      | `worm-lock.json` + policy `worm`                       | lock mode, active/expired locks, audit-chain entry and signed-entry counts, chain validity, legacy flag, head hash, warnings |
| `integrity.anchor`    | `catalog.anchor.json` + `catalog.json`                 | presence, rollback status (`fresh`/`ahead`/`rollback`/`modified`), signature validity, signer, digests, counts |
| `integrity.trusted_signers` | `keys/signers.json`                             | number of pinned trusted signer keys |

### Checks

Every check carries a stable id, a status (`pass` / `warn` / `fail`),
and a human detail; `overall` is the worst status.

| Id                        | Pass when | Warn when | Fail when |
|---------------------------|-----------|-----------|-----------|
| `policy.defined`          | `policy.json` exists | evidence was evaluated against the policy migrated in memory from legacy configs (`limnium policy apply` pins it) | — |
| `retention.configured`    | any GFS bucket, keep-latest, or path rule is set | nothing is set (snapshots kept until pruned manually) | — |
| `holds.resolvable`        | no holds, or every hold names a catalog snapshot | — | a hold refers to a snapshot that is no longer in the catalog |
| `integrity.verify_coverage` | coverage ledger shows 100% (or an empty universe) and the last run had no failures | partial coverage, or no verify run recorded | the last verify run reported failed drops |
| `integrity.audit_chain`   | chain verifies and is not legacy | chain verifies but carries legacy v1 records | chain invalid, or the audit could not run |
| `integrity.anchor`        | anchor present, signature valid, catalog `fresh`/`ahead` | no anchor | signature invalid / signer untrusted, or catalog `rollback`/`modified` |
| `integrity.worm`          | object-lock retention active with no audit warnings | retention off (local append-only guard only) or audit warnings present | — |
| `rpo.target`              | newest snapshot within one RPO, no gap wider than two RPOs | newest snapshot older than one RPO | no snapshots, or `at_risk` |
| `snapshots.signed`        | every in-period snapshot carries a manifest signature | no snapshots in the period, none signed, or only some signed | — |

## Signing and verification

The signed payload is the report JSON with `signature` removed. The
signature is a hex-encoded `.limsig` Ed25519 bundle — the same format
manifest signatures and catalog anchors use — and `--sign` pins the
public key in `keys/signers.json`. `limnium compliance verify`:

1. checks the schema version;
2. verifies the signature against the pinned trusted signers
   (`signature_valid`, `signer`);
3. rebuilds the evidence **at the report's generation time** (same period,
   same `generated_ms`) from the live vault and lists every changed value
   as `drift` (`catalog_digest: … -> …`, `evidence.snapshots.total: 2 -> 3`,
   `check rpo.target: pass -> fail`, capped at 50 entries), plus the
   current `overall` for comparison.

`ok` is true only when the signature is valid **and** nothing drifted. A
tampered byte anywhere in the document invalidates the signature; a new
snapshot, a released hold, a failing verify run, or a policy change show
up as drift with an intact signature.

## Rendering

* `--markdown report.md` — GitHub-flavored Markdown (headings, a check
  list, evidence paragraphs, and the *what this report does not claim*
  section).
* `--pdf report.pdf` — a deterministic A4 PDF built from the same line
  model (standard Helvetica fonts, no embedded font data, creation date
  taken from `generated_ms`). Requires a build with the `pdf` feature
  (`cargo build --features pdf`); otherwise `--pdf` is refused with an
  explicit error. The dependency is `pdf-writer` 0.15 (MIT OR
  Apache-2.0, pure Rust, builds on the 1.85 MSRV).

## Control mapping

| Control area            | Evidence in the report                                             | Check ids |
|-------------------------|--------------------------------------------------------------------|-----------|
| Retention               | GFS buckets, keep-latest, per-path rules, policy digest            | `retention.configured`, `policy.defined` |
| Legal hold              | held sequence numbers and their resolvability                      | `holds.resolvable` |
| Integrity / immutability| verify coverage, last verify outcome, WORM ledger + audit chain   | `integrity.verify_coverage`, `integrity.audit_chain`, `integrity.worm` |
| Rollback detection      | signed catalog anchor status                                       | `integrity.anchor` |
| Recovery point objective| RPO, newest-snapshot age, widest gap                               | `rpo.target` |
| Access / authenticity   | manifest signatures, anchor signer, pinned trusted signers         | `snapshots.signed`, `integrity.anchor` |

## What this report does not claim

* It restates vault evidence at generation time; it is not an
  independent audit.
* It does not verify restore correctness — run `limnium drill`.
* It does not attest provider-side state beyond the local ledger and
  anchor; pair it with `limnium worm audit` and offsite anchor copies.
* An unsigned report carries no authenticity; always `--sign` and
  verify with `limnium compliance verify`.

## Related

* [`docs/policy.md`](policy.md) — the policy engine and `policy.json`.
* [`docs/onboarding-alerts-diagnostics.md`](onboarding-alerts-diagnostics.md) — alert kinds and diagnostics redaction (report text passes the same redactor).
* [`docs/security/threat-model.md`](security/threat-model.md) — rollback and anchor threat model.
