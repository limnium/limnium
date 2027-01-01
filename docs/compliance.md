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
| `recovery` | `drills/trend.json` | attested restore drills recorded: latest snapshot/pass, SLA breaches, signed runs (see [`docs/resilience.md`](resilience.md)) |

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
| `recovery.drill`          | the latest attested drill passed with no SLA breaches | no attested drill recorded (`limnium drill --attest`) | the latest drill failed or breached its RTO/RPO target |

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
  Apache-2.0, pure Rust, builds on the 1.91 MSRV).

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
* It reports attested drill outcomes from `drills/trend.json` but does not run a drill itself — run `limnium drill --attest`.
* It does not attest provider-side state beyond the local ledger and
  anchor; pair it with `limnium worm audit` and offsite anchor copies.
* An unsigned report carries no authenticity; always `--sign` and
  verify with `limnium compliance verify`.

## Related

* [`docs/policy.md`](policy.md) — the policy engine and `policy.json`.
* [`docs/onboarding-alerts-diagnostics.md`](onboarding-alerts-diagnostics.md) — alert kinds and diagnostics redaction (report text passes the same redactor).
* [`docs/security/threat-model.md`](security/threat-model.md) — rollback and anchor threat model.

## Compliance evidence packs (#295)

`limnium compliance pack --framework <id>` maps a compliance framework
onto the same vault evidence (plus restore drills, alerts, access/token
review, erasure verification, residency/egress ledger, and the DSR
ledger) and emits one signed, verifiable evidence bundle with explicit
gaps and manual attestations.

Supported frameworks (embedded catalog:
`limnium-cli/compliance/frameworks.json`):

| `--framework` | Framework | Controls |
|---|---|---|
| `iso27001` | ISO/IEC 27001:2022 Annex A | 11 |
| `soc2` | SOC 2 Trust Services Criteria | 10 |
| `nis2` | NIS2 Directive (EU) 2022/2555 Art. 21 | 11 |
| `dora` | DORA (EU) 2022/2554 | 10 |
| `gdpr` | GDPR (EU) 2016/679 | 9 |
| `eu-ai-act` | EU AI Act (EU) 2024/1689 | 7 |

```sh
# Build + sign a pack (JSON + Markdown + optional PDF with `--features pdf`):
limnium compliance pack --framework iso27001 --period 90d --sign \
  --markdown pack.md --pdf pack.pdf --json
# Pin a deterministic time for reproducible bundles (tests/CI):
limnium compliance pack --framework soc2 --sign --at 1798761600000 --out pack.json
# Offline verification (digest + signature; no vault needed):
limnium compliance verify-pack pack.json --json
# Verification against the live vault (signer pinning + drift detection):
limnium --vault ~/.limnium/vault compliance verify-pack pack.json --json
```

### Bundle contents

- `framework`: id, name, version, description, `certification_note`
  (states that no certificate exists), and the catalog entry digest.
- `controls`: every mapped control with requirement, Limnium capability,
  mapped evidence check ids/sources, assessed status
  (`pass` / `warn` / `fail` / `gap` / `attestation`), detail,
  `attestation_required`, and the gap/attestation text.
- `checks`: the 9 report checks plus the pack checks
  (`drills.restore_test`, `alerts.incidents`, `access.tokens`,
  `access.transport`, `residency.policy`, `residency.ledger`,
  `dsr.ledger`, `erasure.log`).
- `summary`, `gaps`, `attestations`: counts, overall status, and the
  explicit list of gaps and owner/manual attestations.
- `evidence`: the full compliance evidence (policy digest, snapshots,
  RPO, legal holds, verify coverage/health, WORM audit chain, anchor) plus
  `drills` (`maintenance.json`), `alerts` (`alerts.json`), `access`
  (`serve.json` token metadata without secrets/hashes + `serve-stats.json`),
  `erasure` (`erasure.log` verification), `residency` (policy digest +
  egress ledger summary), and `dsr` (DSR ledger summary).
- `bundle_digest`: BLAKE3 over the bundle without `bundle_digest`,
  `signer`, and `signature`.
- `signer` / `signature`: signer wire key and hex `.limsig` over the
  canonical payload (bundle with `signature` removed).

### Controls, gaps, and attestations

Each catalog control lists `evidence_checks` (ids of machine-evaluable
checks), `evidence_sources`, an optional `attestation` (organizational
evidence such as management approval or provider due diligence), and an
optional `gap` (a capability Limnium does not provide). Assessment rules:

| Situation | Status |
|---|---|
| `gap` is set | `gap` (the gap text plus any evidence check detail) |
| no `evidence_checks` and an `attestation` | `attestation` (manual evidence required) |
| referenced checks all `pass` | `pass` |
| worst referenced check is `warn` / `fail` | `warn` / `fail` |
| a referenced check id is missing | `fail` |

Overall status is the worst status present. Gaps in the current catalog
include SSO/RBAC/MFA (no built-in identity provider), selective deletion
limited to per-drop-key vaults and local key envelopes, residency
enforcement relying on the operator-declared provider region, DORA
threat-led penetration testing not performed, and no EU AI Act
conformity assessment. These are stated honestly in every bundle and on
the trust center; no bundle claims a certification or completed audit.

### Verification and tamper detection

`limnium compliance verify-pack <bundle>` checks:

1. bundle `kind` and `version`;
2. the framework catalog digest against the binary's embedded catalog;
3. `bundle_digest` recomputed over the bundle (any byte change in the
   evidence, controls, or gaps fails);
4. the signature against the embedded signer key (`verify_limsig`/
   `verify_manifest_signature`) — offline, without the vault;
5. with a live vault (`--vault <dir>` containing `catalog.json`): the
   signer must be pinned in `keys/signers.json`, and the evidence is
   recomputed at the bundle's `generated_ms` (same framework/period) —
   every changed value is listed as `drift`.

`ok` is true only when all applicable checks pass and no drift exists.
Bundles signed with `--at <ms>` are byte-deterministic for the same vault
state and signing identity (Ed25519 signatures are deterministic).

## Data residency and sovereignty policy (#295)

`<vault>/residency.json` declares the vault's residency rules; every
remote provider read/write routed through `limnium`'s provider router is
evaluated before any data moves, and every decision (allowed or refused)
is appended to the hash-chained `<vault>/egress-ledger.jsonl`.

```json
{
  "version": 1,
  "home_region": "eu",
  "allowed_regions": ["eu"],
  "enforce": true,
  "air_gap": false,
  "providers": {
    "eu-s3": { "region": "eu", "allow_writes": true, "allow_reads": true },
    "us-s3": { "region": "us", "max_egress_bytes_30d": 10737418240 }
  },
  "sources": {
    "/srv/finance": { "region": "eu", "allowed_providers": ["eu-s3"] }
  }
}
```

Semantics:

- `home_region` is implicitly allowed; `allowed_regions` adds more.
  Provider and source regions must be in that set (validated on apply).
- `enforce: true` (default) refuses operations that violate the policy;
  `enforce: false` is audit-only (the ledger records
  `audit-only (would refuse under enforce): ...` without blocking).
- `air_gap: true` refuses every remote provider operation regardless of
  `enforce` (sovereign/air-gapped deployments move data only via
  export/import media).
- `providers.<id>`: region, `allow_reads`/`allow_writes`, optional
  `allowed_source_regions`, and `max_egress_bytes_30d` (rolling 30-day
  read budget). A provider absent from the policy is refused when
  `enforce` is true.
- `sources.<path-or-id>`: region and optional `allowed_providers`; a
  source absent from the policy is refused under `enforce`. Prefix keys
  match subtree paths (longest prefix wins).

```sh
limnium residency apply residency.json --json     # validate + install
limnium residency show --json                     # policy + digest
limnium residency check eu-s3 --direction write --source /srv/finance --bytes 4096 --json
limnium residency check us-s3 --direction read --bytes 100 --dry-run --strict
limnium residency report --out residency.json --markdown residency.md --json
limnium residency verify --json                   # egress ledger hash chain
```

`limnium residency report` includes the policy digest, per-provider
region/read/write/ledger counts, the ledger chain verification, denied
operations, and warnings (no policy, air-gap mode, invalid chain,
denials). `limnium compliance pack` embeds the residency summary. The
policy cannot verify a provider's physical infrastructure location — it
enforces the region the operator declared; provider due diligence stays
organizational (an explicit gap in the GDPR/DORA/NIS2 mappings).

## DSR / eDiscovery (#295)

`limnium dsr` handles data-subject requests across snapshots using the
existing snapshot search (`limnium find` filters) plus a hash-chained
`<vault>/dsr-ledger.jsonl` audit trail:

```sh
# Search (recorded in the DSR ledger):
limnium dsr search 'alice@example.com' --path 'mail/*' --json
# Export cost/impact preview, then content or metadata-only export:
limnium dsr export 'alice' --dest /tmp/dsr-out --dry-run --json
limnium dsr export 'alice' --dest /tmp/dsr-out --json
limnium dsr export 'alice' --dest /tmp/dsr-out --metadata-only --json
# Delete: read-only plan first, then confirm with the exact plan id:
limnium dsr delete 'alice' --json
limnium dsr delete 'alice' --confirm <plan_id> --json
# Legal-hold override (audited; requires a justification):
limnium dsr delete 'alice' --confirm <plan_id> \
  --override-legal-hold --justification 'court order 2026-123' --json
limnium dsr verify --json                         # ledger hash chain
```

- **Search** returns the normal search report plus the query digest and
  the appended DSR ledger entry.
- **Export** selects the latest snapshot containing each matched version,
  writes files preserving snapshot-relative paths under a destination
  outside the vault (`--metadata-only` skips contents), writes
  `dsr-export-manifest.json`, and records one `export` ledger entry.
  `--dry-run` returns the same counts/bytes without writing or recording.
  The report includes `logical_bytes`, `files_planned`/`files_exported`,
  `matched_snapshots`, `provider_operations: 0`, and
  `projected_cost_usd: 0.0` (local only).
- **Delete** maps the matched paths across the matched snapshots to their
  drop ids and reuses the cryptographic-erasure plan (`limnium erase`):
  it reports target drops, envelopes present/missing, referencing
  snapshots, impact, legal holds, WORM refusals, and a decision report.
  It is read-only until `--confirm <plan_id>` matches. Deletion executes
  only cryptographic key-envelope erasure in a per-drop-key vault.
  A snapshot under **legal hold is refused** with `refused: true`,
  `refused_reason`, and a decision report (also recorded as a
  `delete-refused` ledger entry). `--override-legal-hold --justification
  <text>` records an explicit, audited override; the hold itself is not
  released. WORM/Object-Lock refusals, truncated searches, capped
  snapshot lists, and non-per-drop-key vaults are **never** overridable.
- **Verify** checks the DSR ledger hash chain.

**Honest limits**: snapshots are immutable content-addressed
manifests; deletion is cryptographic erasure of per-drop key envelopes
(requires `limnium init --recipient ... --per-drop-keys`), destroys
data for every file/snapshot referencing the drop, leaves slab
ciphertext and metadata in place, and cannot reach remote replicas,
provider copies, or external backups (they carry independent key
envelopes). Plain/shared-key vaults refuse DSR delete. Request identity
verification, retention schedules, and dual-control approval workflows
are organizational controls (listed as gaps/attestations where relevant).

## Access governance evidence (#295)

The compliance pack's `access` evidence is an access review summary
built from `serve.json` and `serve-stats.json`: scoped token labels,
scopes (write, snapshot list, path prefix), creation/expiry (expired
tokens flagged), legacy unrestricted host tokens (flagged as plaintext
and warned), TLS/mTLS configuration, and request/byte counters. No
secrets or token hashes are copied into the bundle. Checks:
`access.tokens` (warn on legacy plaintext hosts or expired tokens) and
`access.transport` (warn when `serve` is configured without in-process
TLS). SSO/RBAC/MFA and dual-control approval workflows are not built in
and appear as explicit gaps in the control mappings. The existing
plan/confirm pattern (`limnium erase --confirm <plan_id>`, `limnium dsr
delete --confirm <plan_id>`) provides break-glass friction and a
decision report for destructive operations.
