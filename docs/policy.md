# Declarative policy engine (#114)

Limnium's policy is one versioned JSON document, `<vault>/policy.json`
(`limnium_core::policy::Policy`, `version: 1`). It describes the whole
backup posture and can be validated, explained, and simulated before any
change is applied:

```sh
limnium policy validate            # validate policy.json (or migrated legacy config)
limnium policy explain --years 3   # resolved policy + section summary + projection
limnium policy plan --years 3 --growth 100GB
limnium policy plan --years 3 --growth 100GB --enforce   # fail on guardrail breach
limnium policy migrate --write     # write policy.json from existing configs
```

Every command supports `--json`. `policy.json` is optional: when it is
absent the effective policy is **migrated in memory** from the existing
`daemon.json`, `vault.toml`, `tier.json`, `cost.json`, `redundancy.json`,
and `providers.json` (no legacy file is modified or removed). Once
`policy.json` exists it is authoritative; an existing policy is never
silently overwritten (`policy migrate --write` refuses).

## Document shape

| Section | Key fields | Purpose |
|---|---|---|
| `sources` | `path`, `tag`, `enabled` | protected trees and their labels |
| `schedule` | `rpo_secs`, `power_policy`, `enabled` | RPO cadence (`ac-only` / `always`) |
| `retention` | GFS `hourly/daily/weekly/monthly/yearly/keep_latest`, `hold`, `paths` | same `RetentionPolicy` semantics as `limnium retention` |
| `encryption` | `encrypt`, `identity_key` (path), `signing_key` (path), `recipients` (public keys) | references only — never secrets |
| `tiers` | `hot_days`, `warm_days`, `hot_slabs`, `cold_class`, `billable_horizons` | hot → warm → cold age schedule + billable horizons |
| `placement` | `providers`, `topology`, `tier_providers`, `price_overrides` | provider placement/replication/redundancy + price book |
| `cloud_sync` | `enabled`, `endpoint`, `token_ref`, `every_secs` | sync intent; `token_ref` is `env:VAR` or `file:PATH` |
| `bandwidth` | `upload_kbps`, `download_kbps`, `windows[]` | caps and `HH:MM` UTC windows (`daily` / `mon`…`sun`) |
| `maintenance` | `scrub_every_days`, `scrub_mode`, `scrub_percent`, `audit_every_days`, `restore_drill_every_days`, `health_check_every_secs` | audit/scrub/drill cadence |
| `alerting` | `on_snapshot_failure`, `on_anomaly`, `on_cost_cap`, `on_scrub_failure`, `min_severity`, `webhook_ref` | alerts; `webhook_ref` is a reference |
| `guardrails` | `monthly_cost_cap_usd`, `restore_cost_approval_usd`, `max_retrieval_tier`, `min_free_space_bytes`, `dry_run_destructive`, `manifests_hot_only` | hard ceilings and safety defaults |
| `worm` | `mode`, `retention_days`, `lock_manifests`, `lock_slabs`, `providers`, `local_append_only` | Object Lock / WORM policy (see [ransomware.md](ransomware.md)) |
| `anomaly` | see [ransomware.md](ransomware.md) | configurable anomaly thresholds |

Serialization is deterministic: fixed field order, `BTreeMap` maps, and
sorted lists — the same policy produces byte-identical output.

## Guardrails

* **Cost caps.** `guardrails.monthly_cost_cap_usd` is checked against the
  projected peak monthly cost; exceeding it produces a
  `monthly-cost-cap` violation and `Policy::enforce_guardrails` returns
  `PolicyRefused`. `limnium policy plan --enforce` exits non-zero when a
  guardrail is breached (`--json` returns `{"ok": false, "error": ...}`).
* **Restore approval threshold.** `restore_cost_approval_usd` produces a
  `restore-cost-approval` violation when a full projected restore exceeds
  it.
* **Retrieval ceiling.** `max_retrieval_tier` (`hot` / `warm` / `cold` /
  `deep`) maps to the existing restore ceiling.
* **Manifests stay hot.** `manifests_hot_only` defaults to `true` and
  cannot be set to `false`; `validate()` also rejects a `hot` tier
  provider whose price row is a retrieval-class (cold) class, and the
  existing vault/cost law keeps manifests and the vault index off
  retrieval tiers.
* **Dry-run default.** `dry_run_destructive` defaults to `true`.
* **Free-space floor.** `min_free_space_bytes` is carried for the daemon
  (the projection notes it is not a cost-model input).
* **Secrets never live in the policy.** Key fields are paths; recipients
  are validated public keys; cloud/alerting tokens are `env:` / `file:`
  references. Inline PEM material, `user:pass@` URLs, and non-reference
  token strings are rejected.

## What-if projection

`policy plan` / `policy explain` run a pure, deterministic simulation over
`--years N` using the shared 2026 price book (`limnium-core/src/cost.rs`)
plus `placement.price_overrides`:

* **Stored bytes per tier** — starts from the vault's current
  `hot_bytes` / `warm_bytes` / `cold_bytes` (`limnium status`), adds
  `--growth` evenly per month, and ages cohorts through
  `hot_days` / `warm_days`. Redundancy multiplies billed bytes
  (`mirror xN`, `stripe-parity k+m`, `tiered` = 2×, `three-two-one` = 3×).
* **Monthly/annual cost** — `ProviderPricing::line` per tier (storage +
  PUT request cost with 32 MiB slab targets), with year-end monthly cost,
  annual cost, average monthly cost, and total horizon cost.
* **Restore cost / RTO** — full-restore retrieval + egress at the end of
  the horizon (`ProviderPricing::restore_charge`), per-tier restore-time
  descriptions, the worst-case RTO, and `cold_restore_per_tb_usd`
  (Glacier Deep Archive = $20 retrieval + $92 egress = $112/TB).
* **Retention effects** — synthetic snapshots are generated at
  `snapshot_interval_secs` (default daily) per enabled source and run
  through the real `retention::keep_set` GFS logic; each year reports
  created / kept / pruned snapshots and the oldest kept snapshot age.
  An empty retention policy keeps everything (safe default).
* **Guardrails** — evaluated against the projection (see above).
* `--restore` sets the representative annual restore volume used for
  `annual_restore_usd`.

Simulation is bounded: more than 200,000 modelled snapshots is rejected
with a message to raise `--snapshot-interval`.

## Legacy migration

`migrate_from_vault` maps:

| Legacy file | Policy fields |
|---|---|
| `daemon.json` | `sources`, `schedule.rpo_secs`, `schedule.power_policy`, `retention`, `encryption.signing_key` / `identity_key` (sets `encrypt` when an identity is present) |
| `vault.toml` | `tiers.hot_days` / `warm_days` |
| `tier.json` | `tiers.hot_slabs`, `tiers.cold_class`, `tiers.billable_horizons`, `guardrails.max_retrieval_tier` |
| `cost.json` | `placement.price_overrides`, `placement.tier_providers` |
| `redundancy.json` | `placement.providers`, `placement.topology`, `worm.mode` / `retention_days` (from `object_lock`) |
| `providers.json` | not copied; a warning notes that transport endpoints stay there and the policy references provider ids |

Migration provenance (`files`, sorted `warnings`) is included in the
`validate`/`explain`/`plan` JSON under `migration`. Existing commands
(`limnium status`, `limnium backup`, `limniumd`, …) continue to read the
legacy files unchanged; nothing in this change rewrites them.

## Examples

### Personal laptop

```json
{
  "version": 1,
  "name": "personal-laptop",
  "sources": [{ "path": "/Users/me", "tag": "laptop" }],
  "schedule": { "rpo_secs": 300, "power_policy": "ac-only" },
  "retention": { "hourly": 24, "daily": 30, "weekly": 12, "monthly": 24, "keep_latest": 7 },
  "encryption": { "encrypt": true, "identity_key": "/keys/id.pem", "signing_key": "/keys/sign.pem" },
  "tiers": { "hot_days": 7, "warm_days": 30 },
  "placement": {
    "tier_providers": { "hot": "b2", "cold": "b2" }
  },
  "cloud_sync": {
    "enabled": true,
    "endpoint": "http://backup-host:7878",
    "token_ref": "env:LIMNIUM_TOKEN",
    "every_secs": 900
  },
  "bandwidth": {
    "upload_kbps": 50000,
    "windows": [{ "days": ["mon", "tue", "wed", "thu", "fri"], "start": "09:00", "end": "17:00", "upload_kbps": 5000 }]
  },
  "maintenance": { "scrub_every_days": 7, "scrub_mode": "sample", "scrub_percent": 1.0, "audit_every_days": 30 },
  "alerting": { "on_anomaly": true, "on_cost_cap": true, "min_severity": "medium", "webhook_ref": "env:ALERT_WEBHOOK" },
  "guardrails": { "monthly_cost_cap_usd": 25.0, "max_retrieval_tier": "cold", "dry_run_destructive": true },
  "worm": { "mode": "governance", "retention_days": 14, "lock_manifests": true, "lock_slabs": true }
}
```

(For a single-provider personal setup leave `topology` unset; use
`three-two-one` or `mirror` with distinct provider records when
replication is required.)

### 3-2-1 architecture

```json
{
  "version": 1,
  "name": "three-two-one",
  "sources": [{ "path": "/srv/data", "tag": "server" }],
  "schedule": { "rpo_secs": 1800 },
  "retention": { "daily": 14, "weekly": 8, "monthly": 12, "yearly": 3, "keep_latest": 5 },
  "tiers": { "hot_days": 14, "warm_days": 60 },
  "placement": {
    "providers": [
      { "name": "local", "failure_domain": "home", "media": "local", "local": true, "object_lock": false },
      { "name": "b2", "failure_domain": "b2-us", "media": "object", "object_lock": true },
      { "name": "glacier-deep", "failure_domain": "aws-eu", "media": "cold-archive", "object_lock": true }
    ],
    "topology": { "kind": "three-two-one" },
    "tier_providers": { "hot": "b2", "warm": "b2", "cold": "glacier-deep" }
  },
  "worm": { "mode": "compliance", "retention_days": 30, "providers": ["b2", "glacier-deep"] },
  "maintenance": { "scrub_every_days": 14, "scrub_mode": "sample", "scrub_percent": 2.0, "audit_every_days": 30, "restore_drill_every_days": 90 },
  "guardrails": { "monthly_cost_cap_usd": 150.0, "restore_cost_approval_usd": 200.0, "max_retrieval_tier": "cold", "manifests_hot_only": true }
}
```

### Cold archive

```json
{
  "version": 1,
  "name": "cold-archive",
  "sources": [{ "path": "/srv/archive", "tag": "archive" }],
  "schedule": { "rpo_secs": 86400, "enabled": true },
  "retention": { "monthly": 120, "yearly": 10, "keep_latest": 3 },
  "tiers": { "hot_days": 7, "warm_days": 90, "billable_horizons": { "warm_days": 90, "cold_days": 180 } },
  "placement": {
    "providers": [
      { "name": "b2", "failure_domain": "b2-us", "media": "object", "object_lock": true },
      { "name": "glacier-deep", "failure_domain": "aws-eu", "media": "cold-archive", "object_lock": true }
    ],
    "tier_providers": { "hot": "b2", "cold": "glacier-deep" },
    "topology": { "kind": "tiered", "hot": "b2", "cold": "glacier-deep" }
  },
  "guardrails": {
    "monthly_cost_cap_usd": 50.0,
    "restore_cost_approval_usd": 50.0,
    "max_retrieval_tier": "cold",
    "min_free_space_bytes": 10737418240,
    "manifests_hot_only": true
  }
}
```

`limnium policy plan --years 3 --growth 2TB` for this policy shows the
cheap cold storage line against the $112/TB Glacier Deep Archive full
restore cost and the worst-case 12–48 h RTO before anything is changed.

## Scope notes / residual work

* The core engine and CLI (`validate`, `explain`, `plan`, `migrate`) are
  implemented and tested. Automatic daemon orchestration (executing
  tiering transitions, cloud syncs, prunes, scrubs, drills, health
  checks from `policy.json`) and IPC/GUI Policy screens are not part of
  this change: `limniumd` continues to use `daemon.json` and the
  existing commands unchanged, so legacy configs are not broken.
* `cloud_sync` and `bandwidth` are modelled and validated here; the
  transport/daemon executor lands separately.
* `limnium-core`'s policy simulation starts from current tier bytes and
  a net growth input; deduplication-aware reclamation is not modelled
  (prune effects are reported as snapshot counts).
