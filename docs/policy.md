# Declarative policy engine (#114)

Limnium's policy is one versioned JSON document, `<vault>/policy.json`
(`limnium_core::policy::Policy`, `version: 1`). It describes the whole
backup posture and can be validated, explained, and simulated before any
change is applied:

```sh
limnium policy show                                # resolved policy + guardrails + forecast + maintenance
limnium policy validate                            # validate policy.json (or migrated legacy config)
limnium policy explain --years 3                   # resolved policy + section summary + projection
limnium policy plan --years 3 --growth 100GB
limnium policy plan --years 3 --growth 100GB --enforce   # fail on guardrail breach
limnium policy apply --dry-run                     # show mapped config changes without writing
limnium policy apply                               # validate guardrails + map to vault/daemon configs
limnium policy reload                              # re-resolve policy.json
limnium policy run --dry-run --force               # preview due maintenance actions
limnium policy run --force --confirm-destructive   # execute maintenance now
limnium policy migrate --write                     # write policy.json from existing configs
```

Every command supports `--json` and has a daemon IPC twin
(`limnium --daemon policy ...`; see [Daemon IPC](#daemon-ipc)). `policy.json`
is optional: when it is absent the effective policy is **migrated in
memory** from the existing `daemon.json`, `vault.toml`, `tier.json`,
`cost.json`, `redundancy.json`, and `providers.json` (no legacy file is
modified or removed). Once `policy.json` exists it is authoritative; an
existing policy is never silently overwritten (`policy migrate --write`
refuses).

## Document shape

| Section | Key fields | Purpose |
|---|---|---|
| `sources` | `path`, `tag`, `enabled` | protected trees and their labels |
| `schedule` | `rpo_secs`, `power_policy`, `enabled` | RPO cadence (`ac-only` / `always`) |
| `retention` | GFS `hourly/daily/weekly/monthly/yearly/keep_latest`, `hold`, `paths` | same `RetentionPolicy` semantics as `limnium retention` |
| `encryption` | `encrypt`, `identity_key` (path), `signing_key` (path), `recipients` (public keys) | references only — never secrets |
| `tiers` | `hot_days`, `warm_days`, `hot_slabs`, `cold_class`, `billable_horizons` | hot → warm → cold age schedule + billable horizons |
| `placement` | `providers`, `topology`, `tier_providers`, `price_overrides` | provider placement/replication/redundancy + price book |
| `cloud_sync` | `enabled`, `endpoint`, `token_ref`, `every_secs` | sync intent; `token_ref` is `env:VAR`, `file:PATH`, or `keychain:SERVICE/ACCOUNT` |
| `bandwidth` | `upload_kbps`, `download_kbps`, `burst_bytes`, `windows[]` | caps, token-bucket `burst_bytes` (bytes; unset = one second of the rate), and `HH:MM` UTC windows (`daily` / `mon`…`sun`); windows without rates pause, windows with `upload_kbps`/`download_kbps` override the rate while active (see [Bandwidth windows](#bandwidth-windows)) |
| `maintenance` | `scrub_every_days`, `scrub_mode`, `scrub_percent`, `audit_every_days`, `anomaly_every_days`, `restore_drill_every_days`, `health_check_every_secs` | audit/scrub/anomaly/drill cadence |
| `alerting` | `on_snapshot_failure`, `on_anomaly`, `on_cost_cap`, `on_scrub_failure`, `min_severity`, `webhook_ref` | alerts; `webhook_ref` is a reference |
| `guardrails` | `monthly_cost_cap_usd`, `restore_cost_approval_usd`, `max_retrieval_tier`, `min_free_space_bytes`, `dry_run_destructive`, `manifests_hot_only` | hard ceilings and safety defaults |
| `worm` | `mode`, `retention_days`, `lock_manifests`, `lock_slabs`, `providers`, `local_append_only` | Object Lock / WORM policy (see [ransomware.md](ransomware.md)) |
| `anomaly` | see [ransomware.md](ransomware.md) | configurable anomaly thresholds |
| `classification` | `enabled`, `categories`, `search`/`display`/`export`/`share`/`agent`/`mcp` (`allow` \| `redact` \| `block`), `unexpected_paths`, `stale_after_days`, `alert_on_exfiltration` | on-device DSPM/DLP policy (see [classification.md](classification.md)) |
| `agents` | `enabled`, `max_risk` (`low` \| `medium` \| `high`), `block_destructive`, `require_confirmation`, `auto_checkpoint`, `allowed_workspaces`, `blocked_paths`, `alert_on_destructive` | governed agentic operations (#296; see [agents.md](agents.md)) |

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
* **Free-space floor.** `guardrails.min_free_space_bytes` is a
  pre-snapshot volume check (`check_min_free_space`,
  `available_space_bytes`, and `enforce_min_free_space` in
  `limnium-core::policy`). The daemon measures free space on the vault
  volume before starting any snapshot (scheduled, manual, or `--once`);
  when available bytes are below the floor it skips the snapshot, leaves
  no in-progress state, emits a deterministic `snapshot-skipped`
  telemetry event (`tag`, `source`, `reason: "min_free_space"`,
  `available_bytes`, `required_bytes`), and raises an
  `AlertKind::LowSpace` alert through the alert center with the byte
  details. `limnium backup` refuses with `VaultError::PolicyRefused`
  before snapshotting when `<vault>/policy.json` sets a floor that is not
  met. Legacy-migrated policies leave the floor unset, so existing
  behavior is unchanged; a measurement failure is an `error` telemetry
  event and fails open (the snapshot proceeds). The floor is not a
  cost-model input (the projection notes this as a warning).
* **Secrets never live in the policy.** Key fields are paths; recipients
  are validated public keys; cloud/alerting tokens are `env:` / `file:`
  references. Inline PEM material, `user:pass@` URLs, and non-reference
  token strings are rejected.

## Bandwidth windows

`bandwidth.windows[]` entries are UTC `HH:MM` ranges (start inclusive,
end exclusive; `start > end` wraps past midnight) scoped to `days`
(`daily`, or any subset of `mon`…`sun`):

* A window with neither `upload_kbps` nor `download_kbps` set is a
  **pause** window: transfers wait for it to close (the daemon's
  `limits` vector historically held only these).
* A window with `upload_kbps` and/or `download_kbps` set is a **rate
  override** window: while active, the configured direction(s) use the
  window rate instead of the global `bandwidth` cap; an unset direction
  keeps the global cap. Pause windows take precedence over overlapping
  override windows; among overlapping override windows the first declared
  window that sets a direction wins for that direction.
* A wrapping window belongs to its listed start day: the pre-midnight
  portion applies on a listed day and the post-midnight portion applies
  on the following day (a Friday `22:00-06:00` window covers Friday
  night and Saturday 00:00-06:00, not Friday morning).

`limnium policy apply` maps every window — day scope and per-window
rates included (kbps → bytes/s ×1000, matching the global caps) — onto
`daemon.json` `limits`; the limiter (`limnium_core::ratelimit`) enforces
the same semantics for daemon/provider transfers, `serve`, and `agent`.
Old `daemon.json` windows (`{"start_minute", "end_minute"}` only) load
unchanged as daily pause windows.

`bandwidth.burst_bytes` is the optional token-bucket capacity in bytes
(validated `> 0`; `limnium policy explain` shows `burst_bytes=<n>` when
set). Apply maps it verbatim onto `daemon.json` `limits.burst_bytes`;
when the policy leaves it unset, an existing `limits.burst_bytes` value
is preserved. Unset burst means one second of the effective rate
(`RateLimitConfig::burst_for`).

## What-if projection

`policy plan` / `policy explain` run a pure, deterministic simulation over
`--years N` using the shared 2026 price book (`limnium-core/src/cost.rs`)
plus `placement.price_overrides`:

* **Stored bytes per tier** — starts from the vault's current
  `hot_bytes` / `warm_bytes` / `cold_bytes` (`limnium status`), adds
  `--growth` evenly per month as synthetic growth cohorts, subtracts
  dedup-aware reclaimed bytes (see below), and ages cohorts through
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
  created / kept / pruned snapshots and the oldest kept snapshot age, plus
  `reclaimed_bytes` (cumulative dedup-aware unique bytes reclaimable at
  year end) and `live_unique_bytes` (unique bytes still referenced by
  kept snapshots). `RetentionProjection` totals the final year as
  `reclaimed_bytes` / `live_unique_bytes` and reports
  `unique_bytes_introduced`; each `YearProjection` also carries
  `reclaimed_bytes` (the cumulative reclaimed bytes reflected in its
  `stored_bytes`). An empty retention policy keeps everything (safe
  default). All new fields are additive (`#[serde(default)]`) so older
  JSON consumers keep loading.
* **Dedup-aware reclamation** — the growth input is modelled as unique
  bytes introduced by the synthetic snapshots: `annual_growth_bytes` is
  spread evenly across each retention year's `(tick, source)` snapshots
  (default daily cadence; one slot per enabled source per tick, or one
  simulated source when none are enabled; remainder bytes go to the
  earliest snapshots). Under content-defined chunk deduplication each
  snapshot references the cumulative unique bytes of its source
  introduced up to and including its tick (carry-forward), so pruning
  reclaims only unique bytes that no kept snapshot of that source still
  references: the bytes introduced after the newest kept snapshot's tick,
  or all of a source's bytes when no snapshot of it is kept. In
  steady-state GFS retention (where the newest snapshot is kept) this is
  zero — newer snapshots carry old bytes forward — and bytes are
  reclaimed when a source has no kept snapshots (for example a bucket no
  snapshot falls into). Reclaimed bytes are cumulative and monotone (a
  running maximum of the year-end keep-set result, so bytes pruned in one
  year stay reclaimed) and are subtracted from the stored
  bytes trajectory — from the synthetic growth cohorts, newest/hot
  cohort first and floored at zero; the starting `hot_bytes` /
  `warm_bytes` / `cold_bytes` persist unchanged — linearly interpolated
  between the year-end retention results so each year-end equals its
  `RetentionYear::reclaimed_bytes`.
* **Guardrails** — evaluated against the projection (see above).
* `--restore` sets the representative annual restore volume used for
  `annual_restore_usd`.

Simulation is bounded: more than 200,000 modelled snapshots is rejected
with a message to raise `--snapshot-interval`.

## Legacy migration

`migrate_from_vault` maps:

| Legacy file | Policy fields |
|---|---|
| `daemon.json` | `sources`, `schedule.rpo_secs`, `schedule.power_policy`, `retention`, `encryption.signing_key` / `identity_key` (sets `encrypt` when an identity is present), `bandwidth` (`limits.upload_bps` / `download_bps` → kbps, `limits.burst_bytes`, pause/override windows → UTC `bandwidth.windows` with day scope) |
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
  "maintenance": { "scrub_every_days": 7, "scrub_mode": "sample", "scrub_percent": 1.0, "audit_every_days": 30, "anomaly_every_days": 30 },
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
  "maintenance": { "scrub_every_days": 14, "scrub_mode": "sample", "scrub_percent": 2.0, "audit_every_days": 30, "anomaly_every_days": 30, "restore_drill_every_days": 90 },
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

## Sensitive-data classification policy (#299)

The `classification` section wires the on-device classification engine
([`classification.md`](classification.md)) into policy enforcement:

* `categories` limits the policy to named categories or rules (empty =
  all).
* Each surface takes `allow`, `redact`, or `block`: `search` (`find`
  snippets/hits), `display`, `export` (raw air-gap exports refuse when
  findings match; `redact` behaves like `block` because a raw vault copy
  cannot be redacted safely), `share` (portal/share-token downloads and
  previews), `agent`, and `mcp`.
* `unexpected_paths` (prefix or glob) marks findings there as
  unexpected and raises a `sensitive_data` alert on scan.
* `alert_on_exfiltration` (default `true`) records a
  `data_exfiltration` alert whenever a share/export/agent/MCP surface
  blocks classified data. Alerts never contain matched values.
* `stale_after_days` (default 180) controls stale-file reporting in
  `limnium classify report`.

The engine is off unless you explicitly run `limnium classify scan`;
policy enforcement only applies when `classification.enabled` is true.
Validation rejects unknown categories/rules, empty patterns, and a zero
`stale_after_days`.

## Agent governance policy (#296)

The `agents` section governs AI agent and MCP operations
([`agents.md`](agents.md)):

* `enabled` turns on the agent governance rules; `max_risk` (`low`,
  `medium`, `high`; default `high`) marks higher-risk inventory entries
  `policy_allowed: false`.
* `block_destructive` refuses `restore`/`rollback` outright;
  `require_confirmation` (default true) requires a single-use approval
  bound to the exact arguments and plan; `auto_checkpoint` (default
  true) checkpoints destinations/workspaces before write tools.
* `allowed_workspaces` and `blocked_paths` restrict destinations.
  Paths inside the vault directory and snapshot sources under a legal
  hold are always refused.
* `alert_on_destructive` (default true) raises `agent_anomaly` for
  destructive diffs and `agent_blocked` for refused actions.

## Applying a policy

`limnium policy apply` (direct or `--daemon policy apply`, or IPC
`policy-apply`) first validates every hard guardrail against the vault's
current tier footprint:

* structural validation, including the `manifests_hot_only` invariant
  and WORM/provider object-lock eligibility;
* `max_retrieval_tier` against every mapped `tier_providers` row (for
  example a cold provider mapped while the ceiling is `hot` is refused
  with `max-retrieval-tier`);
* the one-year cost projection against `monthly_cost_cap_usd` and
  `restore_cost_approval_usd` (`PolicyRefused` names the violation codes).

A refusal is clear and leaves every config file untouched. A dry run
(`--dry-run`, `Request::PolicyApply { dry_run: true }`) returns the
complete mapped plan and diff summaries without writing anything.

On success the policy is persisted to `policy.json` (so `policy.json`
becomes authoritative) and mapped onto the existing configs, each written
atomically (temp + fsync + rename) with best-effort rollback on failure:

| Target | Mapping |
|---|---|
| `policy.json` | canonical policy document (`Policy::to_json`) |
| `daemon.json` | `sources` (enabled policy sources; existing sources kept when the policy lists none), `rpo_secs`, `power_policy`, `retention` (existing legal holds are unioned, never dropped), `cloud_sync` (`endpoint` → provider id(s), `every_secs` → schedule cadence), `limits` (`bandwidth.upload_kbps` / `download_kbps` → bytes/s `*_bps`; `bandwidth.burst_bytes` → `burst_bytes` when set, existing value preserved when unset; every `bandwidth.windows` entry → UTC limit window with its day scope and per-window `upload_kbps` / `download_kbps` → `upload_bps` / `download_bps` ×1000; no rates = pause window; daily/all-seven-day windows serialize to the unscoped legacy form), `notifications` (`alerting.webhook_ref` resolved from `env:` / `file:` / `keychain:` into a webhook; existing webhooks kept when the reference is unset), `encryption.signing_key` / `identity_key` (when set) |
| `vault.toml` | `[tiers] hot_days`, `warm_days` (other vault fields preserved) |
| `tier.json` | `hot_slabs`, `cold_class`, `billable_horizons`, `max_retrieval_tier` |
| `cost.json` | `placement.tier_providers`, `placement.price_overrides` |
| `redundancy.json` | `placement.providers`, `placement.topology`, WORM object lock (written when a topology is configured) |

Scrub/anomaly thresholds and maintenance cadences live in `policy.json`
itself; the daemon reads them directly. Existing `daemon.json` behavior
is backward compatible: a legacy-only vault never has its configs
rewritten until the owner runs `policy apply` or writes `policy.json`.
The legacy config has no place for a multi-provider cloud-sync list
(`cloud_sync.endpoint` records one provider id and apply preserves the
existing provider set); that remains legacy-config state.
Every `bandwidth.windows` attribute — day scope and per-window rate
overrides — and `bandwidth.burst_bytes` map onto `daemon.json` `limits`
with no dropped-field warning.
Per-source command hooks (#196) stay in `daemon.json` (policy.json is
data-only): hooks configured for a source that survives a policy apply
are preserved, and `limnium policy show` lists them under `source_hooks`
(`limnium schedule --hook-source …` configures them, see
[`docs/command-hooks.md`](command-hooks.md)).

## Daemon IPC

`limniumd` resolves `policy.json` (or the in-memory legacy migration) at
startup, before every maintenance pass, and on reload. Requests:

| Request | CLI twin | Purpose |
|---|---|---|
| `Policy { years, growth_bytes, restore_bytes }` | `limnium --daemon policy show` | resolved policy, sections, projection, guardrails, maintenance state |
| `PolicyValidate` | `--daemon policy validate` | structural + apply-guardrail validation (`apply_safe` / refusal) |
| `PolicyExplain { years, growth_bytes, restore_bytes }` | `--daemon policy explain` | explanation + what-if projection |
| `PolicyPlan { ..., enforce }` | `--daemon policy plan [--enforce]` | dry-run plan; `enforce` refuses on a guardrail breach |
| `PolicyApply { policy?, dry_run }` | `--daemon policy apply [--dry-run] [--file FILE]` | validate guardrails, map configs, persist, update live daemon state |
| `PolicyReload` | `--daemon policy reload` | re-resolve `policy.json` from disk (invalid edits are refused, last good policy kept) |
| `PolicyRun { dry_run, force, confirm_destructive, now_ms }` | `--daemon policy run [--dry-run] [--force] [--confirm-destructive]` | run due maintenance actions now (`now_ms` injects a clock) |
| `PolicyMigrate { write }` | `--daemon policy migrate [--write]` | migrate legacy configs into `policy.json` |

`Request::Status` also carries `policy` (`source`, `policy_file`) and
`maintenance` (`cycle`, `last_run_ms`, per-action last outcomes, and the
last full report), so status/GUI/telemetry always show what the policy
engine did.

## Scheduled orchestration

When `<vault>/policy.json` exists, the daemon's RPO schedule loop runs a
maintenance pass after every due snapshot cycle (and `--once` runs one
pass before exiting). Legacy vaults without `policy.json` keep the old
`schedules only` behavior until a policy is applied. Each pass records a
structured report; cadence and last outcomes persist in
`<vault>/maintenance.json` (atomic write), so restarts do not repeat
already-run actions. `force` (`policy run --force`) ignores cadence; an
injected `now_ms` makes cadence tests instant.

| Action | Policy cadence | What it does / guardrails |
|---|---|---|
| `retention` | due daily | GFS prune under `policy.retention`; legal holds (including daemon.json holds) are always kept. `guardrails.dry_run_destructive` (default `true`) previews via `prune_preview` unless `confirm_destructive` is passed explicitly |
| `tier` | every pass (idempotent) | `tier_plan_at` / `tier_apply_at`; no-op when there are no transitions; manifests stay hot by validation |
| `cloud-sync` | `cloud_sync.every_secs` (or RPO when forced) | scheduled sync to the configured provider ids; a `monthly_cost_cap_usd` guardrail (and the projected upload-cost preview) blocks the sync before any upload; `allow_archive` stays off unless configured; existing after-snapshot sync is unchanged when `every_secs` is unset |
| `scrub` | `maintenance.scrub_every_days` (`0` disables) | sampled/full/hashes scrub with the policy mode/percent; failures update health, raise an alert, and mark the action failed |
| `audit` | `maintenance.audit_every_days` (`0` disables) | PoR-lite frame audit over a fresh commitment manifest with persisted history |
| `drill` | `maintenance.restore_drill_every_days` (`0` disables) | restore fire drill with the policy RPO target; failures alert |
| `health` | `maintenance.health_check_every_secs` (`0` disables) | provider endpoint connectivity checks for every entry in `providers.json`; per-provider results are reported |
| `anomaly` | `maintenance.anomaly_every_days` (`0` disables; defaults to 30, the audit cadence) | anomaly scan with `policy.anomaly` thresholds; pre-incident snapshots are pinned as legal holds in `daemon.json` (and merged into the live daemon config); alerts honour `alerting.on_anomaly` / `min_severity` |

Each action reports `due`, `ran`, `dry_run`, `ok`, `summary`, `detail`,
`error`, `skipped_reason`; failures also emit `error` telemetry, raise
alert-center/webhook alerts (honouring the `alerting` toggles), and make
the pass report `ok = false`. A `maintenance` telemetry line carries the
action summary list. `policy apply` resets per-action cadence so the new
policy's actions are due on the next pass.

## GUI Policy screen

The GPUI app adds a **Policy** screen (`Screen::Policy`, sidebar key
`policy`, `⌘7` / `Ctrl+7`; Settings remains `⌘8`). It reads the daemon's
`Request::Policy` view-model over IPC and shows:

* the resolved policy (source, whether `policy.json` is present, name,
  every section summary),
* guardrail status (pass/refusal chip, peak monthly cost, violations),
* the three-year what-if projection (stored bytes, final/average monthly
  cost, full restore cost, worst RTO, retention kept/pruned),
* the last maintenance report's actions and status,
* a **Legal holds** panel: current holds (`Request::Holds`), the latest
  anomaly summary from the daemon status reply (`status.anomaly`), and
  Pin/Release actions (`Request::HoldsSet`) with a dry-run preview
  toggle; offline it shows unavailable and never fabricates holds,
* **Apply policy…** (with an explicit confirmation step before
  `Request::PolicyApply`) and **Reload** (`Request::PolicyReload`).

## Scope notes

* The what-if dedup model is a simulation, not a slab-index read: unique
  bytes are spread evenly over the synthetic snapshots' ticks and sources
  (per-source dedup domains; no cross-source shared chunks) and
  reclamation is applied to the growth cohorts (newest/hot first) with
  year-end interpolation. Starting tier bytes from `limnium status`
  persist untouched.
* `min_free_space_bytes` is measured on the volume holding the vault
  directory at snapshot time; it is not a cost-model input and does not
  forecast disk fill.
