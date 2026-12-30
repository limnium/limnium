# Retention policies, per-path rules, and tier transitions (#18)

## GFS policy

`limnium retention --hourly 24 --daily 30 --weekly 12 --monthly 24 --yearly 7`
persists the global GFS policy in `<vault>/daemon.json`; `limniumd`
applies it after each snapshot and `limnium prune --dry-run` previews
the exact deletion set. Buckets are absolute UTC periods (weeks start
Monday, months are calendar months); each granularity keeps the newest
snapshot per bucket among the last N buckets. `--keep-latest N` adds a
floor and `--hold SNAP` (repeatable) is a legal hold exempt from GC.

The global policy is a no-op when it has no fields at all (a
misconfigured prune keeps everything, never wipes).

## Per-path rules

`limnium retention --path PATTERN <gfs flags>` adds or replaces a
per-path rule in `daemon.json`:

```json
{
  "retention": {
    "keep_latest": 1,
    "paths": [
      { "path": "databases", "policy": { "keep_latest": 2 } },
      { "path": "/srv/media/**", "policy": { "monthly": 12 } }
    ]
  }
}
```

Semantics (also documented on `limnium_core::retention`):

* `path` matches each snapshot's **source path** (the canonical tree
  root recorded on the catalog entry) — prune keeps or deletes whole
  snapshots, since a snapshot is one tree.
* No glob metacharacters → path prefix on component boundaries. An
  absolute prefix matches from the root; a relative prefix (`databases`)
  matches at any component boundary (`/data/databases`,
  `/data/databases/prod`, not `/data/databases2`).
* `*` (any sequence, including `/`) and `?` (one character) → glob
  against the whole source path; a relative glob is also tried at every
  component boundary. Windows `\` normalizes to `/`.
* A snapshot's **effective policy** is the **first** rule (declaration
  order) whose pattern matches; snapshots matching no rule use the
  global GFS fields. Buckets and `keep_latest` are evaluated within
  each rule's group with the same UTC bucket math, so rules never steal
  buckets from each other.
* A rule with no GFS field of its own (an empty `policy`) **falls back
  to the global policy** — the safe default. An empty effective policy
  keeps its whole group.
* Legal holds (`hold` on the global policy or on any rule) are
  unconditional: a held snapshot is never pruned regardless of which
  rule matches it.

With no `paths`, behavior is exactly the pre-#18 global GFS policy.
Setting the global GFS flags preserves existing per-path rules;
`--clear-paths` removes only the rules and `--clear` removes everything.

## Tier transitions + warm-back

Tiering trades restore latency for storage cost:

```toml
# vault.toml
[tiers]
hot_days = 7
warm_days = 30
```

A slab's age is `now - oldest snapshot referencing it` (its birth; slabs
referenced by no snapshot stay hot until pruned). Younger than
`hot_days` → hot; up to `warm_days` → warm; older → cold. `limnium
status` shows the schedule, effective bytes/slabs per class, and the
projected monthly storage cost; `limnium status --json` carries the
same under `tiers`.

```sh
limnium tier plan      # per-class horizons, proposed transitions, cost projection
limnium tier apply     # dry-run: per-transition target provider + projected transfer/storage cost
limnium tier apply --execute             # copy, verify, update placement, remove hot copies
limnium tier apply --execute --keep-hot-copy  # keep the local hot copy alongside the target
limnium warm-back --all                  # dry-run: estimate retrieval cost
limnium warm-back --all --execute        # inverse fetch back to local placement
limnium warm-back --slab slab-2-abcd1234 --execute
```

* `tier plan` is pure and deterministic; transitions only move slabs
  colder and are sorted by slab key. Each slab's bytes, age, from/to
  class and the monthly cost before/after are printed.
* `tier apply` is a **dry-run** unless `--execute` is passed (an
  explicit `--dry-run` is also accepted and conflicts with
  `--execute`). For each proposed transition the dry-run resolves the
  target provider, names the provider object, and prints cost-honest
  projections: monthly storage before/after from the indicative price
  table, the target provider's first-month storage price row (from
  `cost.json` or the default 2026 book), PUT-class request fees, and
  their total. It mutates nothing — no transfer, no placement change,
  no `tiers.json` write.
* **Provider/class mapping.** A transition's target class is resolved
  against `<vault>/providers.json` + the price book: each configured
  endpoint's effective storage class is its `storage_class` override
  when set, else its price row's `tier` (`hot`/`warm`/`cold`). A
  provider named by `cost.json`'s `tier_providers` map is preferred
  when it matches; otherwise the first matching endpoint in
  `providers.json` declaration order wins. If no configured provider
  matches the target class, the transition is reported as unavailable
  and no bytes move. Archive-class providers need `allow_archive:
  true` in `providers.json` (or `--max-retrieval-tier cold`) for
  normal restores to be routed to them.
* `tier apply --execute` processes transitions in deterministic
  slab-key order, one slab at a time:
  1. read the slab from its current placement and verify its BLAKE3
     content hash against the slab id;
  2. write the slab object to the target provider
     (`provider:<id>/<slab-object-name>`);
  3. **read the target object back** and verify its hash before
     touching placement;
  4. update the slab's locators and storage class in the vault index
     (`set_slab_placement`), then record the tier override in
     `<vault>/tiers.json`;
  5. remove the local hot copy (and its `.ec` parity sidecar, if any)
     only after the target copy is verified durable, unless
     `--keep-hot-copy` is set (`HotCopyPolicy::Retain`), in which case
     the local `file:` locator stays alongside the target replica.
  Placement is cold-only after the default executed transition (the
  slab record holds only the target `provider:` locator), and a
  re-run is idempotent: already-transitioned slabs are no longer in
  the plan and no extra objects are written.
* **Failure isolation.** A failed target write, read-back hash
  mismatch, or placement update reports a `TierTransferFailure`
  (slab, label, from/to, provider, error) and leaves the prior
  locators, placement, tier override, and data intact; the unverified
  target object is removed. Other transitions in the same run still
  proceed, so re-running after fixing the provider retries only the
  failed slabs.
* `limnium warm-back` defaults to a dry-run that selects the tiered
  slabs and prints the estimated retrieval cost using the indicative
  retrieval price table (`limnium-core/src/cost.rs`). With
  `--execute` it performs the inverse fetch: read each slab from its
  current placement, verify the hash, atomically write and verify the
  local sidecar, re-point placement to its `file:` locator at the
  previous class, update `tiers.json`, then remove the remote copy
  once the local copy is durable (unless `--keep-remote-copy` is
  passed). Failures are reported per slab with prior placement intact.
  Selecting an unknown slab or an un-tiered slab is an error, never a
  silent no-op. Warm-back is reversible: the plan becomes available
  again afterwards.
* The daemon maintenance action and the legacy
  `Vault::tier_apply_at` path remain metadata-only overrides; the
  CLI's `tier apply --execute` / `warm-back --execute` paths are the
  executed transfer modes.
