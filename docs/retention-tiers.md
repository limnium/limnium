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
limnium tier apply     # record overrides in tiers.json (idempotent; transfer plan)
limnium warm-back --all            # restore every tiered slab to its previous class
limnium warm-back --slab slab-2-abcd1234
```

* `tier plan` is pure and deterministic; transitions only move slabs
  colder and are sorted by slab key. Each slab's bytes, age, from/to
  class and the monthly cost before/after are printed.
* `tier apply` persists one override per slab in `<vault>/tiers.json`
  (metadata, excluded from `slab_bytes`). Because engine 0.3.67 exposes
  no storage-class mutation, the plan is the transfer plan a tiered
  locator (#2) executes; the effective class is the override first,
  then the engine slab record's advisory storage class.
* `limnium warm-back` restores the class each slab had **before
  tiering began** and prints the estimated retrieval cost first (an
  indicative hot/warm/cold price table lives in `limnium-core/src/cost.rs`).
  Selecting an unknown slab or an un-tiered slab is an error, never a
  silent no-op. Warm-back is reversible: the plan becomes available
  again afterwards.
