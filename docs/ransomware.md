# Ransomware / anomaly detection, WORM, and recovery isolation (#115)

Limnium treats the snapshot history as the last line of defence: an
attack on the source host must not be able to silently destroy the good
history. The core implements deterministic anomaly detection over
snapshot deltas, automatic pinning of pre-incident snapshots through
the existing legal-hold mechanism, safe restore, and a WORM / Object
Lock policy + refusal path.

## Anomaly scan

```sh
limnium anomalies                    # scan, pin pre-incident holds, JSON with --json
limnium anomalies --dry-run          # report what would be pinned; write nothing
limnium anomalies --no-pin           # scan only (no daemon.json writes)
limnium anomalies --thresholds my.json
limnium anomalies --scan /restored   # scan a restored directory for suspicious artifacts
limnium anomalies --restore-to /clean --no-pin   # safe restore + target scan
```

`limnium_core::anomaly::analyze_vault(vault, thresholds, now_ms)` reads
only manifests plus a bounded byte sample of touched files (no vault
state changes) and compares consecutive snapshots of the same source:

| Signal | Detection | Default floor |
|---|---|---|
| `mass-modification` | files rewritten in place (content changed) | `min_modified_files: 5` and `mass_change_ratio: 0.5` of files before |
| `mass-deletion` | files disappeared | `min_deleted_files: 5` and `mass_delete_ratio: 0.25` |
| `mass-rename` | removed + added paths with **content-identical** inodes (content key) | `min_renames: 5` and `mass_rename_ratio: 0.25` |
| `extension-change` | files whose extension changed (modified or renamed) | `min_extension_changes: 5` and `extension_change_ratio: 0.5` |
| `suspicious-extension` | new/changed files ending in a ransomware-style extension | `min_suspicious_extension_files: 3`, `suspicious_extension_ratio: 0.5` of files after |
| `entropy-spike` | sampled touched files jump from low to near-random Shannon entropy | `min_entropy_spike_files: 3`, `entropy_bits_threshold: 7.5`, `entropy_delta_threshold: 1.0`, up to `entropy_sample_files: 16` files × `entropy_sample_bytes: 4096` |
| `rapid-churn` | more snapshots of one source than the ceiling inside a window | `max_snapshots_per_window: 60` per `churn_window_ms: 3600000` |

Every finding is an explainable `Evidence` record carrying `kind`,
`severity`, `from_seq`, `to_seq`, `metric`, `value`, `threshold`, a
detail sentence, and a bounded sorted `sample_paths` list. Reports are
deterministic: the same vault, thresholds, and `now_ms` produce
byte-identical JSON. Severity escalates to `critical` when a delta (or
contiguous incident) has two or more high-severity signals.

### False-positive controls

All thresholds live in the policy under `anomaly` (or a `--thresholds`
JSON file); a partial object fills the remaining fields from defaults.
`ignore_paths` accepts the same prefix/glob syntax as retention rules
(for noisy cache directories). The defaults are deliberately
conservative: files are only sampled for entropy when they changed, and
a signal requires both a minimum count and a ratio.

```json
{
  "version": 1,
  "anomaly": {
    "min_modified_files": 10,
    "mass_change_ratio": 0.6,
    "ignore_paths": ["Library/Caches", "tmp"],
    "suspicious_extensions": ["locked", "encrypted", "crypt", "ransom"]
  }
}
```

## Recovery isolation

An `Incident` groups contiguous anomalous deltas for one source and
records `pre_incident_seq` — the last known-clean snapshot before the
attack. The report's `recovery` block lists:

* `clean_snapshots` — catalog snapshots that are not the `to_seq` of an
  anomalous delta;
* `quarantined_snapshots` — snapshots produced by anomalous deltas;
* `recommended_seq` — the last incident's pre-incident snapshot, or the
  newest snapshot when there is no incident;
* `hold_candidates` — sorted pre-incident snapshots.

`limnium anomalies` (unless `--no-pin` / `--dry-run`) pins these through
the **existing legal-hold mechanism**: it adds the sequence numbers to
`daemon.json`'s `retention.hold`, preserving every other field and
existing holds (idempotent, sorted). The daemon's retention policy is
evaluated by the existing `keep_set` logic, where holds are
unconditional, so the attack's snapshots can expire while the clean
pre-incident snapshot survives prune.

### Safe restore

`safe_restore` (CLI `--restore-to DIR`) restores the recommended clean
recovery point to a destination, then scans the restored tree with
`scan_restore_target`: suspicious extensions across all files plus a
bounded entropy sample. The result carries `safe`, counts, sorted
sample paths, and `Evidence` items. The target scan can also be run on
its own with `--scan DIR`. Restore-target scanning never follows
symlinks out of the root.

A test fixture builds a 12-file corpus, renames everything to
`.locked`, deletes 10 files, verifies that the scan reports
`mass-rename` / `extension-change` / `suspicious-extension` /
`mass-deletion`, pins snapshot #1, prunes with `keep_latest = 1`
(keeping #1 and #3), restores #1 byte-exact, and safe-restores into a
clean volume whose target scan is `safe: true`.

## WORM / Object Lock

`limnium_core::worm` owns the policy, the lock ledger, and the refusal
paths:

* `WormPolicy` (`policy.worm`): `mode` (`none` | `governance` |
  `compliance`), `retention_days`, `lock_manifests`, `lock_slabs`,
  `providers` (eligible provider names), `local_append_only`.
  Validation requires `retention_days > 0` and at least one protected
  object kind when active; when placement providers are declared, at
  least one must be flagged `object_lock` (or be named in
  `worm.providers` and flagged). A policy with no placement providers
  falls back to the local ledger guard (`local_append_only`).
* `WormLedger` (`<vault>/worm-lock.json`): deterministic `BTreeMap` of
  locked objects (`manifest:<file>` / `slab:<ordinal>-<hash>`), each
  with provider, mode, `locked_at_ms`, and `locked_until_ms`.
  `check_delete` is the refusal path: a locked object that has not
  expired returns `VaultError::PolicyRefused`. Locks are monotonic
  (re-locking extends the window and compliance dominates governance).
  `delete_object`, `purge_expired`, and `active_lock` are the shared
  primitives.
* **Enforcement hooks:** `Vault::prune_with_policy` loads the ledger and
  refuses *before any mutation* if a dead snapshot manifest or dead slab
  is locked; `Vault::gc_execute` refuses due tombstones whose slab key
  is locked (reporting them in `failed` and leaving the tombstone in
  place). Once the window expires the existing prune/GC behaviour runs
  and stale ledger records are purged.
* `MockWormStore` is an in-process object store with Object Lock delete
  semantics used by tests: `put` locks covered objects in the ledger,
  `delete` refuses while the lock is active.
* `audit_vault` reports the policy, eligible providers, active/expired
  lock counts, locked manifests/slabs, and ledger records; the
  `limnium anomalies --json` output includes it under `worm`.

### Real provider prerequisites (residual API work)

Provider transports are not implemented in this change. A provider
adapter must:

1. target a bucket with Object Lock enabled at creation (S3 versioning
   implied; B2 Object Lock), flagged `object_lock: true` in
   `placement.providers`;
2. upload snapshot manifests (`*.lim`) and slabs with
   `x-amz-object-lock-mode` + `x-amz-object-lock-retain-until-date`
   (or `PutObjectRetention` / legal-hold calls) matching the policy
   window, and record the resulting lock in `WormLedger`
   (`WormLedger::lock`);
3. map locked-object delete errors (`AccessDenied` / Object Lock
   responses) to `VaultError::PolicyRefused`, and honor the ledger
   refusal locally before issuing any DELETE;
4. treat `local_append_only` as the best-effort filesystem guard where
   the OS does not offer immutable flags; local `chflags uchg`-style
   protection is not portable and is not done here.

Retention interactions: the write-once window is independent of the
tier **billable horizon**. A cold slab can be past its billable
horizon (eligible for GC) but still inside its WORM window — GC leaves
it tombstoned and fails that slab until the lock expires. Choose
`worm.retention_days` to cover the longest useful recovery window
(commonly ≥ the retention `keep_latest`/GFS horizon); Object Lock has no
storage surcharge on S3/B2, but locked bytes remain billable for the
window and cannot be reclaimed early. Scan a restored target and the
`limnium anomalies --json` `worm` audit before changing retention.

## Tests

* `limnium-core/tests/anomaly_worm.rs` — synthetic ransomware fixtures
  (in-place mass encryption + entropy spike; mass `.locked` rename +
  mass deletion), deterministic reports, hold pinning preserving
  daemon settings, prune + restore isolation, safe restore, dirty target
  scan, false-positive controls (ignore paths/thresholds), rapid churn,
  WORM prune refusal for manifests and slabs, expiry, GC refusal/delay,
  and ledger purge.
* `limnium-core/tests/policy_engine.rs` — policy validation/guardrails,
  secret hygiene, migration, hand-computed cost-model projections,
  retention epochs, determinism, and guardrail refusal.
* `limnium-cli/tests/policy_anomaly_cli.rs` — `policy validate|explain|
  plan|migrate` JSON and `anomalies` end-to-end (scan, pin, dry-run,
  thresholds, `--scan`, `--restore-to`).

## Residual scope

* Real S3/B2 Object Lock transport calls and signed audit-log chaining
  are documented prerequisites rather than implemented here (the ledger
  + refusal paths are enforced locally and tested).
* Recovery-isolation GUI screens and daemon-side automatic anomaly
  scans / notifications are follow-on work; the CLI and core provide
  the full JSON surface today.
