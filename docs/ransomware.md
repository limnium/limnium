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

## Hold management CLI

Legal holds (`daemon.json` `retention.hold`) are manageable directly
from the CLI; holds are unconditional in the retention `keep_set`, so a
held pre-incident snapshot survives aggressive pruning:

```sh
limnium hold list                         # JSON with --json
limnium hold add 1 2 --json               # positional or --seq 3 --seq 4
limnium hold add 5 --dry-run --json       # report only; writes nothing
limnium hold remove 2 --json              # preserves every other daemon field
limnium hold remove 99 --dry-run --json   # reports not_held without writing
```

`limnium_core::anomaly::{list_holds, pin_snapshots, unpin_snapshots}`
implement the read/add/remove operations; reports carry `requested`,
`added`, `already_held`, `removed`, `not_held`, `holds`, `written`, and
`dry_run`. Every real change appends a signed `hold`/`release` entry to
the WORM ledger audit chain (below). The same operations are available
over daemon IPC as `holds` and `holds-set`, and the daemon's `status`
reply carries `holds` plus the last anomaly summary (`anomaly`, including
`quarantined_snapshots` and `recommended_seq`) for GUI/status clients.
The desktop app's **Policy** screen carries a **Legal holds** panel
(`limnium-app/src/holds_ui.rs`) that lists the current holds, shows the
latest anomaly summary from `status`, and pins/releases sequence numbers
through `holds`/`holds-set` with a dry-run preview toggle — the GUI never
fabricates holds and shows the panel unavailable when `limniumd` is
offline.

## WORM / Object Lock

`limnium_core::worm` owns the policy, the ledger, the real S3 Object
Lock adapter, and the refusal paths:

* `WormPolicy` (`policy.worm`): `mode` (`none` | `governance` |
  `compliance`), `retention_days`, `lock_manifests`, `lock_slabs`,
  `providers` (eligible provider names), `local_append_only`.
  Validation requires `retention_days > 0` and at least one protected
  object kind when active; when placement providers are declared, at
  least one must be flagged `object_lock` (or be named in
  `worm.providers` and flagged). A policy with no placement providers
  falls back to the local ledger guard (`local_append_only`).
* `WormLedger` (`<vault>/worm-lock.json`, schema version 2): deterministic
  `BTreeMap` of locked objects (`manifest:<file>` / `slab:<ordinal>-<hash>`),
  each with provider, mode, `locked_at_ms`, and `locked_until_ms`, plus
  the hash-chained audit log. `check_delete` is the refusal path: a
  locked object that has not expired returns `VaultError::PolicyRefused`.
  Locks are monotonic (re-locking extends the window and compliance
  dominates governance). Version-1 ledgers (pre-audit-chain) load for
  backward compatibility and are flagged `legacy`.
* **Enforcement hooks:** `Vault::prune_with_policy` loads the ledger and
  refuses *before any mutation* if a dead snapshot manifest or dead slab
  is locked; `Vault::gc_execute` refuses due tombstones whose slab key
  is locked (reporting them in `failed` and leaving the tombstone in
  place). Once the window expires the existing prune/GC behaviour runs
  and stale ledger records are purged (with `expire` audit entries).
* `audit_vault` reports the policy, eligible providers, active/expired
  lock counts, locked manifests/slabs, ledger records, and audit-chain
  state (`audit_entries`, `audit_signed_entries`, `audit_chain_valid`,
  `audit_legacy`, `audit_head_hash`, `audit_errors`); the
  `limnium anomalies --json` output includes it under `worm` and
  `limnium worm audit --json` returns it directly.

### Real S3 Object Lock transport

`limnium_core::s3::S3Client` now speaks the S3 Object Lock API over
the existing SigV4 transport:

| Operation | S3 call |
|---|---|
| `get_object_lock_configuration` | `GET /bucket?object-lock` |
| `put_object_lock_configuration` | `PUT /bucket?object-lock` (default retention rule) |
| `put_object_retention` | `PUT /key?retention` (`x-amz-object-lock-mode` + `x-amz-object-lock-retain-until-date` + XML) |
| `get_object_retention` | `GET /key?retention` |
| `put_object_legal_hold` | `PUT /key?legal-hold` (`ON`/`OFF`) |
| `get_object_legal_hold` | `GET /key?legal-hold` |
| `put_object_locked` | atomic single-PUT/multipart upload with `x-amz-object-lock-*` headers |

`WormStore` is the transport contract (`put_object`, `apply_retention`,
`set_legal_hold`, `get_retention`, `get_legal_hold`, `delete_object`,
`get_bucket_lock`, `ensure_bucket_lock`). `MockWormStore` implements it
in memory (reference semantics for tests) and `S3WormStore` implements
it over `S3Client`. Provider `AccessDenied`/403 responses (locked
deletes, denied retention changes) map to `VaultError::PolicyRefused`
via `map_s3_worm_error`.

`WormUploadContext` maps the policy + ledger onto provider uploads:

* On `cloud_sync` (`limnium provider sync`, scheduled daemon sync) and
  `Vault::place_provider_replicas` (`limnium provider place`), eligible
  providers are prepared before the first upload with
  `GetObjectLockConfiguration`; when Object Lock is disabled the client
  attempts `PutObjectLockConfiguration` with the policy's default
  retention (a provider that cannot enable it fails with an actionable
  `PolicyRefused`).
* Each covered upload (slabs via `cloud_sync` / `place_replicas`;
  manifests via `limnium worm sync-manifests`) gets `PutObjectRetention`
  with the policy mode and window, and the mirror record is written to
  `WormLedger` under the canonical prune key (`slab:<ordinal>-<hash>` /
  `manifest:<file>`) with the provider-side key held in the request.
  Provider retention is applied before the ledger is marked dirty, so a
  failed lock is reported as a sync failure and the locator is not
  recorded.
* `prune`/`gc` already consult the ledger before deleting; provider
  deletes that slip past the ledger are refused by the provider's
  Object Lock (`AccessDenied`), and `S3WormStore::delete_object` surfaces
  that as `PolicyRefused`.

**Prerequisites.** Create the bucket with Object Lock enabled (AWS S3
requires this at creation; versioning is implied; B2 has its own Object
Lock buckets) and flag it `object_lock: true` in `policy.placement.providers`.
The S3 transport accepts `http://` and `https://` endpoints; HTTPS
runs in-process over rustls with the pure-Rust RustCrypto provider
(`http://` remains available for a local proxy/gateway). Bucket default
retention is set best-effort when absent; per-object retention is
always applied explicitly.

### Signed audit-log chaining

Every ledger mutation appends a `WormAuditEntry` to `WormLedger.audit`:

```text
hash_n = BLAKE3(canonical_json(entry with hash="" and signature=null))
prev_hash chains to the previous entry; genesis = 64 hex zeroes
signature = hex(.limsig Ed25519 bundle over the same payload)   # optional
objects_hash = BLAKE3(serialized objects map after the mutation)
```

The chain covers locks, deletes, expiries/purges, and snapshot
hold/release events. `objects_hash` on the head entry makes direct edits
to the mirrored `objects` map detectable too. When the vault configures
a signing identity (`daemon.json` `signing_key` or
`policy.encryption.signing_key`), entries are signed automatically;
verification also accepts embedded signatures cryptographically and can
require a specific trusted signer.

```sh
limnium worm verify --json                     # valid, entries, signed_entries, errors, head_hash
limnium worm verify --require-signature --json # every entry must be signed
limnium worm verify --signing-key key.pem --json
limnium worm audit --json                      # policy + ledger + chain summary
```

`verify` exits non-zero when the chain is invalid (tampered entry,
broken `prev_hash`, sequence gap, invalid signature, or object-map
mismatch). Version-1 ledgers without an audit chain verify as `legacy`
(valid, no chain yet); the next mutation starts the chain from genesis
and anchors the current objects.

### Daemon automatic anomaly alerts

After each successful snapshot the daemon runs
`analyze_vault` with the configured thresholds (defaults, or
`policy.anomaly`), **before** retention prunes:

* pre-incident recovery points are pinned via `retention.hold`
  (preserving existing holds and daemon config; in-memory retention
  updated so the same-cycle prune honors them);
* every new incident involving the just-written snapshot raises an
  `audit_anomaly` alert (`alerts.json` + every webhook subscribed to
  `audit_anomaly`), with details `phase: "anomaly"`, `incident_id`,
  `severity`, `source`, `first_seq`/`last_seq`, `pre_incident_seq`,
  `recommended_seq`, `quarantined_snapshots`, and signal kinds;
* the alert history records the incident once (historical incidents do
  not re-fire after restart), and the daemon `status` reply exposes the
  latest summary under `anomaly` (including quarantined snapshots) and
  current `holds`.

### Provider prerequisites and residual gaps

1. Buckets must be created with Object Lock enabled and flagged
   `object_lock: true`; without Object Lock the provider rejects
   retention/legal-hold calls and the upload path surfaces the refusal.
2. `cloud_sync` uploads slabs only (cost-honesty law: manifests stay
   hot/local during routine sync). Provider-side manifest sync is an
   explicit operator step: `limnium worm sync-manifests` uploads the
   catalog's snapshot manifests (`<vault>/snapshots/*.lim`) to Object
   Lock-eligible S3 providers as `snapshots/<manifest>` and locks them
   with the policy retention (`WormObjectKind::Manifest`, requires an
   active policy with `lock_manifests: true`); the ledger record stays
   keyed by the manifest file name (`manifest:<file>`), so the local
   prune refusal path matches. Reruns skip manifest/provider pairs with
   an active ledger lock whose provider object still exists (S3 refuses
   overwriting an actively locked key). `snapshots/` is classified as
   metadata so regular `cloud_sync` never uploads manifests.
3. `PutObjectLegalHold`/`GetObjectLegalHold` are implemented and tested
   on the store; the automatic upload path uses retention (legal hold is
   indefinite and not part of the configurable write-once window).
   `limnium hold sync-providers` maps the current snapshot legal holds
   (`daemon.json` `retention.hold`) onto provider-side S3 Object Lock
   legal holds for the held snapshots' manifests and slab objects,
   reconciling on reruns and recording what it set in
   `<vault>/worm-provider-holds.json`.
4. Local-dir providers have no remote Object Lock API: eligible local
   providers fall back to the ledger refusal guard. `http` providers are
   refused (`PolicyRefused`) when a WORM policy requires enforcement.
5. TLS is in-process for `https://` S3 endpoints (rustls + pure-Rust
   RustCrypto provider + OS native trust store); private/enterprise CA
   roots are not configurable yet — use `http://` to a local TLS proxy
   when a private CA is required.
6. GUI hold management ships on the desktop app's **Policy** screen:
   the **Legal holds** panel lists current holds (sorted snapshot
   sequence numbers), shows the latest anomaly summary from the daemon
   `status` reply (`anomaly`), and pins/releases holds — with a dry-run
   preview toggle — over the `holds` / `holds-set` IPC. Offline it shows
   the panel unavailable and disables actions; it never fabricates
   holds.

### Provider-side object sync CLI

```sh
limnium worm sync-manifests [--provider ID]... [--dry-run] [--json]
limnium hold sync-providers [--provider ID]... [--dry-run] [--json]
```

Both flows require an active WORM Object Lock policy (`worm.mode`
`governance` or `compliance` with `retention_days > 0`) and at least one
Object Lock-eligible S3 provider (`object_lock: true` in
`policy.placement.providers`, endpoint in `providers.json`). Default
targets are every configured eligible S3 provider; non-eligible
configured providers are reported as deterministic warnings. Explicit
`--provider` ids must be configured, Object Lock-eligible, use the S3
transport, and not be retrieval-class (`StorageClass::Cold` or a
`GLACIER`/`DEEP_ARCHIVE` object class); otherwise the command refuses
with `PolicyRefused`/`Corrupt`. Local-dir and other non-S3 providers are
not supported by these flows (they keep the local ledger guard).
`--dry-run` makes **zero network calls** and writes nothing.

`limnium_core::worm::sync_manifests(vault, &ManifestSyncOptions, now_ms)`
requires `worm.lock_manifests: true`. Catalog manifests are processed
sorted by file name. Each target is prepared first
(`WormUploadContext::prepare_provider`), the manifest bytes are uploaded
to the provider-side key `snapshots/<manifest>`, then locked with
`lock_uploaded_as(provider, transport, WormObjectKind::Manifest,
"snapshots/<manifest>", <manifest file name>, now_ms)` (provider
retention before the ledger record). A manifest/provider pair with an
active ledger lock is skipped when the provider object still exists
(checked with `HeadObject`); if the object is gone it is re-uploaded. An
unreadable local manifest is reported as a failure (`provider: "local"`)
and the run continues. The report carries `dry_run`, `providers`,
`manifests_total`, `planned_uploads`, `uploaded`, `skipped`,
`bytes_planned`, `bytes_uploaded`, per-provider `cost_preview` lines
(price-book `ProviderPricing::line`: storage + PUT requests),
`cost_preview_total_usd`, `failures`, `warnings`, and `complete`.

`limnium_core::worm::sync_provider_holds(vault,
&ProviderHoldSyncOptions, now_ms)` reconciles provider-side S3 Object
Lock legal holds with the current snapshot holds. For every held
snapshot sequence number the desired object set is its manifest
(`snapshots/<manifest>`) plus every slab object the snapshot references
(`Vault::snapshot_slab_ids` mapped through `slab_object_name`, exactly
the names `cloud_sync` uploads). The local state file
`<vault>/worm-provider-holds.json` (schema version 1, atomic writes,
sorted `BTreeMap`s) records `providers -> provider id -> object name ->
{ "snapshots": [seq...] }`. Reconciliation per target provider:

* **ADD** — desired object not recorded → `PutObjectLegalHold ON` and
  record it with its owning snapshot sequence numbers;
* **REMOVE** — recorded object no longer referenced by any held snapshot
  → `PutObjectLegalHold OFF` and drop the record;
* **UNCHANGED** — recorded and still desired → no API call (the owning
  snapshot list is refreshed);
* **MISSING** — the provider answers `NoSuchKey`/404 (object not synced
  to that provider yet) → skipped, counted in `missing`, reported in
  `missing_objects` plus a warning, never an abort. Records for missing
  removals are dropped (the object no longer exists).

Objects outside the desired set are never touched. State entries for
providers outside the target set are left untouched (with a warning).
With zero snapshot holds the command reconciles all previously applied
provider holds away without error. Failed adds/removes are reported in
`failures` and are not recorded as applied. The report carries `dry_run`,
`holds`, `providers`, `objects_desired` (unique desired objects),
`adds`, `removes`, `unchanged`, `missing`, bounded `add_objects` /
`remove_objects` / `missing_objects` lists (first 100), `failures`,
`warnings`, `state_file`, `written`, and `complete` (`failures` empty
and `missing` zero). `limnium hold sync-providers` is direct-only:
`--daemon` rejects it with an error.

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
* `limnium-core/tests/worm_object_lock.rs` — bucket Object Lock
  configuration roundtrip over SigV4, `S3WormStore` retention/legal-hold
  calls, locked/legal-hold delete refusal, `put_object_locked` headers,
  `cloud_sync` and `place_replicas` enforcement with signed ledger
  mirroring, and prune/provider refusal (local mock S3 server).
* `limnium-core/tests/worm_audit_chain.rs` — signed deterministic audit
  chain, tamper detection for entries/prev_hash/sequence/signature/
  objects map, expired delete/purge entries, legacy v1 ledger
  compatibility, and hold pin/unpin/list/dry-run + signed hold audit.
* `limnium-core/tests/worm_sync.rs` — provider-side manifest sync
  (`sync_manifests`: uploads `snapshots/<manifest>` with COMPLIANCE
  retention, ledger `manifest:<file>` mirror + chain, rerun skip with no
  PUTs, dry-run zero requests, policy/`lock_manifests`/eligibility/
  retrieval-class refusals, unreadable local manifest failure) and
  provider-side legal-hold sync (`sync_provider_holds`: ADD/UNCHANGED/
  REMOVE reconciliation to zero holds, state file contents, dry-run zero
  requests and no state writes, missing remote object skip + retry,
  policy/eligibility/retrieval-class refusals) against the local mock S3
  server.
* `limnium-core/tests/policy_engine.rs` — policy validation/guardrails,
  secret hygiene, migration, hand-computed cost-model projections,
  retention epochs, determinism, and guardrail refusal.
* `limnium-cli/tests/policy_anomaly_cli.rs` — `policy validate|explain|
  plan|migrate` JSON and `anomalies` end-to-end (scan, pin, dry-run,
  thresholds, `--scan`, `--restore-to`).
* `limnium-cli/tests/worm_hold_cli.rs` — `limnium hold`
  add/list/remove/dry-run/JSON and `limnium worm verify|audit` signed
  chain verification + tamper failure.
* `limnium-cli/tests/worm_s3_cli.rs` — CLI `provider sync` against the
  mock S3 server with compliance WORM policy, retention calls, ledger
  chain audit, and prune refusal.
* `limnium-cli/tests/worm_sync_cli.rs` — CLI `worm sync-manifests` and
  `hold sync-providers` text/JSON/dry-run output, provider-side
  manifest retention + ledger audit, provider legal-hold application,
  idempotent rerun, release-to-zero reconciliation, state file,
  refusals, and the direct-only `--daemon` error.
* `limnium-cli/tests/daemon_anomaly.rs` — live daemon detects an
  in-place encryption snapshot, records the `audit_anomaly` alert,
  delivers the webhook, pins the pre-incident hold, exposes status
  quarantine data, and drives hold IPC.

## Residual scope

* Provider-side manifest sync and provider-side legal-hold mapping
  apply to S3-compatible Object Lock providers only. Local-dir
  providers have no remote Object Lock API and stay protected by the
  local ledger refusal guard; `http` and other non-S3 transports are
  refused (`PolicyRefused`). Retrieval-class tiers (cold storage class
  or `GLACIER`/`DEEP_ARCHIVE` object class) are refused by both flows
  (manifests stay hot/local; legal-hold objects target hot/warm object
  tiers).
* Provider-side legal holds are reconciled only when `limnium hold
  sync-providers` runs (the daemon does not call it automatically);
  snapshot holds themselves remain in `daemon.json` and are audited in
  the local WORM ledger chain.
* `limnium worm sync-manifests` is an explicit operator command; the
  routine `cloud_sync` path stays slabs-only per the cost-honesty law.


## Resilience orchestration (#297)

Canaries/honeytokens, compromised-snapshot detection, quarantine
(`limnium canary`, `limnium quarantine`), clean-room recovery
(`limnium cleanroom`), 3-2-1-1-0 immutable copies, and attested drills
are documented in [`docs/resilience.md`](resilience.md).
