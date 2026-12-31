# Resilience: clean room, ransomware detection, immutable 3-2-1-1-0 copies, and attested drills (#297)

This guide covers the resilience orchestration layered on top of the
existing restore drill, anomaly detector, WORM ledger, and air-gap
export:

| Capability | CLI | Core |
|---|---|---|
| Isolated clean-room recovery | `limnium cleanroom run` | `limnium_core::resilience::run_cleanroom` |
| Ransomware canaries + detection + alerts | `limnium canary plant\|list\|scan` | `limnium_core::resilience::canary` |
| Quarantine workflow | `limnium quarantine list\|apply\|release` | `limnium_core::resilience::canary::{apply,release,list}_quarantine` |
| Immutable / air-gapped 3-2-1-1-0 orchestration | `limnium immutable status\|configure\|preset\|presets\|verify-media\|rotate-media\|roundtrip\|runbook\|lock` | `limnium_core::resilience::immutable` |
| Attested RTO/RPO drill evidence + trend + schema | `limnium drill --attest`, `limnium drill --verify\|--trend\|--schema`, `limnium cleanroom run --attest` | `limnium_core::resilience::evidence` |

All commands are direct-only (no daemon IPC), pure Rust, deterministic,
and emit no telemetry. Nothing is sent over the network unless you
explicitly point a source or alert webhook at an endpoint.

## Clean room / isolated recovery environment

```sh
# Plan only: validate the profile and estimate files/bytes.
limnium cleanroom run 42 --dry-run

# Local owner-only sandbox (no sockets opened), restore + drift + scan +
# drill + teardown, then sign the JSON + Markdown drill report.
limnium cleanroom run 42 --network none --attest \
  --signing-key signer.pem --out drill.json --markdown drill.md

# Prepare a bootable QCOW2 image (EROFS-verified) and a QEMU launch plan.
limnium cleanroom run 42 --target qemu-vm --keep-scratch

# Container sandbox launch plan (`docker run --network none --read-only`).
limnium cleanroom run 42 --target container \
  --container-image limnium-cleanroom:latest

# Restore from an air-gap export set (verifies SHA-256 + restore sample first).
limnium cleanroom run --from-airgap /Volumes/OFFSITE/Limnium-Export-... \
  --network none --attest --signing-key signer.pem
```

### Operator profile

`--profile cleanroom.json` supplies one reusable isolated recovery
profile (`CleanRoomProfile`):

```json
{
  "name": "dr-site",
  "target": "local-sandbox",
  "network": "none",
  "host": "isolated-recovery-host-01",
  "scratch_parent": "/Volumes/recovery-scratch",
  "drill": true,
  "verify_paths": ["srv/payments"],
  "max_restore_bytes": 1099511627776
}
```

`network` must be `none`, `isolated`, or `airgap` — anything else
(`bridge`, `host`, …) is refused. `verify_paths` restricts drift checks
to clean relative paths. `max_restore_bytes` refuses a snapshot whose
logical size exceeds the honest estimate.

### What one run does

1. **profile** — validates the isolation policy.
2. **estimate** — reads the snapshot listing (no slab reads) and reports
   files/bytes that will be restored.
3. **standup** — creates an owner-only (`0700`) scratch directory outside
   the vault (must not be inside the vault).
4. **restore** — restores the full snapshot into the sandbox.
5. **drift** — compares restored files against the manifest: missing,
   unexpected, and size mismatches across the whole selection, plus a
   deterministic content sample verified against manifest bytes.
6. **scan** — scans the restored tree for ransomware extensions and
   high-entropy artifacts.
7. **drill** — optionally runs the attestation drill (`limnium drill`)
   with EROFS self-verification and RPO/RTO timing.
8. **launch-plan** — records how the target would run. The
   `local-sandbox`/`mock` target runs in-process (`executed: true`). The
   `qemu-vm` target writes a self-verifying QCOW2 image and a launch plan
   with `-nic none -snapshot`, read-only virtio drive; the `container`
   target emits `docker run --network none --read-only --tmpfs /tmp -v
   <sandbox>:/restore:ro`. Neither spawns a subprocess — the report says
   `executed: false` with an explicit `honest_skip` note.
9. **teardown** — removes the sandbox unless `keep_scratch` is set, and
   reports `scratch_cleaned`.

The report (`CleanRoomReport`) is JSON with `passed`, per-step status,
drift counts, scan summary, drill report, launch plan, and Markdown
rendering via `limnium_core::resilience::render_cleanroom_markdown`.
`--attest` wraps the embedded drill report in a signed
`AttestedDrillReport`, appends a trend point, writes JSON + Markdown
(default `<vault>/drills/`), and raises a `sla_breach` alert when a
target is missed.

## Ransomware canaries and compromised-snapshot detection

```sh
# Plant honeytoken files in a protected source tree (saved to <vault>/canaries.json).
limnium canary plant ~/Documents --count 4 --seed 7
limnium canary list

# Scan the latest snapshot (or --seq N / --dir restored-tree) for canary
# violations and snapshot-delta anomalies.
limnium canary scan --seq 12

# On detection: record the alert, quarantine the compromised snapshot,
# and pin the newest clean recovery snapshot.
limnium canary scan --seq 12 --quarantine --reason "ransomware simulation"
```

Canary files contain a deterministic tripwire token
(`LIMNIUM-CANARY:<id>:<digest>`) at enticing lure paths. The manifest
records each path, size, and BLAKE3 digest. Detection classifies:

| Indicator | Meaning |
|---|---|
| `canary_encrypted` | canary content changed and now has near-random entropy (`>= 7.5` bits/byte) |
| `canary_modified` | canary content changed |
| `canary_deleted` | canary path is missing from the snapshot/restored tree |
| `canary_renamed` | the canary's file stem moved to a different extension in the same directory |
| anomaly evidence | suspicious extensions, entropy spikes, mass deletion/modification/rename from `limnium anomaly` thresholds |

Verdicts:

* `clean` — canaries intact, no anomaly signals;
* `anomaly` — snapshot-delta anomaly signals without ransomware indicators;
* `ransomware_suspected` — canary violation or suspicious-extension /
  entropy-spike signals.

The report carries `recommended_recovery_seq` — the newest snapshot for
the same source whose canaries are all intact (or the pre-incident
snapshot from the anomaly incident). False-positive controls are the
existing anomaly thresholds (`policy.anomaly` or `--thresholds file`):
small edits below the floors stay `clean`, and a single modified canary
is always a violation.

Policy-driven alerts use two new alert kinds:
`ransomware_suspected` and `anomaly` (and `sla_breach` for drills). The
alert carries `details.recommended_recovery_seq` and is recorded in
`alerts.json` and delivered to configured webhooks. `limnium canary scan`
exits non-zero when the verdict is not `clean`.

### Quarantine workflow

```sh
limnium quarantine apply 12 --clean-recovery 11 --reason "encrypted canaries"
limnium quarantine list
limnium quarantine release 12 --reason "investigation closed"
```

`quarantine apply` records the compromised snapshots in
`<vault>/quarantine.json` and pins both the compromised snapshots and the
recommended clean recovery snapshot through the existing legal-hold
mechanism (`daemon.json` `retention.hold`, audit entries appended to the
WORM hash chain). Pinned snapshots survive pruning; the clean recovery
point stays protected until explicitly released. Release clears the hold
on the quarantined snapshot, leaves the clean recovery hold in place, and
keeps the record with `released_ms`/`release_reason`.

### Restored-tree scanning

`limnium canary scan --dir <restored>` runs the same canary checks plus
the existing `scan_restore_target` (suspicious extensions and entropy
sample) over a restored directory. It is also available as
`limnium anomalies --scan <dir>`.

## Immutable / air-gapped 3-2-1-1-0 orchestration

```sh
# Evaluate the model: 3 copies, 2 media, 1 offsite, 1 offline, 1 immutable, 0 errors.
limnium immutable status

# Configure the offline volume, rotation, independent copy, and SLA targets.
limnium immutable configure --airgap-volume /Volumes/OFFSITE --rotate 7 \
  --offline-media ironkey-01 --independent-copy gcs-immutable \
  --sla-rto 5m --sla-rpo 1d

# Preview or apply a WORM / Object Lock retention preset to policy.json.
limnium immutable presets
limnium immutable preset --name immutable-90d           # preview
limnium immutable preset --name immutable-90d --apply

# Verify / rotate the offline media and prove a byte-identical round-trip.
limnium immutable verify-media --to /Volumes/OFFSITE
limnium immutable rotate-media --to /Volumes/OFFSITE --keep 2
limnium immutable roundtrip --to /Volumes/OFFSITE --seq 42

# Record local WORM manifest locks and print the restore runbook.
limnium immutable lock
limnium immutable runbook --out AIRGAP-RESTORE.md
```

### The 3-2-1-1-0 checks

| Check id | Passes when |
|---|---|
| `3.copies` | at least 3 copies across configured providers and air-gap media |
| `2.media` | at least 2 distinct media classes |
| `1.offsite` | at least 1 non-local copy |
| `1.offline` | a marked air-gap volume with at least one complete set and no failed verification |
| `1.immutable` | an active WORM/Object Lock policy with a retention window and either an object-lock-capable provider or the local append-only guard, and a valid WORM audit |
| `1.independent` | an explicit `independent_copy` provider or the air-gap copy |
| `0.errors` | WORM audit chain valid, last air-gap verify ok, last round-trip ok |

Providers are read from `redundancy.json`, `policy.json`
`placement.providers`, or derived from `providers.json` endpoints.
Provider compatibility (`provider_compatibility`) reports which
transports can enforce server-side immutability: S3-compatible Object
Lock, GCS object retention/holds, and Azure Blob immutability policies
are capable; local-dir, HTTP, WebDAV, Dropbox, Google Drive, OneDrive,
SFTP, and SMB are not (pair them with the WORM ledger or an air-gap
copy).

### WORM / Object Lock presets

| Preset | Mode | Days | Scope |
|---|---|---:|---|
| `immutable-30d` | governance | 30 | manifests + slabs, local append-only |
| `immutable-90d` | governance | 90 | manifests + slabs, local append-only |
| `immutable-1y` | compliance | 365 | manifests + slabs, local append-only |
| `immutable-3y` | compliance | 1095 | manifests + slabs, local append-only |
| `immutable-7y` | compliance | 2555 | manifests + slabs, local append-only |

`--apply` validates the preset against `policy.placement.providers`
(refusing when providers are declared but none is flagged
`object_lock`) and writes the `worm` section of `policy.json`; all other
policy fields are preserved. `immutable lock` (or `limnium worm
sync-manifests` for remote providers) records manifest locks in
`worm-lock.json` with the signed audit chain.

### Byte-identical round-trip

`limnium immutable roundtrip --to <volume>`:

1. exports a new air-gap set (no recovery-kit binaries; pure vault copy);
2. verifies the set (checksums + sampled/full restore verification);
3. restores the snapshot from the exported vault copy **and** from the
   live vault into isolated scratch directories;
4. compares the two trees by relative path set, file sizes, and
   per-file BLAKE3 (named `original`/`exported` `TreeDigest`s);
5. when the WORM policy is active, locks each snapshot manifest in the
   WORM ledger (signed when a signing key is configured);
6. records `last_roundtrip_ok` in `resilience.json`.

`passed` requires the verification, byte-identical trees, clean scratch
teardown, and a valid WORM chain. `immutable verify-media` records the
air-gap verification outcome used by the `1.offline` and `0.errors`
checks. `immutable runbook` renders the step-by-step restore-from-airgap
runbook including the `cleanroom run --from-airgap` command.

## Attested recovery drills (RTO/RPO evidence)

```sh
# Run a drill, sign the attestation, write JSON + Markdown, append a trend point.
limnium drill 42 --seed 7 --sample 16 --rto-target 5m --rpo-target 1d \
  --attest --signing-key signer.pem \
  --out report.json --markdown report.md

limnium drill --verify report.json    # exits non-zero on tamper / bad signature
limnium drill --trend                 # trend dashboard (JSON with --json)
limnium drill --schema                # JSON Schema (draft 2020-12)
```

An `AttestedDrillReport` contains:

* the full `DrillReport` (sampled files, BLAKE3 content/metadata checks,
  drop verification, EROFS self-verification, RTO/RPO timing, pass/fail);
* `report_blake3` — BLAKE3 of the serialized report;
* mirrored summary fields (`passed`, `rto_ms`, `rpo_age_ms`,
  `bytes_restored`, `bytes_verified`, `files_checked`, `restored`,
  `sla_breach`) checked against the report on verify;
* `sla` — targets, RTO/RPO verdicts, breach flag;
* `verify_coverage` — accumulated verify-coverage ledger + last verify
  run (`coverage.json` / `health.json`);
* `anchor` — `catalog.json` digest, anchor digest/presence, and witness
  receipt count;
* `signature` (hex `.limsig` over the unsigned document, `signer` public
  key hex). Signing pins the key in `keys/signers.json`.

`limnium drill --verify` recomputes the digest, checks the mirrored
summary and SLA flag, and verifies the signature against pinned trusted
signers. Any tampered byte — in the report or in the summary — fails
verification. Unsigned attestations verify as `ok: false` (`unsigned`).

### Trend dashboard and SLA alerts

`<vault>/drills/trend.json` stores up to 500 points
(`recorded_ms`, `snapshot`, `passed`, `rto_ms`, `rpo_age_ms`, targets,
`rto_ok`, `rpo_compliant`, `sla_breach`, bytes, files, `report_blake3`,
`signed`). `limnium drill --trend` returns the points and a summary:
runs, passed/failed, signed runs, SLA breaches, pass rate, latest/worst/
mean RTO, latest/worst RPO age, and RTO/RPO trend direction
(`improving`/`degrading`/`stable`/`insufficient-data`).

When `--attest` produces an attestation that misses its RTO or RPO
target (or a breach is detected), Limnium records and delivers a
`sla_breach` alert (`snapshot`, `rto_ms`, `rpo_age_ms`, targets).

### Compliance and coverage integration

The verify-coverage ledger is embedded in every attestation, and
`limnium compliance report` now includes a `recovery` evidence section
(drills recorded, latest snapshot/pass, SLA breaches, signed runs) and a
`recovery.drill` check: `pass` when the latest drill passed with no SLA
breaches, `warn` when no attested drill has been recorded, and `fail`
when the latest drill failed or breached its SLA.

## JSON Schema

`limnium drill --schema` prints the JSON Schema (draft 2020-12) for the
attestation document (`$id:
https://limnium.com/schemas/drill-attestation-v1.schema.json`). The
schema is also returned by
`limnium_core::resilience::drill_report_schema()`.

## Related

* [`docs/ransomware.md`](ransomware.md) — anomaly thresholds, WORM
  policy, legal holds.
* [`docs/air-gap.md`](air-gap.md) — air-gap export sets and media markers.
* [`docs/compliance.md`](compliance.md) — signed compliance report and
  control mapping.
* [`docs/universal-restore.md`](universal-restore.md) — bootable VM
  images and QEMU usage.
