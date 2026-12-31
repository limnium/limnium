# Air-gap export to detachable media (#209)

WORM/Object Lock covers the cloud side and the recovery kit covers the
binaries; the air-gap export covers the data itself: an encrypted,
self-describing, checksummed copy of the vault on a disk that is only
attached during the backup. Ransomware and cloud-credential theft both
argue for a copy that is offline and unreachable by the network.

```sh
# Once per offsite disk: write the volume marker (limnium-export-id).
limnium export init --to /Volumes/OFFSITE

# Attach the disk and export a set (checksums + restore sample):
limnium export run --to /Volumes/OFFSITE --rotate 2 --verify sample

# Verify the newest set (checksums + a restore sample of the copy):
limnium export verify --to /Volumes/OFFSITE

# List the sets on the volume:
limnium export list --to /Volumes/OFFSITE

# Schedule it in the daemon (exports only when the marked disk is attached):
limnium schedule --export-to /Volumes/OFFSITE --export-every 1d --export-rotate 2 --export-verify sample
limnium --daemon export run --to /Volumes/OFFSITE    # one export through the daemon
```

## Volumes are identified by a marker, not by path

`limnium export init --to <dir>` writes `limnium-export-id` (a random
16-byte id) at the volume root. Every export, verify, list, and rotate
command reads that marker and refuses a directory that does not carry
it, so a different disk mounted at the same path (or the wrong path in
a script) can never be mistaken for the offsite volume or receive an
export. Re-running `init` on a marked volume returns the existing id.

## What an export set contains

Each export lands in `Limnium-Export-<YYYYMMDD-HHMMSS>-?/` (a numeric
suffix keeps same-second names unique):

| Entry | Contents |
|---|---|
| `vault/` | Every durable vault file: catalog, manifests, slabs, index, config (`vault.toml`), ledgers (`worm-lock.json`, `tier.json`, `cost.json`, `redundancy.json`, `policy.json`), evidence (`health.json`, `coverage.json`, `catalog.anchor.json`), and the public trusted-signer list `keys/signers.json` so signed manifests verify on restore |
| `SHA256SUMS` | One SHA-256 hex digest per copied file (`vault/…`, `README.md`), sorted by path |
| `README.md` | What the set contains, whether it is sealed at rest, what was left out, and step-by-step restore instructions |
| `export.json` | Manifest: version, set name, time, media id, catalog digest, snapshot count / highest seq, `encrypted`, file/byte counts, skipped files, verify mode and outcome, recovery-kit error if any |
| `recovery-kit/` | The self-contained recovery bundle (binaries, runbook, checksums), best effort — an error is recorded in the manifest, not fatal |

### Never exported

Locks, caches, journals, logs, and every credential-bearing file:
`daemon.json` (webhook tokens, signing-key path), `providers.json`,
`serve.json`, `serve-index.json`, `targets.json`, `ai.json`,
`credentials.json`, `hydration/`, private key material under `keys/`
(everything except the public `keys/signers.json`), and any `*.pem`,
`*.key`, `*.lock`, `*.tmp`, `*.log` file. Every skipped path is listed
in `export.json` and the set's `README.md`.

### Encryption

When the source vault has client-side encryption keys configured, the
drops are already sealed at rest and the export carries them as-is
(`encrypted: true`). An unencrypted vault produces an export whose README
says **NOT sealed** — the export never invents encryption the vault does
not have. Encrypted sets are restore-verified with `--identity <pem>`
(the recipient identity); without it the set is checksum-verified and the
manifest records why the sample did not run.

## Build-verify-rename

An export is written to `<name>.partial/`, never published half-written:

1. copy every included vault file into `vault/` (streamed through
   SHA-256);
2. write `README.md` and `SHA256SUMS`;
3. re-read and check every digest;
4. unless `--verify none`, open the exported vault copy read-only and
   verify its newest snapshot (`--verify sample`: 8 drops; `--verify
   full`: every drop); the read-only open's lock/cache files are removed
   and the digests re-checked afterwards;
5. write optional `recovery-kit/` and `export.json`.

Only then is the set renamed into place. Any failure removes the partial
set and leaves the previous sets intact. Rotation (`--rotate N`) then
deletes the oldest complete sets (`export.json` present) until `N` remain
— nothing outside `Limnium-Export-*` sets is ever deleted.

## Verify

`limnium export verify --to <volume> [--set <name>] [--verify sample|full|none]`
checks the newest complete set (or the named one): the manifest parses,
every listed file exists with the recorded SHA-256, files present but
unlisted are reported as `extra` (transient lock files are not), and a
restore verification of the exported copy runs.

A tampered byte shows as `mismatched`; a deleted file as `missing`; a
failed restore sample as `failed > 0`; all three make `ok: false`.

## Daemon schedule

`limnium schedule --export-to DIR [--export-every 1d] [--export-rotate N] [--export-verify sample|full|none]`
persists an `export` schedule in `daemon.json` (over daemon IPC the same
fields travel in `ScheduleSet.export`). The daemon runs the export on its
schedule loop when it is due:

* **Marked volume attached** — the export runs with the vault's
  configured recipient identity (`identity_key`); on success
  `last_run_ms` is updated, `Status.export.last` carries the manifest,
  and telemetry emits an `export` event.
* **Absent or unmarked** — nothing is written; telemetry emits
  `export-waiting`, a single `waiting_for_media` alert is raised per
  episode (cleared by the next successful export), and the schedule
  retries on the next cycle. `Status.export.waiting_for_media` shows the
  state.
* **Failure** — an `export_failure` alert with the error text.

`limnium --daemon export run [--to DIR] [--rotate N] [--verify MODE]`
runs an immediate export through the daemon (`Request::ExportRun`), with
the schedule's settings as defaults. The direct `limnium export run`
needs the exclusive vault lock, so run it while `limniumd` is stopped.

## Restore from a set

1. Attach the disk and note the set directory.
2. Read-only checks: `limnium snapshots --vault <set>/vault`,
   `limnium verify --vault <set>/vault`, `limnium export verify --to <volume>`.
3. Restore directly (`limnium restore <seq> --to <dest> --vault <set>/vault`)
   or copy `vault/` to a local disk first (`cp -a`) and point
   `LIMNIUM_VAULT` at the copy.
4. Encrypted sets need `--identity <recipient.pem>`.
5. Bare metal: run `recovery-kit/limnium` with `recovery-kit/README` as
   the runbook.

## Threat model assumptions

* **Disk theft**: an encrypted vault's export is sealed at rest; an
  unencrypted vault's export is only as private as the disk (the README
  says so). Credentials never leave the host.
* **Offline copy integrity**: SHA-256 digests catch accidental
  corruption and naive tampering; they are not a signature. Sign
  snapshots (`--signing-key`) so manifests verify against
  `keys/signers.json` (included in the set), and keep `catalog.anchor.json`
  + an offsite anchor copy for rollback detection.
* **Wrong disk**: the volume marker makes a wrong mount path fail
  loudly instead of writing an export onto an arbitrary disk, and
  rotation only removes complete `Limnium-Export-*` sets.
* **Malicious set**: `export verify` never trusts the set's own claim;
  it recomputes every digest and re-verifies drops from the bytes.


## 3-2-1-1-0 orchestration and byte-identical round-trip (#297)

`limnium immutable status|verify-media|rotate-media|roundtrip|runbook`
composes this export workflow with Object Lock presets and the
restore-from-airgap clean room; see [`docs/resilience.md`](resilience.md).
