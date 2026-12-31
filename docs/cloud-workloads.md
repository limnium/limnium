# Cloud workloads, VMs, and Kubernetes backups (#301)

Limnium's workload sources pull cloud-native and virtualisation payloads
into the same flat vault as file and SaaS backups. Every workload is a
configured **endpoint** in `<vault>/workloads.json`; credentials are
OS-keychain references only (`keychain:SERVICE/ACCOUNT`). No telemetry
is produced, and no provider is contacted until an operation runs.

| Kind | Provider | Discovery | Snapshot | Payload | Export formats |
|---|---|---|---|---|---|
| `aws` | AWS `EC2`/`EBS`/`RDS` adapter | `aws/ec2/instances`, `aws/ebs/volumes`, `aws/rds/instances` | `POST aws/ec2/snapshots`, `aws/ebs/snapshots`, `aws/rds/snapshots` | `GET aws/snapshots/<id>/data` | raw, QCOW2, VMDK, VHDX |
| `azure` | Azure VM/disk/SQL adapter | `azure/vms`, `azure/disks`, `azure/sql/databases` | `POST azure/snapshots` | `GET azure/snapshots/<id>/data` | raw, QCOW2, VMDK, VHDX |
| `gcp` | GCP Compute/Cloud SQL adapter | `gcp/instances`, `gcp/disks`, `gcp/sql/instances` | `POST gcp/snapshots` | `GET gcp/snapshots/<id>/data` | raw, QCOW2, VMDK, VHDX |
| `vmware` | VMware vCenter REST | `GET rest/vcenter/vm` | `POST rest/vcenter/vm/<vm>/snapshot` (`quiesce`) | `GET .../snapshot/<id>/data` | raw, QCOW2, VMDK, VHDX |
| `proxmox` | Proxmox VE API | `GET api2/json/nodes/<node>/qemu` | `POST .../qemu/<vmid>/snapshot` (`quiesce`) | `GET .../snapshot/<id>/data` | raw, QCOW2, VMDK, VHDX |
| `hyper-v` | Local Hyper-V image store | `.vhdx`/`.vhd` files under `root_path` | file read (hooks quiesce) | original image bytes | raw, QCOW2, VMDK, VHDX |
| `libvirt` | Local KVM/libvirt storage | `.qcow2`/`.raw`/`.img` files under `root_path` | file read (hooks quiesce) | original image bytes | raw, QCOW2, VMDK, VHDX |
| `kubernetes` | Kubernetes API | ConfigMaps, Secrets, PVCs in `namespace` | CSI `VolumeSnapshot` per PVC | VolumeSnapshot data + redacted manifests | directory restore + optional apply |

## Quick start

```sh
# 1. Store the provider / cluster token in the OS keychain
printf '%s' "$AWS_SESSION_TOKEN" | limnium secret set keychain:limnium-workload/aws --stdin

# 2. Register the endpoint
limnium workload add --id prod-aws --kind aws --scope us-east-1 \
  --api-base https://workload-adapter.example.internal \
  --credential-ref keychain:limnium-workload/aws \
  --pre-hook 'systemctl stop app' --post-hook 'systemctl start app' \
  --hook-timeout-secs 60 --on-pre-failure abort

# 3. Discover and preview (no billable snapshot calls)
limnium workload inventory --id prod-aws
limnium workload preview --id prod-aws

# 4. Back up (requires --confirm; without it only the preview is returned)
limnium workload backup --id prod-aws --confirm

# 5. Restore / export and verify
limnium workload restore --id prod-aws --to ./restore --format vmdk
limnium workload export --id prod-aws --to ./export --format vhdx
limnium workload verify --id prod-aws
```

Kubernetes example:

```sh
limnium workload add --id k8s-prod --kind kubernetes \
  --api-base https://kube-api.example.internal --namespace prod \
  --credential-ref keychain:limnium-workload/k8s-prod \
  --pre-hook 'kubectl annotate ns prod limnium.io/quiesced=true --overwrite' \
  --post-hook 'kubectl annotate ns prod limnium.io/quiesced- --overwrite'
limnium workload backup --id k8s-prod --confirm
limnium workload restore --id k8s-prod --to ./k8s-restore --apply
```

Local hypervisor example (no token required):

```sh
limnium workload add --id hv --kind hyper-v --root-path /vm-images
limnium workload add --id kv --kind libvirt --root-path /var/lib/libvirt/images
```

## CLI reference

```text
limnium workload add --id <id> --kind <kind> [options]
limnium workload list
limnium workload remove --id <id>
limnium workload inventory --id <id>
limnium workload preview --id <id>
limnium workload backup --id <id> [--confirm] [--preview-only] [--tag <tag>]
limnium workload restore --id <id> --to <dir> [--format raw|qcow2|vmdk|vhdx] [--overwrite] [--apply]
limnium workload export --id <id> --to <dir> [--format raw|qcow2|vmdk|vhdx] [--overwrite]
limnium workload verify --id <id>
limnium workload status [--id <id>]
```

Kinds: `aws`, `azure`, `gcp`, `vmware`, `proxmox`, `hyper-v`, `libvirt`,
`kubernetes`.

`add` options:

| Flag | Meaning |
|---|---|
| `--credential-ref keychain:SERVICE/ACCOUNT` | Keychain-only bearer token for AWS/Azure/GCP/VMware/Proxmox/Kubernetes; `env:`/`file:`/inline values are refused |
| `--api-base <url>` | Provider adapter / cluster API base URL (required for HTTP kinds) |
| `--scope <value>` | Region, resource group, project, or Proxmox node (default node `pve`) |
| `--namespace <name>` | Kubernetes namespace to protect (required for `kubernetes`) |
| `--root-path <dir>` | Local image directory (required for `hyper-v` / `libvirt`) |
| `--include <id-or-name>` (repeatable) | Restrict discovery to these items |
| `--pre-hook <cmd>` (repeatable) | Runs before the provider snapshot (quiesce) |
| `--post-hook <cmd>` (repeatable) | Always runs after the attempt (thaw/cleanup) |
| `--post-failure-hook <cmd>` (repeatable) | Runs only after a failed snapshot |
| `--export-hook <cmd>` (repeatable) | Runs after snapshots complete (e.g. Cloud SQL/BigQuery/Snowflake export hooks) |
| `--hook-timeout-secs <n>` | Per-hook timeout (default 120 s) |
| `--on-pre-failure abort\|continue` | Abort the backup (default) or fall back to crash-consistent when a pre-hook fails |
| `--max-attempts`, `--retry-delay-ms`, `--timeout-secs`, `--max-retry-after-ms` | Retry/backoff/timeout policy (defaults 3, 200 ms, 30 s, 60 000 ms) |

## Cost previews

`inventory`, `preview`, and every `backup` compute a deterministic
`WorkloadCostPreview` from discovered logical bytes over the documented
hot/warm/cold price table (`docs/providers.md`). `backup` without
`--confirm` (or with `--preview-only`) returns the preview and performs
**zero** snapshot/export provider calls; `--confirm` is required to
create provider snapshots. Inventory discovery itself is a read-only
provider call.

## Application consistency and quiesce hooks

Hooks are the same explicit exception to the no-subprocesses rule as
the daemon's per-source hooks (#196): user-configured commands run
through the shell (`$SHELL -c`, `cmd /C` on Windows) with a bounded
timeout, captured output (truncated to 2 000 characters), exit code,
and `timed_out` flag.

* `pre` hooks run in order before the provider snapshot. If all succeed
  the backup is **app-consistent** and passes `quiesce=true` to VMware
  or Proxmox (and records quiesced in provider snapshot requests).
* If any `pre` hook fails or `--on-pre-failure continue` is set, the
  backup continues as **crash-consistent**: the provider snapshot is
  requested with `quiesce=false`, failures are reported in
  `hooks`/`hook_failures`, and `notes` records the fallback.
* If a provider rejects a quiesced snapshot (HTTP 400/409/422/500/501
  mentioning quiesce), VMware/Proxmox adapters retry once with
  `quiesce=false` and record `"provider rejected quiesced snapshot;
  crash-consistent fallback used"` in the item notes; the report marks
  `app_consistent=false`, `crash_consistent=true`.
* With `--on-pre-failure abort` (default), a failed `pre` hook runs
  `post_on_failure` and `post`, skips all provider snapshot calls, and
  returns `aborted` in the report (CLI exit status 1).
* `post` hooks always run (success or failure). `export_hooks` run after
  a successful snapshot with `LIMNIUM_WORKLOAD_PHASE=export`; they are
  user-provided integrations for Cloud SQL/BigQuery/Snowflake export
  tools (there is no native BigQuery/Snowflake client in this version).
* Hook environment: `LIMNIUM_WORKLOAD_ID`, `LIMNIUM_WORKLOAD_KIND`,
  `LIMNIUM_WORKLOAD_TAG`, `LIMNIUM_HOOK_PHASE` (`pre`, `post`,
  `post_on_failure`, `export`).

## Storage layout, dedup, and restore/export

* **Cloud and hypervisor items** (VM, disk, database) are staged as raw
  images and committed through `vault.snapshot_device`: content-defined
  chunk deduplication against the whole vault, thin flat manifests,
  device metadata (size, sector size, partition table hash), and the
  existing verify/scrub paths. An identical second backup adds zero new
  drops. Each item records its provider snapshot handle, SHA-256,
  logical size, and snapshot sequence in `<vault>/workloads/<id>/state.json`.
* **Restore** reads the recorded snapshot for each item, restores the raw
  bytes to a private staging file, and writes the requested format:
  * `raw` — the original payload bytes byte-for-byte;
  * `qcow2` — deterministic QCOW2 v3 via the device exporter;
  * `vmdk` — deterministic VMDK monolithicSparse (512-byte sectors,
    64 KiB grains);
  * `vhdx` — deterministic VHDX dynamic container (1 MiB blocks,
    zero-padded virtual size).
  Every export is read back and verified against the stored SHA-256
  (QCOW2 via `device::Qcow2Source`, VMDK/VHDX via the built-in readers);
  any mismatch fails the restore and sets `verified=false`.
* **Kubernetes** backups write a fresh staging tree and snapshot it in
  one normal vault snapshot:
  * `k8s/<namespace>/manifests/configmaps/<name>.json`
  * `k8s/<namespace>/manifests/secrets/<name>.json` — every `data` and
    `stringData` value is replaced with `limnium:redacted` and a
    `_limnium_redacted_sha256` map records the SHA-256 of each original
    value; **plaintext secret values never reach the vault**.
  * `k8s/<namespace>/manifests/persistentvolumeclaims/<name>.json`
  * `k8s/<namespace>/manifests/volumesnapshots/<pvc>.json`
  * `k8s/<namespace>/volumes/<pvc>/data.img` — CSI VolumeSnapshot data.
  Restore writes the same tree into `--to`. With `--apply`, ConfigMap,
  PVC manifests and PVC volume data are posted back to the namespace
  (`POST /api/v1/namespaces/<ns>/configmaps|persistentvolumeclaims` and
  `/persistentvolumeclaims/<pvc>/data`); redacted secrets are skipped
  and counted in `skipped_secrets` so a redacted value can never
  overwrite a live secret.

## Credentials and secret hygiene

* `workloads.json` contains credential **references** only and is
  serialized with `deny_unknown_fields`, so raw token fields are
  refused. Local providers need no credential.
* Tokens resolve from the injected keychain backend
  (`keychain:SERVICE/ACCOUNT` only); missing entries name the reference
  and never echo a secret. HTTP client `Debug` output and error messages
  redact auth headers and tokens.
* Kubernetes service-account tokens should be RBAC-scoped to the target
  namespace (`get/list` ConfigMaps, Secrets, PVCs; `create` VolumeSnapshots
  and the restore resources).
* The state file records snapshot sequences, SHA-256 digests, and hook
  output (which is user-command output, captured/truncated); it never
  stores provider tokens.

## Rate limits, retries, and error handling

All HTTP provider calls share one bounded retry policy: retryable
statuses `408`, `429`, `500`, `502`, `503`, `504` and retryable
transport failures are retried up to `max_attempts` (default 3) with
exponential backoff from `retry_delay_ms` (default 200 ms); numeric
`Retry-After` values are honored and clamped to `max_retry_after_ms`
(default 60 s). `WorkloadBackupReport.rate_limit_retries` counts the
retries consumed by a backup. On exhaustion, `429` maps to
`RateLimited`, other statuses to `Status { code, message }` with a
bounded, secret-free provider message, and `404` to `NotFound`.

## Daemon / scheduling and policy

Workload backups are invoked explicitly (`limnium workload backup
--confirm`) so billable provider snapshots never run implicitly. A
scheduled wrapper can call the CLI/ library API
(`backup_workload`/`backup_workload_with`) from cron, launchd, systemd,
or the operator's own automation; output is JSON (`--json`) for
machine consumption. Retention uses the vault's normal snapshot
retention policy (`limnium retention`/prune) since every workload item
is a standard flat snapshot (`workload:<id>` / `workload:<id>:<item>`
tags).

## Tests and mocks

All mocks are in-process std-TCP servers
(`limnium-core/tests/common/cloud_workloads.rs`):

* `MockWorkloadApi::start_aws/start_azure/start_gcp` — inventory
  endpoints, snapshot create (`quiesce` recorded), snapshot data export,
  failure injection, request recording.
* `MockWorkloadApi::start_vmware/start_proxmox` — VM inventory, quiesced
  snapshot with injectable rejection (crash-consistent fallback), disk
  data export.
* `MockWorkloadApi::start_kubernetes` — ConfigMaps/Secrets/PVCs, CSI
  VolumeSnapshot create + data, apply endpoints recording applied
  objects and volume bytes.
* Local providers use temporary `.vhdx`/`.raw`/`.qcow2` directories.

Suites:

* `limnium-core/tests/cloud_workloads.rs`:
  * AWS: inventory → preview (zero snapshot calls) → unconfirmed backup
    (still zero) → confirmed backup → raw restore byte-identical →
    QCOW2/VMDK/VHDX export verification → dedup second backup
    (`new_drops = 0`) → 429/503 retry/backoff → verify; Azure and GCP
    inventory + backup + verified VMDK export.
  * VMware: app-consistent hooks succeed while provider rejects quiesce
    → fallback recorded (`quiesce` flags `[true, false]`); pre-hook
    failure abort (no snapshot call, exit code 7, `post_on_failure` +
    `post`); `continue` policy crash-consistent fallback; Proxmox
    backup + verified VHDX export.
  * Hook timeout (`sleep 5`, timeout 1 s, unix): `timed_out=true`,
    output contains "timed out", crash-consistent fallback.
  * Hyper-V / libvirt local directories: discovery/filter, raw restore
    byte-identical, QCOW2/VMDK/VHDX round-trip verification.
  * Kubernetes: inventory (PVC `1Gi` size), backup with 429 retry,
    redacted secret JSON (no plaintext/base64, SHA-256 commitment
    matches), volume data restore, apply to namespace (ConfigMap + PVC
    applied, redacted Secret skipped, volume bytes posted), verify.
  * Optional integration tests self-skip with a printed reason when
    `qemu-img`, `LIMNIUM_LIBVIRT_DIR`, or `LIMNIUM_HYPERV_PATH` is
    unavailable; when `qemu-img` is present it converts every exported
    QCOW2/VMDK/VHDX image and checks byte equality with the raw payload.
* `limnium-cli/tests/workload_cli.rs`: `workload add/list/inventory/
  preview/backup (preview + confirm)/restore/export/verify/status/remove`
  on a local libvirt image directory, plus keychain-only credential and
  required `root_path` validation.

## Scope and limitations (honest)

* **Provider adapter contract**: cloud/VMware/Proxmox endpoints are
  Limnium's normalized HTTP adapter contract (inventory/snapshot/data
  paths listed above) carrying a keychain bearer token. They are **not**
  direct AWS SigV4 / Azure AD / GCP IAM / vSphere session / Proxmox
  ticket clients in this version — a deployment fronts each provider
  with an adapter that maps these paths to the real provider APIs (or a
  mock for tests). No cloud SDK or C dependency is used.
* **AWS**: EC2/EBS/RDS inventories and snapshots are modeled through
  the adapter; there is no S3 bucket-versioning backup or AMI metadata
  export in this version.
* **Azure**: VM/disk snapshots and SQL database payloads only; no
  Azure Blob inventory.
* **GCP**: Compute instances/disks and Cloud SQL; BigQuery and
  Snowflake export are user-provided `--export-hook` commands rather
  than native API clients.
* **VMware/Hyper-V**: vCenter REST snapshots and local Hyper-V image
  files; there is no VDDK transport, no WMI/VSS integration (use
  pre/post hooks for VSS or guest quiescing), and no restore-back-to-VM
  API call (restore writes verified disk images for import).
* **Proxmox**: QEMU VMs via the API adapter; LXC containers and
  `vzdump` integration are not implemented; restore is to image files.
* **libvirt**: local image directory scanning; no QMP/libvirt daemon
  socket protocol, no live QEMU guest-agent freeze (hooks cover
  quiescing); qcow2 images are stored and exported as their original
  bytes, not parsed/converted to raw.
* **Kubernetes**: namespace-scoped ConfigMaps, Secrets, PVCs, and CSI
  VolumeSnapshot export via the cluster's snapshot data endpoint; the
  real CSI restore requires a CSI driver restore path — `--apply`
  posts manifests and PVC data to the namespace data endpoint modeled
  here. Redacted secrets are never re-applied; operators must re-apply
  secret values from their own secret manager. There is no
  cluster-scoped (non-namespaced) resource backup.
* **Images**: QCOW2 exports reuse the device writer and are verified by
  reading back through `device::Qcow2Source`; VMDK and VHDX writers are
  deterministic containers verified by built-in readers and (when
  installed) `qemu-img`. A raw image whose length is not a multiple of
  the sector/block size is zero-padded in VMDK/VHDX containers and the
  padding is verified to be zero. There is no compression or
  incremental changed-block bitmap in workload backups (the vault's
  content-defined chunks provide deduplication).
* **Scheduling**: no daemon-owned workload scheduler yet; run
  `limnium workload backup --confirm` from cron/launchd/systemd or
  call the library API.
