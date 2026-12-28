# Pre/post-snapshot command hooks (#196)

Application-consistent backups want a quiesce point: flush and lock a
database, stop a container, freeze a VM. Each protected source can carry
up to three hook lists that run around every snapshot of that source —
from the daemon and from a direct `limnium backup` of a configured
source:

| Hook list         | When it runs                                               |
|-------------------|------------------------------------------------------------|
| `pre`             | before anything captures the source (including the opt-in APFS local snapshot) |
| `post`            | after the snapshot attempt, **always** — success, failure, or a pre-hook abort |
| `post_on_failure` | only after a failed snapshot, **before** `post`            |

`post` always running is the safety contract: a source that was quiesced
by `pre` is never left quiesced.

## Configuration

Hooks live per source in `<vault>/daemon.json` (`sources[].hooks`).
`policy.json` stays data-only; the policy engine preserves the hooks
configured for a source across `limnium policy apply`, and `limnium
policy show` lists them.

```json
{
  "sources": [
    {
      "path": "/srv/postgres",
      "tag": "postgres",
      "hooks": {
        "pre": ["pg_ctlcluster 16 main stop -- -m fast"],
        "post": ["pg_ctlcluster 16 main start"],
        "post_on_failure": ["logger 'limnium: postgres snapshot failed'"],
        "timeout_secs": 120,
        "on_pre_failure": "abort"
      }
    }
  ]
}
```

### CLI

```sh
# Attach hooks where a source is added (replaces any existing hooks):
limnium schedule --source ~/photos \
  --hook-pre "docker stop photos" \
  --hook-post "docker start photos" \
  --hook-timeout 180

# Change hooks on an existing source by path or tag:
limnium schedule --hook-source photos --hook-pre "docker stop photos" --hook-post "docker start photos"

# Abort (default) or continue when a pre hook fails:
limnium schedule --hook-source photos --hook-pre "flush" --on-pre-failure continue

# Remove every hook from a source:
limnium schedule --hook-source photos --clear-hooks

# Inspect:
limnium schedule --list          # per-source "hooks: N pre · N post · ..." line
limnium schedule --list --json   # full hooks object
limnium policy show              # "hooks for <path> (tag <tag>): ..." + source_hooks JSON
```

Hook flags replace the source's hooks as a whole (a set operation, like
exclusions); pass all lists you want to keep. Providing hook flags
requires `--source` or `--hook-source`. Over daemon IPC they travel in
`ScheduleSet.hooks` (`HooksUpdate { source, hooks }`).

## Execution model

* Commands run one at a time, in list order, through the user's shell:
  `$SHELL -c <command>` on Unix (`/bin/sh` when `$SHELL` is unset),
  `cmd /C <command>` on Windows.
* The environment is cleared first and rebuilt from a minimal allowlist
  (`PATH`, `HOME`, `TMPDIR`, `TEMP`, `SystemRoot`, `USERPROFILE`) plus:

  | Variable              | Value                                                    |
  |-----------------------|----------------------------------------------------------|
  | `LIMNIUM_HOOK_PHASE`  | `pre`, `post`, or `post_on_failure`                      |
  | `LIMNIUM_SOURCE`      | source path                                              |
  | `LIMNIUM_SOURCE_TAG`  | source tag                                               |
  | `LIMNIUM_SNAPSHOT_SEQ`| snapshot sequence (set for `post` / `post_on_failure` once the snapshot landed; absent for `pre`) |

  Provider tokens or other secrets in the daemon's own environment never
  reach a hook.
* A failing hook does not skip the remaining hooks of its phase — every
  `pre` command runs so a quiesce is always paired with its resume.
* `timeout_secs` (default 120, per command) bounds each hook. A hook
  that outlives it is killed and recorded as `timed_out: true`.
* stdin is `/dev/null`; stdout and stderr are drained concurrently (a
  chatty hook cannot block on a full pipe), combined, passed through the
  diagnostics redactor (tokens, `password=`-style assignments, private
  keys, filesystem paths become `[REDACTED]` / `<redacted-path>`), and
  truncated to 2 000 characters.

### Failure policy

`on_pre_failure` decides what a failed `pre` hook means:

* `abort` (default) — the snapshot is **skipped**: the source may be
  half-quiesced, so no snapshot is taken. The daemon records a
  `snapshot-skipped` telemetry event (`reason: "pre_hook"`), raises a
  `hook_failure` alert per failed command, and still runs `post`.
  A direct `limnium backup` prints the hook failures, runs `post`,
  exits non-zero, and does not record a snapshot.
* `continue` — the snapshot runs anyway; the failure is telemetry,
  a `hook_failure` alert, and `hooks.failed` in the snapshot result.

A failed `post` or `post_on_failure` hook never changes the snapshot
outcome; it is telemetry + a `hook_failure` alert.

## Observability and audit

* Alert kind `hook_failure` (`AlertKind::HookFailure`) fires once per
  failed command with details `tag`, `phase`, `command` (redacted),
  `exit_code`, `timed_out`, `output` (redacted, truncated), and routes
  to webhooks that subscribe to it (`limnium notify --events hook_failure`).
* Telemetry event `hooks` per phase: `tag`, `source`, `phase`, and the
  outcome list (`command`, `ok`, `exit_code`, `timed_out`, `output`,
  `duration_ms`).
* The daemon `snapshot` telemetry event carries `hooks: { pre, post,
  failed }` when the source has hooks; `snapshot_success` /
  `snapshot_failure` alerts carry `hooks_failed` when a hook failed.
* A direct `limnium backup --json` of a hooked source includes
  `hooks: { pre, post, post_on_failure, failed }`.

## Security model

Hooks are the one documented, explicit exception to the "no subprocesses
in product paths" law: they are user-configured commands, visible in
`daemon.json`, `limnium schedule --list`, and `limnium policy show`, and
run only for their own source. They execute with the daemon user's
privileges; the IPC socket that can configure them is user-only, like
every other daemon control. Never point a hook at data downloaded from
an untrusted source.

## Related

* Backup exclusions: [`docs/time-machine.md`](time-machine.md#backup-exclusions-skip-paths-globs-and-sizes-157)
* Alert kinds and webhooks: [`docs/onboarding-alerts-diagnostics.md`](onboarding-alerts-diagnostics.md#alerts-and-notifications)
* Policy engine: [`docs/policy.md`](policy.md)
