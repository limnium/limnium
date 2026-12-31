# Onboarding, alerts, and diagnostics (#91, #107)

This note documents the shipped first-run onboarding wizard, the
webhook alerting path, and the diagnostics/log viewer, plus the
support workflow and manual checklist. Binding laws still apply:
IPC-first (the GUI is a client of `limniumd`; every action has a CLI
twin), trust law, cost honesty, and air-gapped default (nothing leaves
the machine unless the user configures it).

## 1. First-run onboarding wizard (GPUI)

Implemented in `limnium-app/src/onboarding.rs` (pure state/probe logic)
and `limnium-app/src/screens.rs` (`OnboardingUi`, rendered as a
full-window wizard while open). Shared vault/key/schedule actions live
in `limnium-cli/src/setup.rs` — the same code paths `limnium init`,
`limnium key …`, and direct `limnium schedule` use.

### Detection and persistence

* App-local preferences are JSON at `$LIMNIUM_APP_PREFS`, else
  `~/.limnium/app-settings.json` (`limnium-app/src/prefs.rs`):
  `vault_path`, `onboarding_completed`, `onboarding_dismissed`,
  `crash_reports_consent` (default `false`), `native_notifications`
  (default `true`; see §2), and `menu_bar_status` (default `true`; the
  macOS menu-bar extra / Linux `StatusNotifierItem` / Windows
  notification-area tray, see §2).
* The wizard opens at launch when `onboarding_dismissed` is false and
  either onboarding has not been completed (first launch) or the active
  vault is missing/uninitialized (`catalog.json` absent).
* Finishing sets `onboarding_completed` + `onboarding_dismissed`; the
  Skip button sets `onboarding_dismissed` only (never claims
  completion). Settings → Help & diagnostics → **Setup Wizard…**
  reopens it (`reopen_onboarding`).
* Active vault directory resolution: `$LIMNIUM_VAULT` (env override),
  then the saved `vault_path`, then `~/.limnium/vault`.

### Steps

1. **Vault** — shows the path and a live probe (missing / not
   initialized / vault initialized·daemon connected / vault
   initialized·daemon offline). **Initialize Vault** calls
   `limnium_cli::setup::init_vault` (idempotent `Vault::open` +
   `vault.toml`); **Open Existing Vault…** uses the native folder picker
   and validates `catalog.json`. Next is refused until a vault is ready.
2. **Sources** — lists the real `daemon.json` sources (never the
   offline sample fixtures), native **Choose Folder…** picker + manual
   path input. With `limniumd` connected it uses `Request::ScheduleSet`
   over IPC; offline it calls the shared direct `apply_schedule_update`
   (CLI parity) and says the change is saved to `daemon.json` until the
   daemon starts.
3. **Schedule (RPO)** — the same 5 m / 15 m / 1 h / Daily choices as
   Settings. Online: IPC `Request::ScheduleSet`; offline: direct
   `daemon.json` update, with the same honest note.
4. **Encryption** — shows key-store status (`VaultKeyStore::list`: enabled
   flag, recipient count), identity/signing key paths from `daemon.json`.
   * **Create Identity & Enable** generates an X25519 recipient
     identity (file path editable, default
     `~/.limnium/keys/identity.json`, never overwrites an existing
     file), wraps a fresh vault master key to it (`VaultKeyStore::init`),
     and records `identity_key` in `daemon.json`.
   * **Use Identity File / Choose Identity File…** imports an existing
     recipient identity. On a fresh vault it initializes encryption;
     if the identity is already a recipient it is idempotent; a
     different recipient on an already-encrypted vault is refused with
     the CLI's `limnium key add <public> --identity <existing>` guidance
     (adding a recipient needs an existing recipient identity).
   * **Generate Signing Key** creates an Ed25519 PKCS#8 PEM at
     `~/.limnium/keys/signing.pem` (or reuses an existing one) and sets
     `signing_key` in `daemon.json`.
   * Key actions are direct (like the CLI's excluded `init`/`key`
     commands); restart `limniumd` after changing keys.
5. **Cloud providers** — honest placeholder in the wizard: shows the
   configured provider count and points at provider endpoint setup in
   **Settings → Provider setup** (add/edit/test/bootstrap/sync/schedule
   over daemon IPC) or the CLI (`limnium provider add …`). Continue is
   always allowed; local vaults need zero providers.
6. **Finish** — summary (vault, readiness, sources, RPO, encryption)
   plus an honest offline banner when `limniumd` is not running;
   Finish persists completion and lands on Overview.

### Offline behavior

When `limniumd` is unreachable the wizard stays usable for vault
initialization, direct `daemon.json` configuration, and key setup;
every step states plainly that snapshots need `limniumd` and Skip /
Finish work without it. No sample-data fixtures are presented as real
config in the wizard (it reads `daemon.json` / key state directly).

## 2. Alerts and notifications

### Events

`limnium-core/src/notify.rs` defines `AlertKind`:
`snapshot_success`, `snapshot_failure`, `at_risk`, `low_space`,
`audit_anomaly`, `duplicates_found`, `verify_failure`, `por_failure`,
`anchor_rollback`, `hold_change`, `waiting_for_media`, `hook_failure`,
`export_failure`, and `test` (the
app's native notifications match kinds by wire name).

* **snapshot_success / snapshot_failure** — raised by the daemon's
  per-source snapshot run (`run_source_snapshot_with`). Cancellation is
  not an alert. Failure messages use the source tag + error text;
  message/detail text passes the diagnostics redactor.
* **low_space** — raised alongside `snapshot_failure` when the error
  text indicates an out-of-space condition (`No space left`, `ENOSPC`,
  `disk full`, …), and raised by the pre-snapshot free-space guardrail
  when `policy.json` `guardrails.min_free_space_bytes` is not met: the
  daemon skips the snapshot (telemetry `snapshot-skipped`, reason
  `min_free_space`) and raises a `low_space` alert with detail bytes
  (`available_bytes`, `required_bytes`, `tag`, `source`, `reason`).
* **at_risk** — `check_at_risk` in the schedule loop raises one alert
  per episode when the time since the last successful snapshot exceeds
  2× the configured RPO. A successful snapshot re-arms it.
* **audit_anomaly** — the periodic scrub raises it when failed drops
  are reported or the scrub errors; the scheduled restore drill raises
  it when it fails or errors.
* **duplicates_found** — the opt-in recurring duplicates monitor
  (`daemon.json` `duplicates_monitor`) raises it when a scheduled tick
  finds new duplicate/similarity clusters absent from the previous scan
  (the first successful scan is a silent baseline). Details carry
  `new_clusters`, per-kind new counts, total cluster/scan counts, exact
  `bytes_reclaimable`, `similar_potential_bytes`, and capped new
  cluster keys; never file paths. See `docs/space-duplicates.md`.
* **verify_failure** (#211) — a non-dry-run policy scrub that finds
  failing drops raises it alongside the `audit_anomaly` alert.
* **por_failure** (#211) — reserved for the proof-of-retrievability
  checks surfaced with the LimniFS 0.4 engine (#201); parse/format
  support is present now.
* **anchor_rollback** (#211) — `limnium anchor verify` records it (and
  fans it out) when the signed catalog anchor does not verify: rollback,
  modification, tampered signature, or untrusted signer. The `anchor`
  field of the verify output carries the delivery outcome.
* **hold_change** (#211) — `limnium hold add` / `limnium hold remove`
  raise it (with `action` and `seqs` details) after the change commits;
  `--dry-run` raises nothing. The `alert` field of the output carries
  the delivery outcome.
* **waiting_for_media** (#209) — the scheduled air-gap export is due but
  its marked volume is not attached (one alert per episode; see
  `docs/air-gap.md`).
* **hook_failure** — a per-source pre/post-snapshot command hook failed
  or timed out (#196): one alert per failed command with details `tag`,
  `phase`, `command` (redacted), `exit_code`, `timed_out`, `output`
  (redacted, truncated). A failed `pre` hook under the default `abort`
  policy also skips the snapshot (`snapshot-skipped` telemetry, reason
  `pre_hook`). See `docs/command-hooks.md`.
* **export_failure** (#209) — a scheduled or manual air-gap export
  failed; details carry the volume path and the error text.
* **test** — sent explicitly by the Send Test Alert button /
  `limnium notify --test`; never recorded in the alert center and
  delivered to every enabled webhook regardless of event filters.

Every real alert is recorded in the in-app alert center
(`<vault>/alerts.json`, capped at the newest 50 records) and logged as a
redacted `alert` telemetry line in `limniumd.log`.

### Webhooks

* Config lives in `daemon.json` under `notifications.webhooks`
  (`url`, `events` — empty means all events —, `enabled`, and `format`).
  Empty by default: an air-gapped vault sends **nothing** over the
  network.
* `format` (#211) selects the POST body, set with
  `limnium notify --webhook URL --format <generic|slack|teams|discord>`
  (absent = `generic`, the default):
  - `generic` — the Limnium JSON document
    `{schema: 1, event, title, message, timestamp_ms, source: "limnium",
    app_version, details}`.
  - `slack` — a Slack incoming-webhook payload: `text` fallback plus
    Block Kit blocks (header title, mrkdwn message, context line).
  - `teams` — a Microsoft Teams `MessageCard` (theme colour by
    severity, facts for event/source/time).
  - `discord` — one rich embed (title, description, severity colour,
    ISO 8601 timestamp, footer with event and app version).
* Transport is the existing HTTP/1.1 client (`limnium_core::http`) —
  both `http://` and `https://` webhook URLs are accepted. HTTPS uses
  the in-process pure-Rust TLS client (rustls 0.23 + the RustCrypto
  provider, OS native trust roots, SNI from the host, no
  insecure-skip-verify switch). Other schemes and invalid TLS server
  names are rejected at configuration time with a message that never
  echoes the URL. Both transports share the redaction rules below.
* Secrets: webhook URLs commonly embed tokens. Raw URLs are stored only
  in `daemon.json`; every label/display/error/telemetry/diagnostics
  path uses `redact_webhook_url` (scheme + host/port + `/…`), transport
  errors pass through `redact_text` + URL replacement, and alert
  messages/details pass `redact_text` before being stored or sent.
  Telemetry logs `alert` (kind/title/redacted message) and
  `webhook-error` (redacted outcomes) only.
* Delivery for daemon-raised alerts runs on a background thread so a
  slow endpoint never stalls the RPO schedule; the CLI/IPC test path
  is synchronous and returns per-webhook outcomes (`ok`, HTTP status,
  redacted error).

### Dead-man's-switch heartbeats (#211)

A backup that silently stops running is the failure mode a monitor
catches. The daemon pings a configured heartbeat URL around every
scheduled snapshot cycle (`run_source_snapshot_with`): **start** when the
cycle begins, **success** after the snapshot commits, **failure** when it
errors (cancellation sends nothing). A missed ping is the monitor's
alarm — Limnium sends nothing when no heartbeat is configured.

* Config lives in `daemon.json` under `notifications.heartbeat` (`url`,
  `style`, `enabled`), edited with
  `limnium alerts heartbeat --url <URL> [--style hc|kuma|json]`;
  `--clear` removes it and `--test [--on start|success|failure]` sends
  one ping now (against `--url` when given, else the saved heartbeat,
  never changing the config).
* Styles:
  - `hc` (default) — healthchecks.io-style ping URLs: POST `<url>/start`,
    `<url>` (success), `<url>/fail`, with a plain-text body
    (`limnium success: …`). Works with healthchecks.io and self-hosted
    equivalents.
  - `kuma` — Uptime Kuma push URLs: the success ping appends
    `status=up`, the failure ping `status=down`, plus `msg=` (URL
    encoded) and `ping=0`; `start` sends nothing (Kuma has no start
    state) and `--test --on start` errors with a clear message.
  - `json` — POSTs `{schema, event, phase, message, timestamp_ms,
    source, app_version}` to the URL as-is for any custom receiver.
* Heartbeat URLs routinely embed tokens, so every label/error/telemetry
  path uses `redact_webhook_url` and messages pass `redact_text`, exactly
  like webhook URLs. Delivery runs on a background thread
  (`limnium-heartbeat`) so a slow monitor never stalls the RPO schedule;
  failures log a redacted `heartbeat-error` telemetry line.
* `limnium alerts list` shows webhooks, the redacted heartbeat (style,
  enabled), and recent alerts. `limnium alerts test [--event KIND]`
  sends a test alert through the webhooks without recording it.

### Native macOS notifications (delivered)

The GPUI 0.2.2 API has no notification surface, so native macOS
notifications use the same audited native-shim pattern as Sparkle:

* **Shim**: `packaging/macos/notify/LimniumNotify.m` is a small
  Objective-C C ABI (`limnium_notify_abi_version`,
  `limnium_notify_available`, `limnium_notify_request_authorization`,
  `limnium_notify_post`, `limnium_notify_last_error`). It uses
  `UNUserNotificationCenter` (the supported macOS 14 local-notification
  API) and falls back to the deprecated `NSUserNotificationCenter` when
  UserNotifications cannot be used. It installs a foreground
  presentation delegate so banners appear even while Limnium is
  frontmost. It refuses to touch a center when
  the process has no bundle identifier (`cargo run`, tests) and
  reports 0 from `available()` instead of raising; all center work is
  marshalled to the main thread and authorization state is lock
  protected.
* **Packaging**: `scripts/package-macos-app.sh` compiles the shim at
  package time (host or universal `-arch`, `-mmacosx-version-min`
  matching the app) into `Contents/Frameworks/LimniumNotify.dylib`,
  alongside the Sparkle shim but independent of `--no-sparkle`. Every
  Mach-O in `Contents/Frameworks` is signed inside-out like the other
  frameworks/dylibs; local ad-hoc builds add
  `com.apple.security.cs.disable-library-validation` so hardened runtime
  can load the in-bundle dylib. `release-preflight.sh` and
  `Limnium --self-test` check the dylib is present (and universal when
  required).
* **Runtime**: `limnium-app/src/notify.rs` mirrors
  `updater/sparkle.rs`: it `dlopen()`s
  `Contents/MacOS/../Frameworks/LimniumNotify.dylib` (raw FFI isolated
  in one audited `unsafe` module), probes availability, requests
  authorization once at launch, and exposes `post(title, body,
  identifier)` plus `post_with_level(...)`. A missing/broken shim
  leaves the app usable; Linux and Windows builds dispatch the same
  entry points to their native backends below.
* **App behavior**: while running, the app polls
  `VaultClient::notifications()` every 15 s (`screens.rs`). Alerts
  present at startup form a baseline and are never replayed; each new
  alert is identified by `ts_ms + kind + FNV-1a(message)` and notified
  once, bounded to the newest 3 per poll and 200 remembered identities.
  Title/body come from the record's redacted `title`/`message` with
  kind fallbacks for `snapshot_success`, `snapshot_failure`, `at_risk`,
  `low_space`, `audit_anomaly`, and `duplicates_found`; bodies are
  capped at 400 chars. Offline sample data never posts notifications.
* **Toggle**: **Settings → Alerts** shows the live runtime status (and
  an unavailable explanation in dev builds) plus a **Native
  notifications** on/off toggle persisted as `native_notifications` in
  `app-settings.json` (default on; older settings files default on).
  Enabling asks macOS for permission again (Linux and Windows have no
  permission prompt) and re-baselines the current history so old alerts
  are not replayed. A **Send Test Notification** button posts a local
  test notification when enabled. Toggling off leaves the in-app alert
  history and opt-in webhooks unchanged.
* **No tests post OS notifications**: unit tests cover the pure
  payload/dedup/baseline helpers and prefs only.

### macOS menu-bar extra (delivered)

GPUI 0.2.2 has no public status-item/tray API, so the macOS menu-bar
extra uses the same audited native-shim pattern as Sparkle and
notifications:

* **Shim**: `packaging/macos/status/LimniumStatus.m` is a small
  Objective-C C ABI (`limnium_status_abi_version`,
  `limnium_status_available`, `limnium_status_create`,
  `limnium_status_update`, `limnium_status_take_action`,
  `limnium_status_destroy`, `limnium_status_last_error`). It creates one
  `NSStatusItem` (`[NSStatusBar systemStatusBar]
  statusItemWithLength:NSVariableStatusItemLength`) with an `NSMenu`: a
  disabled status/state line, **Open Limnium**, **Back Up Now**, a
  **Pause**/**Resume** toggle item (title updated from the paused flag),
  a separator, and a disabled progress line (for example
  `Backing up · 4,213 / 18,002 files`). Menu callbacks enqueue action
  codes (1 open, 2 backup_now, 3 toggle_pause) into a lock-protected
  bounded queue (capacity 32, oldest dropped); **Open Limnium** also
  calls `NSApp activateIgnoringOtherApps:YES`. AppKit work is
  marshalled to the main thread, AppKit exceptions become negative error
  codes, and a missing status bar degrades cleanly without crashing.
* **Icon**: the status item button shows a template `NSImage`
  (`imageWithSystemSymbolName:`) chosen from the state flags
  (`drop.fill` default, `arrow.triangle.2.circlepath` backing up,
  `pause.circle.fill` paused, `exclamationmark.triangle.fill` at risk,
  `wifi.slash` offline); the button title falls back to the text title
  when no symbol is available, and the full title rides the tooltip and
  accessibility label.
* **Packaging**: `scripts/package-macos-app.sh` compiles the shim with
  `xcrun --sdk macosx clang -fobjc-arc -dynamiclib -Wall` for the same
  host/universal `-arch` slices as the app and links only system
  frameworks (`Foundation`, `AppKit`) into
  `Contents/Frameworks/LimniumStatus.dylib`; the generic inside-out
  signature covers it like the other shims (ad-hoc builds add
  `com.apple.security.cs.disable-library-validation`).
  `release-preflight.sh` requires the dylib (universal when
  `--require-universal`), `Limnium --self-test` checks it is present and
  non-empty, and the release workflow smoke checks the file in the
  mounted DMG.
* **Runtime**: `limnium-app/src/statusbar.rs` mirrors `notify.rs`:
  `dlopen()`s `Contents/MacOS/../Frameworks/LimniumStatus.dylib` (raw
  FFI isolated in one audited `unsafe` module), probes availability, and
  defers creating the status item to the persisted `menu_bar_status`
  preference (default on; older settings files default on). Pure helpers
  derive the title, status line, progress line, tooltip, and
  `FLAG_PAUSED` / `FLAG_BACKING_UP` / `FLAG_OFFLINE` / `FLAG_AT_RISK`
  flags from `VaultStatus` (priority offline > backing up > paused > at
  risk > delayed > protected; every string is length-bounded) and map
  action codes to `StatusAction::{Open, BackupNow, TogglePause}`. A
  missing or broken shim degrades to `Unavailable`; Linux and Windows
  use their own tray backends instead (see below).
* **App behavior**: the app polls the action queue every 1 s (bounded to
  8 actions per poll) and dispatches **Open** → `App::activate(true)`
  (the shim already calls `NSApp activateIgnoringOtherApps`), **Back Up
  Now** → the existing `client.trigger_backup()` (`Request::Backup`)
  path plus a toast, and **Pause/Resume** → `Request::PauseSchedule`
  plus a toast. Title, status line, tooltip, and live backup progress
  follow `VaultStatus` on each poll and render (offline sample data
  shows the offline state). **Settings → Alerts** shows the runtime
  status and a persisted **menu-bar extra** on/off toggle; enabling
  creates the status item, disabling removes it.
* **Pause semantics**: `daemon.json` gains `paused` (serde default
  `false`); `Request::PauseSchedule { paused }` (CLI `limnium schedule
  --pause` / `--resume`, with `--daemon` parity) persists it. While
  paused the daemon skips due scheduled snapshot cycles and
  continuous-sync triggers; **manual backups still run** (`limnium
  backup`, `Request::Backup` / menu-bar Back Up Now, `--once`). Status
  carries `schedule_paused` and `paused.reason = "user"`; the daemon
  logs a `schedule-paused` telemetry event and `paused` with reason
  `user`; `limnium status`, `limnium --daemon status`, and `limnium
  schedule --list` print the paused state. Resume catches up within the
  5 s hold re-check because a paused cycle stays due.
* **No tests create real status items**: unit tests cover the pure
  display/flag/action/drain/prefs helpers only; live menu clicks are a
  manual checklist item.

### Linux tray and Windows notification-area tray (delivered)

GPUI **0.2.2** exposes no system-tray API (the Linux backend ignores
`set_menus`), so both platforms serve the same tray model natively. On
Linux the app runs a pure-Rust `org.kde.StatusNotifierItem` +
`com.canonical.dbusmenu` session-D-Bus service
(`limnium-app/src/tray.rs`, `zbus` background thread): Status
title/status/icon/tooltip, DBusMenu Open Limnium / Back Up Now /
Pause-Resume + status/progress lines, `Activate` = Open, action queue
polled by the existing 1 s timer. It is active only when a D-Bus session
bus and a StatusNotifierItem host (KDE Plasma, XFCE panel, GNOME
AppIndicator extension, waybar, ...) are present; otherwise both
`runtime_status` and `set_enabled` degrade to an explanatory unavailable
state and the in-app status bar and CLI `limnium schedule --pause` /
`--resume` remain.

On Windows `limnium-app/src/win_tray.rs` (`cfg(windows)`, audited
`unsafe` boundary over the `windows` 0.58 crate) starts a background
`limnium-win-tray` thread with a hidden message window when the Explorer
shell taskbar (`Shell_TrayWnd`) is present. The tray icon is
`Shell_NotifyIconW` (`NIM_ADD`/`NIM_MODIFY`/`NIM_DELETE`) with a
state icon and a `NOTIFYICONDATAW::szTip` tooltip derived from
`StatusDisplay`; right-click opens a `TrackPopupMenu` built from the
shared `tray::menu_entries` (disabled status line, **Open Limnium**,
**Back Up Now**, **Pause/Resume**, separator, live progress line when
backing up); left-click queues Open. Actions share the same 1 s
`StatusAction` queue as the macOS/Linux trays; `Open` restores and
foregrounds the main window through the saved GPUI window handle
(`Window::activate_window`). A `TaskbarCreated` broadcast re-adds the
icon after Explorer restarts. Without the Explorer shell the startup
probe reports `Failed`, Settings → Alerts explains the requirement, and
the in-app status bar and CLI pause/resume remain. No tests create a
real tray item (pure model tests only; live tray clicks are a manual
checklist item).

The macOS menu-bar extra above is delivered through the audited
`NSStatusItem` shim and requires the packaged `Limnium.app` (dev builds
show `menu-bar extra unavailable`).

### Linux and Windows native notifications (delivered)

All three platforms share `limnium-app/src/notify.rs`: the same
`AlertTracker` baseline/dedup flow, the same `native_notifications`
preference and Settings → Alerts status row / toggle / test button, and
the same `post_with_level(title, body, identifier, level)` entry point.
Alert kinds map to `NotifyLevel` (`snapshot_failure` / `audit_anomaly`
→ Error, `at_risk` / `low_space` → Warning, everything else → Info),
which drives the Linux urgency hint and the Windows balloon fallback
icon (a native toast carries the level through its presentation).

* **Linux** (`limnium-app/src/linux_notify.rs`, `cfg(target_os =
  "linux")`): a pure-Rust background thread (`limnium-notify`, `zbus`
  5, no `unsafe`) probes the session bus for
  `org.freedesktop.Notifications` (`NameHasOwner`) and calls `Notify`
  with `app_name = "Limnium"`, `app_icon = "limnium"`, empty `actions`,
  `desktop-entry` + `urgency` hints, a 10 s `expire_timeout`, and a
  deterministic non-zero `replaces_id` derived from the alert
  identifier (FNV-1a 32-bit) so a repeated alert replaces its bubble.
  Replies are bounded by a 2 s timeout. Without a D-Bus session bus or
  a notification daemon the runtime reports `Unavailable`, every post
  is an `Err`, and the app stays usable (in-app alert history +
  webhooks). Pure helpers (`replaces_id_for`, `urgency_for`,
  `notify_call`) are unit-tested on every platform; tests never post a
  real notification.
* **Windows** (`limnium-app/src/win_tray.rs`, `cfg(windows)`): the
  notification-area tray thread owns a hidden message window. Native
  notifications (#165) are posted as Windows toasts through WinRT:
  `toast_xml` builds the `ToastGeneric` template (escaped title and
  body lines) for `XmlDocument::LoadXml`, and
  `ToastNotificationManager::CreateToastNotifierWithId` with the
  AppUserModelID `com.limnium.Limnium` shows a `ToastNotification` in
  Action Center. When the toast path fails for any reason (for example
  an unpackaged build with no Start-menu registration), the
  notification falls back to the existing tray balloon path:
  `Shell_NotifyIconW` `NIM_MODIFY` with `NIF_INFO` (`szInfoTitle` ≤ 63
  chars, `szInfo` ≤ 255 chars, `NIIF_INFO` / `NIIF_WARNING` /
  `NIIF_ERROR` mapped from `NotifyLevel`, 10 s `uTimeout`), queued and
  shown on the existing tray icon, which needs the tray enabled
  (`menu_bar_status`). `notify::runtime_status()` maps the tray runtime
  state (the tray is probed first at launch), so the Settings → Alerts
  row reflects it; without the Explorer shell the post fails gracefully
  and the app stays usable. Pure helpers (`toast_xml`, `balloon_kind`,
  `balloon_text`, `copy_wide`) are unit-tested on every platform; no
  test creates a real tray item, balloon, or toast.

## 3. Diagnostics and log viewer (#107)

* **CLI**: `limnium diagnostics [--out <file|dir>] [--log-lines N]`
  exists from the earlier #107 work; the bundle schema is unchanged
  except `config.webhooks_configured` (count only, no URLs).
* **GUI**: Settings → **Help & diagnostics**:
  * **Export Diagnostics…** opens the native save panel
    (`App::prompt_for_new_path`, suggested name
    `limnium-diagnostics.json`) and writes the existing redacted bundle
    via `limnium_cli::diagnostics::collect_bundle` +
    `limnium_core::write_bundle`. Cancel is a no-op; errors toast.
  * The panel loads the bundle once when Settings opens and on
    **Refresh Logs**, showing summary lines (versions, daemon/service,
    vault counts, health, schedule, config incl. webhook count) and
    scrollable **Recent logs (redacted)** / **Recent errors (redacted)**
    plus warnings.
  * **Copy Redacted Logs** copies the summary + recent logs/errors/
    warnings text to the clipboard (`write_to_clipboard`) and toasts.
* **Crash reporting consent**: off by default, persisted in
  app-settings.json (`crash_reports_consent`). This build has **no
  uploader** — toggling consent only records the choice; nothing is
  uploaded automatically, ever, without a future explicit opt-in
  uploader. To send evidence to support today, export diagnostics and
  attach it manually.
* Redaction is unchanged from #107: structural whitelist for bundle
  fields plus `redact_text`/`redact_path` over logs, errors, and
  warnings; secrets, keys, source paths, and webhook URLs never appear.

### Support workflow

1. Reproduce the issue; capture the time.
2. In the app: Settings → Help & diagnostics → **Refresh Logs** →
   **Copy Redacted Logs** or **Export Diagnostics…**; or run
   `limnium diagnostics --out ~/Desktop/limnium-diagnostics.json`.
3. Review the excerpt (it is redacted; paths become `<redacted-path>`,
   secrets `[REDACTED]`), then attach the bundle to the support request.
4. Support reads `versions`, `daemon`, `vault`, `config`, `recent_errors`
   and `recent_logs`; daemon logs from launchd/systemd live at
   `<vault>/limniumd.log` and are sampled into the bundle.

## 4. CLI parity table (additions)

| GUI surface | CLI |
|---|---|
| Onboarding vault init/open | `limnium init [--recipient <hex>]` |
| Onboarding sources / RPO (offline path) | `limnium schedule --source <dir> --rpo <literal>` (or `--daemon schedule …` when connected) |
| Onboarding encryption identity / signing key | `limnium key generate [--out]` / `key generate --pq [--out]`, `limnium key generate-signing [--out]` / `--ml-dsa`, `limnium key add <pub> --identity <file>`, `limnium key rotate --pq --identity <file> --recipient <mlkem768-x25519:hex>`, `limnium schedule --signing-key <pem>` |
| Settings → Alerts: list / add / remove / clear | `limnium notify [--list] [--webhook URL [--events …]] [--remove-webhook URL] [--clear]` (add `--daemon` for the daemon IPC path) |
| Settings → Alerts: test button | `limnium notify --test [--event KIND]` |
| Settings → Alerts: Native notifications toggle / test | app-local (`native_notifications` in `app-settings.json`); daemon alerting stays `limnium notify …` |
| Menu-bar extra / tray: Open / Back Up Now / Pause-Resume | app-local on macOS (packaged `Limnium.app` + `LimniumStatus.dylib`), Linux (`StatusNotifierItem` + `DBusMenu`) and Windows (`Shell_NotifyIconW` + `TrackPopupMenu`); Back Up Now = `limnium backup` / daemon `Backup`, Pause/Resume = `limnium schedule --pause` / `--resume` (add `--daemon` for the running daemon) |
| Settings → Alerts: menu-bar extra / tray toggle | app-local (`menu_bar_status` in `app-settings.json`); pause state on disk = `limnium schedule --pause` / `--resume` |
| Settings → Encryption & keys (read-only) | `limnium key list` |
| Settings → Help & diagnostics: export | `limnium diagnostics --out <file\|dir>` |
| In-app log viewer / copy | `limnium diagnostics [--json] [--log-lines N]` |

## 5. Manual checklist

1. Fresh `LIMNIUM_VAULT=/tmp/limnium-smoke/vault` + fresh
   `LIMNIUM_APP_PREFS=/tmp/limnium-smoke/app-settings.json`: launch the
   app → wizard opens on the Vault step.
2. Initialize the vault (status flips to vault initialized); Next
   advances. With no daemon, the offline note is visible on every step.
3. Sources: Choose Folder adds a source (saved to `daemon.json`).
   Schedule: picking 15 m updates `daemon.json` `rpo_secs` to 900.
4. Encryption: Create Identity & Enable writes the identity file
   (0600), creates `vault.key` + `keys/state.json`, sets
   `identity_key`; returning to the step shows `encryption enabled ·
   1 recipient(s)`. Re-running shows the already-configured/idempotent
   path; importing a different identity errors with the CLI guidance.
   Generate Signing Key writes `signing.pem` and sets `signing_key`.
5. On a fresh vault, finish → Overview; relaunch → wizard does not
   reopen; Settings → Help & diagnostics → Setup Wizard… reopens it.
   Skip on a fresh launch → dismissed; relaunch does not reopen.
6. With `limniumd` running: add a source and change RPO from the wizard
   and from Settings; verify over IPC (`limnium --daemon schedule
   --list`) and that the schedule picks it up.
7. Alerts: `limnium notify --webhook http://127.0.0.1:PORT/hook?token=…
   --events snapshot_failure,at_risk`; `limnium notify --list` shows
   the redacted label only; the local receiver gets JSON on
   `--test`; the Settings test button does the same over IPC; a
   daemon snapshot success adds a `Snapshot succeeded` row to Recent
   alerts; an unknown/removed URL errors without the token; with no
   webhook, `--test` reports `matched: 0` and sends nothing. An
   `https://` webhook URL is accepted the same way and delivered over
   the in-process TLS client (redacted label keeps the `https://`
   scheme + host only).
8. Native notifications (packaged `Limnium.app` only): launch the
   ad-hoc/Developer ID bundle → macOS asks for notification permission
   once; Settings → Alerts shows `native notifications: on` and a
   Send Test Notification button (posts a local test banner). Generate
   a new daemon alert (a real snapshot success/failure or at-risk event;
   `limnium notify --test` is not recorded) → one banner appears;
   restart the app with existing alerts in `alerts.json` → no banners
   are replayed for the baseline; toggle Native notifications off →
   setting persists in `app-settings.json` and no further banners post;
   dev build (`cargo run` / no dylib) shows `native notifications
   unavailable` and stays usable.
9. Menu-bar extra (packaged `Limnium.app` only): launch the bundle →
   the macOS menu bar shows the Limnium status item as a template SF
   Symbol glyph (`drop.fill` while protected, `pause.circle.fill` when
   paused, `arrow.triangle.2.circlepath` during a snapshot with a live
   progress line, `exclamationmark.triangle.fill` at risk, `wifi.slash`
   offline) whose tooltip carries the full state title (`Limnium`,
   `Limnium (paused)`, `Limnium (backing up)`, `Limnium (offline)`).
   Opening the menu shows the status line, Open Limnium, Back Up Now,
   Pause/Resume, separator, progress line. Closing the window keeps the
   menu-bar extra live (polling continues with no window open); Open
   Limnium or a Dock click reopens the window. Back Up Now
   triggers a daemon snapshot and a toast; Pause flips the item to
   Resume, persists `"paused": true` in `daemon.json`, shows
   `schedule_paused` / `paused.reason = "user"` in `limnium --daemon
   status`, and skips scheduled cycles while manual backups still run;
   Resume clears it; `limnium schedule --list` shows the paused line;
   toggle the Settings → Alerts menu-bar extra switch off → the status
   item disappears and `menu_bar_status: false` persists; dev build
   (`cargo run` / no dylib) shows `menu-bar extra unavailable` and
   stays usable.
10. Linux tray / Windows tray: on a desktop session (GNOME/KDE/XFCE
   with a StatusNotifierItem host, or Windows with Explorer) launch the
   app → the tray shows the Limnium icon/tooltip; left-click or Open
   Limnium raises the window; Back Up Now triggers a daemon snapshot;
   Pause/Resume flips the item to Resume and persists `"paused": true`
   in `daemon.json`; progress text appears while backing up; disable the
   Settings → Alerts toggle → the item disappears. In a headless
   session (no D-Bus host / no Explorer shell) the Settings row shows
   `tray unavailable` with the requirement and the app stays usable.
   Native notifications on these platforms follow the same Settings
   toggle and Send Test Notification button: on Linux a desktop
   notification appears when a notification daemon
   (`org.freedesktop.Notifications`) is running; on Windows a native
   toast appears (falling back to a notification-area balloon when the
   toast path is unavailable) when the Explorer shell is present, with
   the tray enabled for the balloon fallback; in a headless session the
   row shows `native notifications unavailable` with the requirement.
11. Windows app IPC: with `limniumd` running on Windows the app connects
   over the named pipe (`\\.\pipe\limnium-<vault-hash>`) and shows live
   status/snapshots; with no daemon it shows the labelled offline sample
   data (`DaemonClient::connect` returns `None`). `limnium-app.exe
   --self-test` checks `limnium.exe`/`limniumd.exe` next to it.
12. Diagnostics: click Export Diagnostics… → save panel → file written
   containing redacted logs/errors, no secrets/paths/URLs; Refresh Logs
   updates the panel; Copy Redacted Logs copies the excerpt; crash
   reporting consent defaults off, toggles and persists across
   relaunch; no upload happens.
13. `cargo test -p limnium-core -p limnium-cli --all-features`,
    `cargo test -p limnium-app` are green; `limnium --self-test` checks
    `Contents/Frameworks/LimniumNotify.dylib`,
    `Contents/Frameworks/LimniumStatus.dylib`,
    `Contents/Frameworks/LimniumQuickLook.dylib`,
    `Contents/Frameworks/LimniumTrash.dylib`,
    `Contents/Frameworks/LimniumKeychain.dylib`,
    `Contents/Frameworks/LimniumPrivilege.dylib`, and
    `Contents/Frameworks/LimniumFileProviderDomain.dylib` and passes in a bundle.
14. Quick Look (#137): in the packaged app, scan a live folder and click
    **Quick Look** on a largest-file or top-directory row (the panel
    opens and updates on a second click; Esc/close hides it), then click
    Quick Look on a live duplicate member; dev builds without the shim
    toast `Quick Look unavailable` instead of crashing.
15. Native Trash (#137): on macOS, run a confirmed `reclaim execute` in
    the packaged bundle and confirm the moved file appears in `~/.Trash`
    with Finder's Put Back available; on Linux confirm
    `$XDG_DATA_HOME/Trash/files/<name>` plus
    `$XDG_DATA_HOME/Trash/info/<name>.trashinfo`; on Windows confirm the
    file appears in the Recycle Bin (the report's `to` is the
    deterministic `$Recycle.Bin` marker); an explicit `--trash-dir` still
    moves into that directory.

## 6. Acceptance gaps (honest status)

* **Linux tray / Windows tray** — the macOS menu-bar extra is delivered
  through the audited `LimniumStatus.dylib` Objective-C shim
  (`NSStatusItem` + `NSMenu`; actions Open, Back Up Now, Pause/Resume;
  persisted `menu_bar_status` toggle; CLI `limnium schedule
  --pause`/`--resume` pause semantics). The Linux tray is delivered as a
  pure-Rust `StatusNotifierItem` + `DBusMenu` service (`tray.rs`) when a
  session bus and tray host are present, with a graceful no-op otherwise.
  The Windows tray is delivered as a Win32 notification-area implementation
  (`win_tray.rs`: `Shell_NotifyIconW`, hidden message window,
  `TrackPopupMenu`) when the Explorer shell taskbar is present, with a
  graceful no-op otherwise; the Windows app speaks the daemon named-pipe
  IPC. No tests create real status/tray items (pure helpers/prefs only;
  live clicks are a manual checklist item, and the bundled dylib is
  required on macOS).
* **OS-native notifications** — delivered on all three desktop platforms
  through the shared `notify.rs` abstraction. macOS uses the audited
  `LimniumNotify.dylib` Objective-C shim (`UNUserNotificationCenter`
  with `NSUserNotificationCenter` fallback); Linux uses a pure-Rust
  `zbus` `org.freedesktop.Notifications.Notify` call and needs a
  desktop notification daemon on the session bus; Windows posts a
  native toast through WinRT (`ToastNotificationManager`, AppUserModelID
  `com.limnium.Limnium`) and falls back to a notification-area balloon
  (`Shell_NotifyIconW` `NIF_INFO`, needing the tray enabled) when the
  toast path fails; both need the Explorer shell. All share the
  persisted `native_notifications` toggle and test button. Tests cover
  selection/prefs/pure helpers only (live banners / toasts / balloons
  are a manual checklist item; no test posts a real OS notification or
  creates a tray item).
* **Webhook TLS** — delivered: `https://` webhook URLs use the
  in-process pure-Rust TLS client (`limnium_core::http`, OS native
  trust roots, certificate verification always on; no
  insecure-skip-verify switch). `http://` stays accepted for local
  relays.
* **Providers step** — placeholder only in the wizard; full provider
  setup lives in Settings → Provider setup (daemon IPC) and the CLI
  (`limnium provider add/test/bootstrap/sync/remove`, `--daemon` parity).
* **Crash reporting** — consent toggle + scope documented; no uploader
  exists in this build (by design: nothing is uploaded without an
  explicit future opt-in uploader).
