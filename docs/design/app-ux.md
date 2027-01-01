# Limnium app UX specification

The local desktop app (#26), designed against the reverse-engineered
references in [ux-references.md](ux-references.md). Binding laws that
shape every decision here: **IPC-first** (the GUI is a thin client of
`limniumd`; every screen drivable from the CLI; no vault logic in the
GUI), **Trust law** (auto-resolve exact duplicates only; similars need
review; never delete without a decision report), **cost honesty**
(every paid-provider action shows its projected cost first),
**determinism**.

> Stack note: #26's migrated text says "Tauri 2". The repository brief
> (CLAUDE.md) specifies **GPUI**, macOS-first, pinned version. GPUI
> wins; #26 carries the correction. Everything in this spec is
> stack-neutral except §8 (implementation).

---

## 1. Principles

| # | Principle | Source |
|---|---|---|
| P1 | **One primary action per screen.** Everything else is secondary or in a context menu. | Gemini's single green button |
| P2 | **Show the number that matters, big.** For Limnium it is the reduction figure: "5.2 TB logical → 1.8 TB stored (2.9×)". | Gemini's "40.73 GB automatically selected" |
| P3 | **Nothing world-changing without a staged review.** Stage → decision report → apply → undo. The undo is always a vault restore. | DaisyDisk's Collector; #28 |
| P4 | **Explain every special class in place**, never with a modal. | DaisyDisk's purgeable/hidden explainers |
| P5 | **Exact and similar are visually different tiers, always.** Different sections, different colors, different default actions. | Gemini; Trust law |
| P6 | **Progress is a first-class citizen** — live phase, files/s, bytes in/out, ETA; identical stream in CLI, GUI, and menu bar (#25 telemetry). | Gemini scan progress |
| P7 | **Consolidate the tiny, expand on demand.** A million-file vault renders O(visible). | DaisyDisk "smaller objects" |
| P8 | **The lake metaphor stays quiet.** Calm dark water, slow ripples in empty states; no skeuomorphism, no gamification. | #27 etymology |

## 2. Information architecture

Sidebar navigation (source list on the left, content right — the
macOS split-view pattern):

```
┌────────────┬──────────────────────────────────────────┐
│  Limnium   │                                          │
│            │              content pane                │
│ ◉ Overview │   (screen for the selected nav item)     │
│ ○ Timeline │                                          │
│ ○ Explore  │                                          │
│ ○ Restore  │                                          │
│ ○ Review ●3│   ← badge = items needing review         │
│ ○ Costs    │                                          │
│ ⚙ Settings │                                          │
│            │                                          │
│ lake: Mac  │   ← vault/source selector (popover)      │
│ ● protected│   ← RPO status dot (green/amber/red)     │
└────────────┴──────────────────────────────────────────┘
```

Plus a **menu bar extra** on macOS, delivered through the audited
`LimniumStatus.dylib` `NSStatusItem` shim (see
[../onboarding-alerts-diagnostics.md](../onboarding-alerts-diagnostics.md)):
the status title reflects protected / at-risk / paused / backing up /
offline, the menu shows a status line (last snapshot age, next-snapshot
countdown), **Open Limnium**, **Back Up Now**, a **Pause/Resume**
toggle for scheduled snapshots (manual backups still run), and a live
progress line (`Backing up · N / M files`) while a snapshot runs.
On Linux the same display and actions are served by a pure-Rust
`org.kde.StatusNotifierItem` + `com.canonical.dbusmenu` session-D-Bus
service (`limnium-app/src/tray.rs`, built on `zbus`), active when a
session bus and a StatusNotifierItem host (KDE Plasma, XFCE panel, GNOME
AppIndicator extension, waybar, ...) are present; otherwise the tray is a
graceful no-op and the app keeps the in-app status bar and CLI
`limnium schedule --pause` / `--resume`. On Windows the same display and
actions are served by a native Win32 notification-area tray
(`limnium-app/src/win_tray.rs`: `Shell_NotifyIconW` + hidden message
window + `TrackPopupMenu`, audited `unsafe` behind `cfg(windows)`),
active when the Explorer shell taskbar is present and a graceful no-op
otherwise; `Open` restores and foregrounds the app window.

Navigation is two-way consistent: every screen is reachable by keyboard
(`⌘1…⌘7`), and the sidebar remembers the last visited vault.

## 3. Screens

### 3.1 Overview (Dashboard)

The screen you never have to open — glanceable protection status.

```
┌──────────────────────────────────────────────────────────┐
│  Macintosh lake                     ● Protected · 4m ago │
│                                                          │
│  5.2 TB logical → 1.8 TB stored        2.9× reduction    │
│  ────────────────────────────                            │
│  Next snapshot in 1 m   ● on schedule (RPO 5 m)          │
│                                                          │
│  Last snapshot   today 14:02   +3.1 GB new · 41 s        │
│  Limnium health  scrub 100% · audit 6 h ago · 3-2-1 ✓    │
│                                                          │
│  [ Back Up Now ]      Pause 1 h ⌄                        │
└──────────────────────────────────────────────────────────┘
```

- Hero: the reduction figure (P2). Sub-line: per-snapshot last run
  (delta bytes, duration).
- RPO status as a **colored dot + plain sentence** (green "on
  schedule", amber "delayed 22 m — running on battery", red "last
  snapshot 2 d ago"). Tap = jump to the cause. Colors never alone
  (P8/a11y): the sentence carries the state.
- Health row: scrub coverage, audit freshness (#22), redundancy
  compliance (#21) — each with its own mini-status and explainers on
  hover (P4).
- Primary action: **Back Up Now** (`Request::Backup`; runs the daemon's
  snapshot immediately; empty feedback "connect limniumd" if offline).
  The power policy (`ac-only` / `always`) is shown read-only in Settings;
  scheduled snapshots pause/resume through `Request::PauseSchedule`
  (CLI `limnium schedule --pause` / `--resume`, menu-bar extra / tray).
- Live progress replaces the hero while a snapshot runs (P6): phase
  (prefilter → journal → chunking → commit), files/s, bytes in/out,
  ETA — the same RateLimitedReporter stream the CLI prints (#25).

CLI parity: `limnium status`, `limnium --daemon backup`,
`limnium --daemon cancel`.

**Restore fire drill (#112).** The Overview also carries the restore-drill
panel: **Run Drill Now** sends `Request::Drill` (latest snapshot, the core
default seed/sample, the daemon's configured RPO as the compliance target;
CLI twin `limnium drill`). The last result is saved app-locally per vault
(`app-drill.json`, a sibling of the app prefs file) and shows the PASS/FAIL
verdict, snapshot, RPO age/target compliance, RTO duration/target, drops
verified, bytes, scratch cleanup, and per-file PASS/FAIL rows with errors.
**Export Report…** opens the native save panel
(`App::prompt_for_new_path`) with JSON / HTML / Text chosen by the format
pills — JSON is the exact core `DrillReport` shape (`limnium drill --json`
parity), HTML is self-contained with every untrusted string escaped, and
Text is the human compliance summary. Recent drill alerts from the alert
center (scheduled drills raise an `audit_anomaly` with `phase: drill` on
failure) are listed in the same panel. Drills are read-only: the vault is
never mutated and the scratch restore is removed. The export is the
unsigned core `DrillReport` evidence (measured daemon timestamps); no
signature or PDF rendering is fabricated — signing/anchoring is a separate
feature.

### 3.2 Timeline

The Time-Machine star-field, done as data (#26).

```
┌──────────────────────────────────────────────────────────┐
│  [ All files | This file: ~/ thesis.ch ]      ⌕ search   │
│                                                          │
│   2024 ───────── 2025 ───────── 2026 ────────── now      │
│      · ∘ ·   ·     ···∘· ·   ·  ··●·●●●∘·  ● = snapshot  │
│                                                          │
│  ── selected: snap 2026-12-13 14:02 ──────────────────   │
│  +3.1 GB new · 812 files changed · 2.9× cumulative       │
│  [ Restore this snapshot ]  [ Browse → ]                 │
└──────────────────────────────────────────────────────────┘
```

- All-files mode: one dot per snapshot on a time axis; dot size ∝ new
  bytes; hover = tooltip (time, delta, duration); click = select.
- This-file mode (enter a path or pick from Restore): one dot per
  version of that file, **y-position ∝ size delta from previous
  version**, hover = per-version line (size, mtime, changed-chunk %),
  click = preview that version. This is "show me every version of my
  thesis" — the answer Time Machine buries.
- Range brushes: drag to select a window (e.g. "show December");
  keyboard arrows step snapshot-by-snapshot.

CLI parity: `limnium snapshots` (all files), `limnium versions <path>` (this file).

**Snapshot-wide search & time travel (shipped, #113).** The Timeline
carries the search panel above the chart: a query box, `Metadata` and
`Content` opt-in toggles (filename + path always match; `Include secrets`
appears with Content as an explicit opt-in), and filters for source, tag,
extension, inclusive snapshot sequence range, and limit. Results show the
ranked hit path, matched fields, change type, size/delta, source, and the
snapshot ids/times holding each version run. Selecting a result loads its
content-aware version history (`Request::PathHistory`, CLI `limnium
versions <path> --history`) with per-version **Restore…** (jumps to the
Restore browser with snapshot and row preselected), **Restore to original
location** (only when the snapshot's source is a usable absolute path:
preselects the row, adopts the validated source root, and opens the
confirmation sheet), **Compare previous** (`Request::Diff`, CLI
`limnium diff`), **Reveal in Finder** (`cx.reveal_path`), and **Open**
(`cx.open_with_system`); the last two first restore that single version to
a deterministic preview copy under
`~/Limnium Restore/preview/snapshot-<seq>/…` (never a write into the
vault). The Timeline's selected-snapshot and selected-version panels offer
the same **Restore to original location** action. **Show in Timeline**
preselects the path for the per-file chart.
`⌘F`/`Ctrl+F` focuses the search box, `Enter` runs the search, and `Esc`
clears the form, results, and detail. Offline sample data never fabricates
search results or history — the panel states that `limniumd` is needed.

### 3.3 Storage explorer

Three modes, one screen, a segmented control:

**Logical** (DaisyDisk mode) — "what is in this snapshot":

```
┌────────────┬─────────────────────────────────────────────┐
│            │        ⌒ sunburst ⌒                         │
│  (hover    │     ring 1 = /Users                         │
│   sidebar) │     ring 2 = /Users/me …                    │
│            │                                             │
│  Documents │  center hole = up one level                 │
│   412 GB   │                                             │
│  ▸ smaller │  legend: ■ folder ■ file ▨ carried fwd      │
│    objects │           ░ consolidated ■ deleted-in-src   │
└────────────┴─────────────────────────────────────────────┘
```

- Rings = depth, arc width = logical bytes, sorted by size, grey =
  files / color = folders (DaisyDisk rule), thin segments merge into
  **smaller objects** (P7).
- **Limnium's change dimension** (no disk analyzer has this): a toggle
  colors arcs by *new in this snapshot* (saturated) vs *carried forward
  by reference* (desaturated/hatched). The 20 GB-VM-1 MB-change story,
  visible.
- Special arcs get in-place explainers (P4): *deduplicated — shared
  with 12 other paths (saves 38 GB)*, *cold tier — restore has a cost
  & delay*, *encrypted*, *sparse*, *deleted in source (kept until
  retention)*.
- Hover → sidebar list with size, file count, last change; click →
  drill; center → up; spacebar → preview (metadata + thumbnail when
  available); `⌘⌫`-analogue **absent** — the explorer never deletes;
  it routes to Review/Restore. (Trust law: exploration is read-only.)

**Physical** — "why is my vault 2 TB when my disk is 5 TB":

- Top: the breakdown bar — *unique data / deduplicated savings /
  versioning overhead / parity + EC overhead / metadata & index*, each
  segment hover-explained (P4).
- Treemap by path / age / tier / provider (switchable), with an access
  heatmap overlay and per-slab verification status chips (fresh /
  verified / stale / suspect → scrub).
- Slab table: content id, class, tier, provider, refcount, size,
  last verify — the "what lives where" matrix (#2).

**Live disk** (#95, #110 — "what is using space now"): a live space
explorer and safe cleanup panel over daemon IPC (scans and simulations
are read-only; only the explicitly confirmed cleanup moves files). The
panel combines three cards:

- **Live disk scan & sunburst** — path text input (`~/` expanded) plus
  **Choose Folder…** (native picker) and **Scan latest snapshot**;
  `Request::SpaceScan` / `Request::SpaceSnapshot` render the headline
  logical/unique/allocated bytes, files/folders/symlinks/other and
  hardlink-saved counts, `depth limited` / `truncated` / unreadable-path
  flags, top directories, largest files, and scan errors (permission-denied
  errors also show the report's `privilege_hint`; with the bundled macOS
  privilege shim the panel offers an opt-in **Scan as administrator…**
  button — standard macOS Authorization Services prompt, bundled read-only
  helper, elevated badge, cancellation toast keeps previous results; no
  implicit escalation), plus a
  **sunburst** of the scanned tree (`usage_tree_to_tree_node` →
  `partition_segments` / `sunburst_map`; logical bytes, deterministic
  report order, a legend with labels and sizes, and the summary/rollup
  lists as its accessible text-labelled twin; an empty or depth-0 tree
  shows an explicit empty state). Live rows carry Reveal / Quick Look /
  Open actions when the path resolves inside the root (Quick Look uses
  the macOS packaged-app shim; unavailable builds toast the reason).
  Symlinks are never followed; hardlinks
  count once.
- **Snapshot history & time travel** — source substring + newest-limit
  filters load `Request::SpaceHistory` rows (per-snapshot bytes, delta
  bytes/files, per-source growth); from/to snapshot inputs plus an
  optional subtree path run `Request::SpaceDiff` and show what grew /
  disappeared, folder deltas, and the target snapshot's largest files.
  Manifest-only, zero slab reads.
- **Reclaim simulator & safe cleanup** — cleanup source/candidates
  (`--candidate` list), free/capacity sizes, growth window, GFS
  retention fields, and optional hot/warm tier horizons run
  `Request::SpaceReclaim` (`limnium --daemon reclaim simulate`).
  It shows retention keep/delete sets, live+vault reclaimable bytes,
  deferred tombstoned bytes, restore epochs affected/remaining, tier
  and monthly-cost projections, per-source growth/disk-fill forecast,
  the cleanup-candidate projection (eligible/rejected/missing status
  and reclaimable bytes), and the simulation-only notes. **Safe cleanup
  is a confirmed flow over the same daemon IPC** (`SpaceCleanupPlan` /
  `SpaceCleanupExecute` / `SpaceCleanupUndo`, CLI twins `limnium
  --daemon reclaim cleanup|execute|undo`): **Build cleanup plan** (with
  an optional "Snapshot source into vault first" toggle, on by default)
  shows the plan summary — plan id, file list with sizes/fingerprints,
  and whether a pre-cleanup vault snapshot is attached — then an
  explicit **Confirm plan \<id\>** click is required before **Move files
  to Trash (confirmed)** appears; execution shows the report and offers
  **Undo — restore from vault**, which restores the pre-cleanup snapshot
  into `<home>/Limnium Restore/cleanup-<short plan id>` and shows the
  undo report. A rebuilt plan clears confirmation; a plan without a
  vault snapshot offers no vault undo (files remain in Trash). Errors
  surface inline; nothing moves without confirmation, and files are
  moved to the OS-native Trash when available (macOS `NSFileManager`
  shim; Linux freedesktop.org Trash; Windows Recycle Bin via
  `SHFileOperationW`) with a same-volume rename fallback, never deleted.
  `Enter` in a field runs its
  action; `Esc` clears the panel state. Offline sample data never
  fabricates scan reports or plans and says `limniumd` is needed.

CLI parity: `limnium vault usage`, `limnium vault slabs`, `vault cost`,
`limnium space scan|snapshot|history|diff`, `limnium reclaim
simulate|cleanup|execute|undo` (over IPC via `--daemon reclaim …`);
exact-duplicate cleanup via `limnium duplicates cleanup` (`--daemon
duplicates cleanup`).

### 3.4 Restore browser

Browse any snapshot like Finder (#26 screen 4).

```
┌──────────────────────────────────────────────────────────┐
│ snapshot: 2026-12-13 14:02 ⌄   [list|columns]  ⌕ search  │
│──────────────────────────────────────────────────────────│
│ ▸ Documents        412 GB   12,904 files   2 m ago       │
│ ▸ Photos           188 GB    9,201 files   1 h ago       │
│   thesis.ch          4.2 MB    v37 · 2 h ago   ⌘ click→  │
│──────────────────────────────────────────────────────────│
│ 3 items selected · 1.2 GB        [ Restore… ]            │
└──────────────────────────────────────────────────────────┘
```

- Snapshot picker defaults to latest; search matches **name and
  content hash** (find that recovered `f012345.pdf`).
- Multi-select file/folder/tree; **Sync-delta** mode restores
  differences only (#19).
- **Restore… opens the cost-and-confirm sheet** (Cost honesty law):
  what will be fetched, from which tiers; if any bytes are on a
  retrieval class tier: projected cost + delay ("1.2 GB from Glacier
  Deep Archive — ~$0.04, 3–5 h; 40 MB hot — free, instant"), with
  options (restore all / skip cold / thaw only). No restore executes
  before this sheet.
- **Destination and conflicts are explicit**: the default destination is
  `~/Limnium Restore/snapshot-<seq>`; **Choose Folder…** opens the native
  folder picker, and a **Manual path** field accepts a typed destination
  (`~/` expanded) with **Reset to default** restoring the deterministic
  root. When the selected snapshot records an absolute, traversal-free
  source path, **Restore to original location** (also offered in the
  cost-preview sheet's DESTINATION block) adopts that source directory as
  the restore root; the destination bar and confirmation sheet label it
  `original location: <path>` and warn when the source folder no longer
  exists (the vault restore recreates directories as needed). Path safety
  is pure and tested (`limnium-app/src/plan.rs`): the source must be
  absolute with no `..` components and every selected target
  `<root>/<path>` must normalize inside the root; an invalid or unsafe
  source falls back to the default restore root with an error message, and
  `execute_restore` refuses any escaping target. The sheet's **IF A FILE
  ALREADY EXISTS** control defaults to *Skip existing files* and offers
  *Overwrite existing files*; the choice is forwarded as
  `VaultClient::restore(.., overwrite)` / `Request::Restore { overwrite }`
  (CLI twin: `limnium restore --to <dest> [--overwrite]`). The
  confirmation sheet shows the resolved destination path and the first
  landing paths before anything runs.
- **Drag-and-drop (#162)**: GPUI 0.2.2 has no cross-app drag-out API
  (only in-window `on_drag` / `on_drop` and inbound `FileDropEvent`), so
  the shipped GUI path is the explicit button action above; no fake drag
  affordance is shown. Finder drag-out of restored files belongs to the
  File Provider extension (#161).
- Progress (P6): per-slab fetch + BLAKE3 verify counts; failures
  surface with the slab id and a repair suggestion (#6 EC).

CLI parity: `limnium restore [--from SNAP] [--path P] [--sync-delta]`
(+ `--dry-run` = the same cost sheet, printed).

### 3.5 Review queue (consolidate workbench)

The Gemini funnel applied to #28. Reached from the nav item or from a
consolidate run.

**Stage 1 — Entry.** One card: the sources in the lake with provenance
tags (`macA`, `macB-recovered` flagged untrusted, `icloud-now`,
`tm-macA` as path oracle) and one primary action per phase: *Import* →
*Analyze* → *Review* → *Merge* → *Apply*. Each phase maps to a CLI
flag; the GUI never does vault work itself.

**Stage 2 — Summary** (after analyze):

```
┌──────────────────────────────────────────────────────────┐
│              ⌣ ring: exact | similar | unique ⌣          │
│                                                          │
│  18.4 GB auto-resolved        412 exact duplicate groups │
│   6.1 GB needs review          38 similar clusters       │
│  912 GB unique                 0 conflicts               │
│                                                          │
│  What will happen:                                       │
│   · 412 groups collapse to one identity each (free)      │
│   · 38 clusters get a suggested winner (review)          │
│   · 1,204 recovered files regain paths from TM oracle    │
│  [ Review clusters ]   [ Auto-resolve exact only ]       │
└──────────────────────────────────────────────────────────┘
```

Hero number = auto-resolved bytes; "what will happen" = Gemini's
"what will be removed", inverted — Limnium's default action **removes
nothing** (P3).

**Stage 3 — Workbench** (three columns, Gemini layout):

- Left: **Exact (auto-resolved)** — collapsed, read-only, count +
  bytes — and **Similar (needs review)** — the working set. Per-source
  filters (tags), per-type grouping.
- Middle: cluster cards. Each shows the variants (path per source,
  size, mtime, provenance badge **known / inferred / untrusted**) with
  **evidence chips** (Gemini's difference icons → ours): `chunks 87%
  shared`, `Δ 2.1 MB`, `date 2022-11-04 vs 2023-01-07 (embedded)`,
  `path via TM oracle`. Policy suggestion per cluster with the reason
  inline: *newest-wins (by embedded PDF date)* — one click applies;
  alternatives are a menu (largest-wins / keep-all / decide later).
  **The last original of any source is un-resolvable** (Trust-law
  guard, Gemini's guard inverted: nothing leaves the vault anyway; the
  guard protects the *merged tree* from losing a variant).
- Right: preview — content view when the codec allows, else metadata
  + hex-integrity panel; the synthetic timeline (P4/P5 honesty):
  known dates solid, inferred dates dashed, source tags colored.
- Bottom bar: `N clusters decided · M remaining` and the commit
  action.

**Stage 4 — Decision report → Apply.** The full report (every cluster,
winner, losers, path reconstructions) — rendered, saveable, diffable;
CLI prints the same artifact. Apply = pre-apply snapshot of the live
folders, then sync staging → live. Completion screen: what changed +
**Undo (restore pre-apply snapshot)** and **Review applied** (Gemini's
Put Back).

CLI parity: `limnium consolidate init|import|--analyze|--reconstruct|
--merge --policy …`, `limnium sync` — the GUI drives exactly these.

**Live duplicates & similarity scan (#96, #111).** The Review screen
also carries a live-disk duplicates panel over `Request::DuplicatesScan`
(CLI twin `limnium duplicates scan` / `limnium --daemon duplicates
scan`); the scan is read-only, and the exact-only cleanup plan below
moves files only after explicit confirmation:

- Scope: live folder list (text input or **Choose Folders…** native
  picker), **From snapshots** (snapshot-only), **Include snapshots**
  (live + vault), snapshot-id subset, **Only exact**, and **Perceptual
  images** toggle.
- Filters: min/max size (e.g. `1MB`, `2GB`), extension allow-list,
  minimum Jaccard, perceptual Hamming distance, max-files cap.
- Results: headline and scan counters (skipped symlinks/hardlinks/
  oversized/filtered, truncated, errors) followed by three visually
  distinct sections — **Exact duplicates** (auto-selectable green),
  **Near duplicates** and **Perceptual similarity** (amber "review
  required"). Each cluster card shows its deterministic id, member rows
  (path, size, origin label — snapshot members carry an immutable
  history chip), evidence chips, the policy suggestion with reason,
  the effective keep path, and a click-to-select **keep** row (a review
  aid only; nothing here moves or deletes). Live member rows whose path
  resolves inside their live root also carry a compact **Quick Look**
  button (macOS packaged app; unavailable builds toast the reason;
  snapshot members stay immutable text). Trust-law badges say
  `auto-selectable · exact content match` only for exact clusters and
  `never auto-selected — review only` for similar clusters.
- **Exact-only cleanup plan (Trust law)**: policy pills
  (`newest-wins` / `largest-wins`) compute the same `select_exact_cleanup`
  selection the CLI uses — exact live losers only, snapshot copies and
  near/perceptual clusters untouched — and show the decision-report
  excerpt. **Build exact-duplicate cleanup plan** (`Request::DuplicatesCleanupPlan`;
  exactly one live folder, snapshot options off, the same "Snapshot
  source into vault first" toggle on by default) returns the reviewed
  plan and decision-report excerpt; the plan summary shows the plan id,
  files/bytes, and whether a pre-cleanup vault snapshot is attached. An
  explicit **Confirm plan \<id\>** click is required before **Move files
  to Trash (confirmed)** appears; execution uses the same confirmed
  `Request::SpaceCleanupExecute` flow (daemon revalidates the plan
  digest and every file, then moves to the OS-native Trash when
  available — macOS `NSFileManager` shim, Linux freedesktop.org Trash,
  Windows Recycle Bin — with a rename fallback, never a delete), and the
  report offers **Undo — restore from vault**
  (`Request::SpaceCleanupUndo`) into the deterministic
  `~/Limnium Restore/cleanup-<short plan id>` folder. A rebuilt scan or
  plan clears any prior confirmation; errors surface inline; offline
  sample data says `limniumd` is needed and never fabricates a plan or
  report.

### 3.6 Costs & audit

- Spend to date + projected month, **per provider**, with the raw
  line items (storage classes × bytes × price) expandable — no magic
  numbers (#20/#24 model).
- Scrub & audit coverage rings (#6/#22): % bytes verified, last audit,
  PoR spot-check history with per-challenge results.
- Every number has a "why" popover (P4).

CLI parity: `limnium vault cost`, `limnium audit history`.

### 3.7 Settings

Grouped, Disk-Utility-class, no hidden pref panes:

1. **Schedule** — RPO as plain language (every 5 m / 15 m / hourly /
   daily + custom), battery/thermal behavior (pause on battery ≤ 20%,
   resume on power — surfaced, not buried), "snapshot on wake".
2. **Sources & exclusions** — add/remove paths (native **Choose Folder…**
   picker, with the manual path field kept as the fallback), per-source
   tags. The **Exclusions** card edits the global rules or one source's
   rules: comma-separated path/glob patterns, optional min/max file size
   bounds, Apply/Clear actions, inline validation errors, and active rule
   counts per scope (CLI twin: `limnium schedule --exclude …`). Exclusions
   only filter new snapshots; skipped counts appear on snapshot entries
   and daemon telemetry (#157).
3. **Retention** — plain-language tiers ("keep hourly 7 d, daily 30 d,
   weekly 1 y, monthly forever") **with the projected vault-size
   effect computed live**; prune preview → the same staged
   report→apply flow as everything else (P3).
4. **Providers** — buckets/credentials per provider with the inline
   pricing estimator (#24): pick region + class, see $/TB·mo and the
   projected monthly cost for *this* vault before enabling.
5. **Encryption** — recipients (HPKE keys), rotation flow with
   re-encrypt progress, recovery-kit export.
6. **Redundancy** — topology (#21): mirror / stripe+parity across
   providers, with the cost delta shown next to each option.
7. **Daemon** — connection status, install/uninstall as a system
   service, logs, IPC socket path, version.
8. **Language** — the 11 RNP-for-Mail locales (EN, DE, ES, FR, IT, JA,
   KO, PT, RU, ZH-Hans, ZH-Hant) as a wrapped row of native-name pills;
   switching applies immediately and persists `locale` in
   `app-settings.json`. Missing translations fall back to English.
9. **Appearance** — System (default) / Dark / Light pills (#156);
   System follows the OS window appearance live (GPUI
   `observe_window_appearance`) and re-renders on OS light/dark changes,
   while Dark/Light override the OS. Switching applies immediately and
   persists `appearance` in `app-settings.json`; both palettes meet the
   WCAG AA contrast audit (§6.3).

**AI assistant (Settings).** The AI assistant card holds the opt-in
provider config (endpoint, model, credential reference, max output
tokens, JSON mode) and the read-only Q&A panel. The Q&A panel keeps a
bounded in-memory conversation transcript across asks (prior Q/A turns,
newest last; same limits as the CLI history — at most 8 turns / 16 KiB,
long answers truncated) and includes the bounded history in each
`ai-ask` IPC request; **Clear conversation** forgets the transcript (it
is also cleared on vault switch). **Allow read-only tools** sends
`tools: true` for the bounded metadata-only tool loop and the answer
shows the compact tool-call trace (`tool: <name> -> N bytes` / error);
dry run previews send nothing. The panel renders the offline/unavailable
state honestly and never fabricates sample history. Live asks stream
over daemon IPC (`stream: true`): a `Streaming…` status shows the
partial answer as deltas arrive (bounded to 4000 characters on screen),
the final report replaces it with the full answer/trace/usage state,
and a new ask supersedes an in-flight stream (stale generations are
ignored).

**Bootable recovery media (Settings).** The **Bootable recovery media**
card writes a user-supplied OS installer image to a Unix block device
or regular image file, optionally followed by the Limnium recovery kit
under `<kit-to>/limnium-recovery`. Fields: installer image path, target
device/file path, optional kit volume directory. **Plan media** sends
`Request::RecoveryMediaPlan` (read-only; nothing is written) and
renders the image byte length/SHA-256, target kind/capacity, kit
destination, warnings, and the deterministic plan id. **Write media**
stays disabled until the user types that exact plan id, then sends
`Request::RecoveryMediaWrite` (with a SHA-256 read-back verification
toggle, on by default) and renders the write report: bytes written,
verified/unverified state, and the kit result. A persistent destructive
warning states that the target's existing contents are overwritten.
Raw block-device writing is Unix-only (Windows writes image files).
Offline sample data says `limniumd` is needed and never plans or
writes anything (both client methods return `None`). CLI twin:
`limnium recovery media …` (also over `--daemon`).

CLI parity: every setting is a `limnium` flag/config key; the pane
prints the equivalent command on change ("this sets
`--rpo 15m` in `~/.limnium/config.toml`") — teach the CLI from the
GUI.

### 3.8 Policy

The **Policy** screen (`Screen::Policy`, sidebar key `policy`, `⌘7` /
`Ctrl+7`) reads the daemon's `Request::Policy` view-model over IPC and
shows:

- the resolved policy (source, whether `policy.json` is present, name,
  every section summary),
- guardrail status (pass/refusal chip, peak monthly cost, violations),
- the three-year what-if projection (stored bytes, final/average monthly
  cost, full restore cost, worst RTO, retention kept/pruned),
- the last maintenance report's actions and status,
- **Apply policy…** (explicit confirmation before `Request::PolicyApply`)
  and **Reload** (`Request::PolicyReload`).

The **Legal holds** panel (ransomware residual, #115) lists the current
legal holds as sorted snapshot sequence numbers (`Request::Holds`;
held snapshots are exempt from retention and prune and are the anomaly
recovery points), shows the latest anomaly summary from the daemon
`status` reply (`Anomaly detected` with severity/incident count,
recommended recovery snapshot, quarantined snapshots, hold candidates —
or "No anomaly scan recorded yet" when absent), and pins/releases
comma- or whitespace-separated sequence numbers through
`Request::HoldsSet` with a **Dry run** preview toggle and **Refresh**
(`limnium-app/src/holds_ui.rs` holds the pure parsing and summary
helpers). Holds reload when the screen opens, after every action, and on
Refresh; errors surface inline; when `limniumd` is offline the panel
shows unavailable and hides the action controls — it never fabricates
holds. CLI parity: `limnium hold list|add|remove [--dry-run]`.

## 4. Global states

| State | Treatment |
|---|---|
| First run | One screen, one CTA: choose what to protect → "Protect this Mac" (Gemini entry). Limnium setup shows the reduction estimate before the first snapshot. |
| Daemon offline | Status bar reads "Sample data — daemon offline"; every screen renders the labelled offline sample (`MockClient`) or an honest empty state — never fixtures presented as live data. Settings shows an offline banner. |
| Scanning/snapshot in progress | The Overview hero becomes the progress panel; the menu-bar extra swaps to its backing-up glyph with the `Limnium (backing up)` tooltip and `Backing up · N / M files` progress line; other screens stay usable. |
| Empty states | The lake ripple illustration + one sentence + the next action. Never a blank pane. |
| Errors | Inline at the point of action, with the retry and the underlying cause (DaisyDisk's error taxonomy: permission / network / read-only / missing). |
| Cold-tier touched | Cost sheet, always (Cost honesty). |

## 5. Visual language

**Style**: Minimalism / Swiss — clean, functional, grid-based, high
contrast (design-system match for "professional utility"). The lake
appears only in accent color and empty states.

### Color tokens (dark primary / light parity)

The active palette is resolved at render time from the user's
**Settings → Appearance** preference (`System`, the default / `Dark` /
`Light`) combined with the GPUI window appearance
(`WindowAppearance`). `System` follows the OS appearance live via
`observe_window_appearance` and re-renders when macOS/Windows/Linux
switches light/dark; choosing `Dark` or `Light` overrides the OS
immediately. Render code reads tokens through the active palette
accessors (`theme::bg()`, `theme::fg()`, …); the palette values live in
`theme::Palette::{DARK, LIGHT}` (`limnium-app/src/theme.rs`) and are the
source of truth for this table.

| Token | Dark | Light | Use |
|---|---|---|---|
| `bg` | `#080F1E` | `#F8FAFC` | window background |
| `card` | `#111B30` | `#FFFFFF` | cards, sheets |
| `muted` | `#19253E` | `#E2E8F0` | wells, hover |
| `fg` | `#F4F7FB` | `#0F172A` | primary text |
| `fg-muted` | `#8A9BB6` | `#475569` | secondary text |
| `fg-faint` | `#8294B0` | `#526075` | caption text |
| `border` | `#1E2C47` | `#CBD5E1` | hairlines |
| `accent` (lake) | `#22D3EE` | `#0C6A85` | selection, links, focus ring, interactive |
| `ok` | `#34D399` | `#166534` | protected / verified / success |
| `warn` | `#FBBF24` | `#92400E` | delayed / stale |
| `danger` | `#F87171` | `#B91C1C` | at-risk / error — **never** a primary button |
| `similar` | `#FBBF24` | `#92400E` | the "needs review" tier (P5) |
| `exact` | `#34D399` | `#166534` | the auto-resolved tier |

The light state colors (`accent`, `ok`, `warn`, `danger`, `similar`,
`exact`) are darkened from the design's brighter light column to keep
WCAG AA contrast (≥ 4.5:1) on the light `muted` surface (`#E2E8F0`).

Sunburst category palette (color-blind-checked, ordered): aqua `#2DD4BF`,
blue `#60A5FA`, violet `#A78BFA`, magenta `#F472B6`, amber `#FBBF24`,
lime `#A3E635`, orange `#FB923C` on dark, deepened to the same hue order
on light (`#0D9488`, `#2563EB`, `#7C3AED`, `#DB2777`, `#D97706`,
`#65A30D`, `#EA580C`); files `#8D9CB4` dark / `#94A3B8` light;
consolidated `50%` alpha; carried-forward = category color at `45%`
alpha with a diagonal hatch in the legend. Never encode state by hue
alone — the sidebar and legend always carry the label (a11y).

### Typography & spacing

- **System UI font** (SF Pro on macOS) at default weight contrast
  (regular/medium/semibold). Native, zero assets, correct at every
  size; Inter is the visual-reference equivalent on Linux/Windows.
- Scale: 11 (caption) / 13 (body, sidebar) / 15 (section) / 22 (screen
  title) / 34–40 (hero numbers, tabular lining figures so digits don't
  jitter).
- Spacing on a 4-pt grid: 4 / 8 / 12 / 16 / 24 / 32; sidebar width 200;
  content max-width none (fills); hairline borders 1px.
- Radii: 6 (controls) / 10 (cards) / 12 (sheets).

### Motion

Subtle only (150–250 ms, ease-out): sunburst drill zoom, sidebar
selection, sheet presentation, progress pie sweep. No parallax, no
bounces. Honor the system reduced-motion setting: state changes become
cross-fades ≤ 100 ms.

## 6. Accessibility

### 6.1 Keyboard

| Keys | Action |
|---|---|
| `⌘1…7` (macOS; `Ctrl+1…7` fallback) | Jump to Overview, Timeline, Explore, Restore, Review, Costs, Settings |
| `⌘F` (macOS; `Ctrl+F` fallback) | Focus the Timeline search box (#113) |
| `⌘K` (macOS; `Ctrl+K` fallback) | Open the command palette (#163): type to filter screens and Back Up Now / Pause-Resume / Check for Updates, `↑`/`↓` move, `Enter` runs, `Esc` closes |
| `Tab` / `Shift+Tab` | Move focus to the next / previous focus stop (paint order: sidebar, then content) |
| `Enter` / `Space` | Activate the focused control or row (GPUI keyboard click); `Enter` in the search box or a filter runs the search; `Enter` in a Live disk / duplicates field runs that field's action (`Scan`, `Load history`, `Diff snapshots`, `Simulate reclaim`, or `Scan`) |
| `Esc` | Close the restore sheet; when no sheet is open, clear the toast; then clear the search form/results/detail (#113); then clear the Live disk / duplicates panel state (#95/#96/#110/#111) |
| unmodified keys in a path or search field | edit the field (chords are ignored by the field and handled by the shell) |

- Shell shortcuts are handled on the focused shell root (`on_key_down` on
  the `app-root` with a root `FocusHandle`), so they work whether focus is
  on the root, a button, a row, or a path input. Navigation moves focus
  back to the shell root when the previous screen's focused control
  disappears (e.g. the Settings source path input).
- Every interactive control — sidebar nav items, buttons, mode pills,
  snapshot picker chips, RPO choices, restore rows, version links, policy
  pills, explorer rows, conflict pills, and path inputs — is focusable and
  in the tab order. Focused controls show an accent border / background
  ring via `Div::focus(...)`. GPUI 0.2.2 has no `:focus-visible`
  distinction, so the ring is also shown after pointer focus.
- All focus stops carry minimum 28 pt hit targets (`theme::MIN_HIT`).

### 6.2 VoiceOver / semantics (GPUI 0.2.2 limits)

GPUI 0.2.2 exposes no accessibility-tree, role, label or announcement API
(audited against the pinned `gpui-0.2.2` source: no `NSAccessibility`, no
element role/label API). Mitigations applied in the app:

- No icon-only controls: every action carries a visible text label;
  glyphs and status dots are always adjacent to a plain sentence
  (`Protected · last snapshot … m ago`, tier labels, provenance chips).
- State is never encoded by color alone: RPO health has a sentence,
  provenance uses a text chip, carried-forward rows carry the `carried`
  chip, restore selection uses a checkbox glyph.
- The explorer list is the linear, text-labelled twin of the sunburst map.
- Native folder pickers use the platform dialog (VoiceOver-native) with a
  prompt label.
- Search hits, version rows, and drill per-file rows are text-labelled and
  never encode state by color alone (matched fields, `added`/`changed`,
  `PASS`/`FAIL`, `RPO breach`, `RTO ok` are all words).

True AX-tree/VoiceOver exposure remains an upstream GPUI gap; re-check
when the pinned GPUI version is upgraded.

### 6.7 Platform integration limits (Finder / Spotlight / Quick Look, #113, #137)

GPUI 0.2.2 exposes `App::reveal_path` and `App::open_with_system`; it has
no Finder File Provider API, no Spotlight importer API, and no Quick Look
panel API. The app therefore:

- reveals a **restored preview copy** (never the vault itself) in Finder
  via `cx.reveal_path`, and opens it with the system default app via
  `cx.open_with_system` — labelled as preview copies under
  `~/Limnium Restore/preview/snapshot-<seq>/…`. The restore is a single
  `Request::Restore { path }` over daemon IPC (CLI twin: `limnium restore
  <seq> --path <path> --to <dir>`), so cold-tier retrieval rules and cost
  ceilings still apply.
- delivers **Quick Look preview** for live-disk top-directory/largest-file
  rows and live duplicate member rows through the audited Objective-C
  shim `packaging/macos/quicklook/LimniumQuickLook.m` (`QLPreviewView`
  in a reusable `NSPanel`, main-thread marshalled), compiled into
  `Contents/Frameworks/LimniumQuickLook.dylib` and `dlopen()`ed by
  `limnium-app/src/quicklook.rs`. The button is shown with a visible
  **Quick Look** label only when `space_ui::resolve_live_path` /
  `duplicates_ui::resolve_live_member_path` resolves the path inside its
  scan root; no `qlmanage` subprocess is spawned (no-subprocess product
  rule). Dev builds without the bundled shim and non-macOS builds toast
  `Quick Look unavailable` and keep Reveal/Open.
- delivers the opt-in **privileged scan** for protected folders (#160)
  only on explicit **Scan as administrator…** clicks: the audited
  Objective-C shim `packaging/macos/privilege/LimniumPrivilege.m`
  (`kAuthorizationRightExecute` + `AuthorizationExecuteWithPrivileges`,
  main-thread marshalled) is compiled into
  `Contents/Frameworks/LimniumPrivilege.dylib` and `dlopen()`ed by
  `limnium-app/src/privilege.rs`. It runs only the bundled
  `Contents/Helpers/limnium space scan --json-out <temp> … -- <path>` as
  root (no shell), deletes the temp report, never logs or persists
  credentials, and the app marks the report with an **ELEVATED SCAN —
  read-only** badge plus `space_scan_elevated` state. Dismissing the
  prompt or an unavailable shim shows a toast and keeps the previous
  results; non-macOS documented flow is `sudo limnium space scan` (Linux)
  and an Administrator terminal (Windows).
- ships a **read-only Finder File Provider extension** (#161) — a non-UI
  `NSFileProviderReplicatedExtension` appex at
  `Contents/PlugIns/LimniumFileProvider.appex`, built without an Xcode
  project by `scripts/package-macos-app.sh` from the Objective-C sources in
  `packaging/macos/fileprovider/` (`clang -fobjc-arc`, Foundation +
  FileProvider + UniformTypeIdentifiers, entry `_NSExtensionMain`;
  `CFBundleIdentifier` = `com.limnium.Limnium.FileProvider`,
  `NSExtensionPointIdentifier` = `com.apple.fileprovider-nonui`,
  `CFBundlePackageType` = `XPC!`). The root exposes three virtual
  containers: `snapshots/` (`snapshots/<seq>/` is each snapshot's manifest
  tree), `latest/` (the newest snapshot's tree), and `versions/` (a mirror
  of the latest snapshot's file paths in which each file path is a folder
  of `snapshot-<seq>/` revision folders whose inner file fetches that
  revision's bytes via `Request::FileVersions`). File contents are fetched
  through local `limniumd` Unix-socket IPC (`snapshots`, `tree`,
  `file-versions`, `restore-listing`, `cat`) and written to the File
  Provider temporary directory; the daemon must be running for the
  selected vault. The view is read-only by construction: items advertise
  only read capability, create/modify/delete/rename callbacks fail with
  `NSFileWriteNoPermissionError`, the trash container is unsupported, and
  working-set enumeration is empty so browsing does not feed a local
  Spotlight/content index (snapshot manifests get metadata-only
  Spotlight indexing through the import extension below; no file
  contents are indexed, and opt-in content search stays CLI/app-only
  with the existing secret exclusions). Vault selection is
  `$LIMNIUM_VAULT`, then `vault_path` in
  `~/.limnium/app-settings.json` (`$LIMNIUM_APP_PREFS`), then
  `~/.limnium/vault`. The appex is signed inside-out with
  `packaging/macos/fileprovider/LimniumFileProvider.entitlements`
  (`com.apple.security.app-sandbox = false`, matching the non-sandboxed
  host). Unsigned/CI builds compile the extension and validate the embedded
  appex in `scripts/release-preflight.sh` and `Limnium --self-test`.
  The app-side domain registration ships through the audited Objective-C
  shim `packaging/macos/fileprovider/LimniumFileProviderDomain.m`
  (`NSFileProviderManager addDomain:` / `removeDomain:` /
  `getDomainsWithCompletionHandler:` with bounded 5-second completion
  waits), compiled into
  `Contents/Frameworks/LimniumFileProviderDomain.dylib` and `dlopen()`ed by
  `limnium-app/src/file_provider_domain.rs`. **Settings → Finder
  integration** shows the registration status of the
  `com.limnium.Limnium.FileProvider` domain and offers **Enable Finder
  browsing** / **Disable Finder browsing** buttons (toasts on result;
  dev builds without the shim toast unavailable). Enabling the domain in
  System Settings → General → Login Items & Extensions → File
  Provider/Finder and verifying browsing/copying in Finder require a
  signed, notarized build with the owner's Developer ID/notarization
  secrets and remain the honest owner-secret-gated follow-up. Fallbacks
  (`limnium serve --webdav`, `limnium mount`, Quick Look, preview
  restores) are unchanged.
- ships a **read-only Spotlight import extension** (#137) — a
  metadata-only `CSImportExtension` subclass
  (`LimniumSpotlightImportExtension`) appex at
  `Contents/PlugIns/LimniumSpotlight.appex`, built without an Xcode
  project by `scripts/package-macos-app.sh` from
  `packaging/macos/spotlight/LimniumSpotlightImportExtension.m` plus the
  shared `packaging/macos/fileprovider/LimniumFileProviderIPC.m`
  (`clang -fobjc-arc`, Foundation + CoreSpotlight +
  UniformTypeIdentifiers, entry `_NSExtensionMain`;
  `CFBundleIdentifier` = `com.limnium.Limnium.Spotlight`,
  `NSExtensionPointIdentifier` = `com.apple.spotlight.import`,
  `NSExtensionPrincipalClass` = `LimniumSpotlightImportExtension`,
  `CSSupportedContentTypes` = `org.limnium.snapshot-manifest`,
  `CSExtensionLabel` = `LimniumSnapshotsImporter`,
  `CFBundlePackageType` = `XPC!`). The main app `Info.plist` exports the
  UTI `org.limnium.snapshot-manifest` for `.lim` snapshot manifests
  (`UTExportedTypeDeclarations`, conforms to `public.data`,
  `public.filename-extension` = `lim`), so Spotlight routes
  `<vault>/snapshots/<manifest>.lim` URLs to the extension. For those
  URLs only (any other file is returned unchanged, `YES` with no
  attributes), the extension reads the vault's `catalog.json` (never the
  manifest, slab files, or payload bytes) and sets deterministic
  attributes: `title` (`Snapshot 00000001 — <source last path
  component>`), `contentDescription` (seq/source/tag/file
  count/logical bytes/created UTC), `contentCreationDate` and
  `contentModificationDate` from `created_ms`, `keywords` (`Limnium`,
  `snapshot`, tag, source, seq, root — non-empty, de-duplicated), and
  bounded `textContent` (a metadata summary block plus, when the vault's
  `limniumd` is reachable, one `<path>\t<size>` line per snapshot path
  from the `restore-listing` IPC; paths are path-sorted, capped at
  512 KiB / 20,000 rows with a deterministic `[truncated]` marker line).
  The IPC call uses `LMFPIPCRequestForVaultWithTimeout` with a 3-second
  timeout and the manifest's own vault path; when the daemon is
  unreachable or the catalog is unreadable/unmatched, the extension
  falls back gracefully to catalog metadata alone (or leaves attributes
  untouched). It is metadata-only and read-only by construction: it
  never opens slab files or reads file payload bytes, never mutates the
  vault, and never spawns subprocesses, so no file contents are exposed
  to Spotlight (opt-in content search stays CLI/app-only with the
  existing secret exclusions). The appex mirrors the File Provider
  entitlements (`com.apple.security.app-sandbox = false`, no restricted
  entitlements) and is signed inside-out; unsigned/CI builds compile it
  and validate the embedded appex (plus the exported UTI) in
  `scripts/release-preflight.sh` and `Limnium --self-test`. Real
  Spotlight indexing only covers files under locations macOS Spotlight
  indexes (hidden directories such as `~/.limnium` are not indexed by
  default), requires the app to be installed/LaunchServices-registered,
  and signed/notarized end-to-end verification remains the honest
  owner-secret-gated follow-up.
- ships **Restore to original location** and a drag-out path for
  Finder (#162): GPUI 0.2.2 cannot initiate cross-app drags (it only
  exposes in-window `on_drag`/`on_drop` and inbound `FileDropEvent`), so
  drag-and-drop restore ships as the explicit **Restore to original
  location** button/menu action, and Finder drag-out of restored files
  comes from the File Provider extension above (#161).

### 6.3 Contrast (WCAG AA ≥ 4.5:1 for text)

The token audit is enforced by `theme::tests::text_tokens_meet_wcag_aa_contrast`,
which checks **both** palettes (`Palette::DARK` and `Palette::LIGHT`):
`fg`, `fg-soft`, `fg-muted`, `fg-faint`, `accent`, `ok`, `warn`, `danger`,
`similar` and `exact` all clear 4.5:1 on `bg`, `sidebar`, `card`,
`card-top`, `card-bottom` and `muted` (plus the backdrop/hero endpoints
and `card-hi` for the primary text tokens); primary-button text (`bg`)
clears both accent gradient stops and secondary button text clears
`muted`/`muted-hi`. `fg-faint` was raised from `#5E708D` (3.0–3.8:1) to
`#8294B0` (4.9:1 on dark `muted`, 5.6:1 on `card`) to clear the floor;
the dark hero-wash top stop was darkened from `#12334A` to `#0F2E42`
(4.6:1 for `fg-faint`) to clear the floor there too; the light palette
darkens `accent`/`ok`/`warn`/`danger`/`similar`/`exact`
so they clear 4.5:1 on light `muted` (`#E2E8F0`). The same audit guards
the active palette after **Settings → Appearance** switches between
System / Dark / Light. Status colors never appear alone (sentence +
dot/icon).

### 6.4 Motion

The app renders static GPUI pages with no animations or transitions (no
`with_animation` usage), so reduced-motion is honored by construction.
GPUI 0.2.2 exposes no OS reduced-motion query; any motion added later
must gate on the system setting (or stay within the spec's ≤ 100 ms
cross-fade).

### 6.5 Hit targets

All interactive controls meet the ≥ 28 pt minimum: `theme::MIN_HIT` is
applied as `min_h` on buttons, pills/chips, nav and list rows, links and
text inputs; sidebar rows and buttons are ~34 pt tall by padding alone,
and the sunburst centre control is 76 pt.

### 6.6 Checklist (issue #92 acceptance)

- [x] Native folder picker (`App::prompt_for_paths`) for Settings
  add-source and Restore destination; manual path inputs remain.
- [x] Async picker results: a oneshot receiver awaited in `cx.spawn`
  updates the view entity and calls `cx.notify()`; cancel is a no-op,
  platform errors toast.
- [x] Restore destination feeds target destinations (`restore_selection`
  targets), `execute_restore`, and the cost-preview sheet; default stays
  `<home>/Limnium Restore/snapshot-<seq>`.
- [x] Explicit Skip (default) / Overwrite conflict control in the restore
  sheet wired to `VaultClient::restore(..., overwrite)`; the mock client
  stays offline (`None`).
- [x] `⌘1…7` (and Ctrl+1…7 fallback) screen shortcuts; Tab/Shift+Tab focus
  order; Esc closes sheet then toast; Enter/Space activates focused
  controls.
- [x] Visible focus states and 28 pt minimum hit targets on all
  interactive controls.
- [x] VoiceOver/roles: GPUI 0.2.2 limitation documented; all controls are
  text-labelled, no icon-only controls, no color-only state.
- [x] Contrast ≥ 4.5:1 audited by unit test (`fg-faint` token raised;
  dark and light palettes both audited by
  `text_tokens_meet_wcag_aa_contrast`).
- [x] Light mode / follow system appearance (#156): dynamic
  `Palette::{DARK, LIGHT}` resolved from Settings → Appearance
  (`System` default / `Dark` / `Light`, persisted in `app-settings.json`)
  and the GPUI window appearance, live OS following via
  `observe_window_appearance`, all screens/onboarding/scrims use palette
  tokens, `AppearancePref::resolve` + persistence + palette-switch tests.
- [x] Reduced motion honored by construction (no animations).
- [x] Unit tests: shortcut mapping (`shortcuts`), restore
  conflict/destination resolution (`plan`), mock restore signature
  (`model`), contrast (`theme`).
- [x] Timeline search panel (#113): `⌘F`/`Ctrl+F` focus, `Enter` run,
  `Esc` clear, focus rings, 28 pt hit targets; results → version history →
  diff / Restore / Timeline preselect; preview-copy Reveal/Open; honest
  offline errors; pure helpers tested in `search_ui`.
- [x] Overview restore-drill panel (#112): last drill report persisted
  app-locally per vault, RPO/RTO compliance, per-file pass/fail, Run Drill
  Now over IPC, JSON/HTML/Text compliance export via the native save
  panel, recent drill alerts from the alert center; pure helpers and
  store tested in `drill_ui`.
- [x] Explorer Live disk pane (#95, #110): path picker/input, live scan
  summary + flags + top directories/largest files/errors + live/snapshot
  sunburst (logical bytes, deterministic tree order, labelled legend and
  accessible summary, graceful empty state), snapshot history,
  time-travel diff, read-only reclaim simulator, and the confirmed safe
  cleanup flow (build plan with optional pre-cleanup vault snapshot →
  plan summary → explicit plan-id confirm → execute to Trash → report →
  undo/restore from vault → report); daemon IPC (`space-scan`,
  `space-snapshot`, `space-history`, `space-diff`, `space-reclaim`,
  `space-cleanup-plan`, `space-cleanup-execute`, `space-cleanup-undo`);
  Enter submits, Esc clears, every control is text-labelled and
  focusable; live rows carry Quick Look and permission-denied scan errors
  show the `privilege_hint`; pure helpers and conversion/gating tested in
  `space_ui`.
- [x] Review live duplicates & similarity scan panel (#96, #111): live
  path picker/input, snapshot inclusion toggles, size/extension/Jaccard/
  perceptual/max-files filters, exact/near/perceptual cluster cards with
  evidence, policy suggestions, keep selection (review aid only),
  exact-only cleanup preview and plan build (`duplicates-cleanup-plan`)
  and the same confirmed execute/undo flow (snapshot-first toggle on by
  default, exact plan-id confirmation required, undo restores from
  vault); live member rows carry Quick Look via
  `resolve_live_member_path`; Trust-law gating and helpers tested in
  `duplicates_ui`.
- [x] macOS Quick Look preview (#137): audited `LimniumQuickLook.dylib`
  shim (`QLPreviewView` in `NSPanel`, thread-safe main-thread marshalling,
  graceful errors for missing paths/unbundled/dev builds) + `quicklook.rs`
  loader; wired into live-disk and live duplicate rows; self-test and
  preflight check the embedded dylib; Settings → Help & diagnostics shows
  runtime status.
- [x] OS-native move-to-Trash (#137): macOS `LimniumTrash.dylib`
  (`NSFileManager` Trash, Finder Put Back), pure-Rust freedesktop.org
  Trash on Linux (`.trashinfo` + topdir fallback), and the Windows
  Recycle Bin (`SHFileOperationW` with `FOF_ALLOWUNDO`, deterministic
  `$Recycle.Bin` report marker, honest no-rollback failure reporting)
  with rename fallback and explicit `--trash-dir`; reports record actual
  destinations.
- [x] Linux tray (#137): pure-Rust `StatusNotifierItem` +
  `com.canonical.dbusmenu` D-Bus service (`zbus`, background thread) with
  the same StatusDisplay and Open / Back Up Now / Pause-Resume actions as
  the macOS menu-bar extra; active only when a session bus and a
  StatusNotifierItem host are present, graceful no-op otherwise; polled by
  the existing 1 s UI timer.
- [x] Windows app + tray (#108/#137): `DaemonClient` uses
  `limnium_cli::ipc::call` over the named pipe on Windows (no Unix-only
  gating; `connect` pings and falls back to offline-only when the daemon
  is unreachable), GPUI's Win32/DirectX backend builds/tests in
  `.github/workflows/app.yml`'s `windows` job, and `win_tray.rs` serves
  the same StatusDisplay/menu model through `Shell_NotifyIconW`, a hidden
  message window, and `TrackPopupMenu` (tooltip/icon updates via
  `NIM_MODIFY`, re-added after Explorer restarts, Open restores and
  foregrounds the window, graceful no-op without the Explorer shell).
- [x] Finder File Provider extension (#161): read-only
  `LimniumFileProvider.appex` embedded in `Contents/PlugIns`, compiled by
  `scripts/package-macos-app.sh`, validated by `release-preflight.sh` and
  `Limnium --self-test`; exposes `snapshots/<seq>/`, `latest/`, and
  `versions/` over daemon IPC and refuses mutations. App-side
  `NSFileProviderDomain` registration ships through
  `Contents/Frameworks/LimniumFileProviderDomain.dylib` (compiled from
  `packaging/macos/fileprovider/LimniumFileProviderDomain.m`) with
  **Settings → Finder integration** status + **Enable Finder browsing** /
  **Disable Finder browsing** actions. Signed/notarized Finder
  verification remains the owner-secret-gated residual (§6.7).
- [x] Spotlight import extension (#137): metadata-only
  `LimniumSpotlight.appex` (`CSImportExtension`) embedded in
  `Contents/PlugIns`, compiled by `scripts/package-macos-app.sh`,
  validated by `release-preflight.sh` and `Limnium --self-test`; the
  main app `Info.plist` exports `org.limnium.snapshot-manifest` for
  `.lim` manifests; reads `catalog.json` plus daemon
  `restore-listing` (3-second IPC timeout, catalog-only fallback) and
  never opens slab files or payload bytes. Signed/notarized Spotlight
  verification remains owner-secret-gated (§6.7).
- [ ] Remaining #137 gaps: signed/notarized Finder verification (§6.7)
  (app-side `NSFileProviderDomain` registration ships via Settings →
  Finder integration); the
  Windows tray needs an Explorer shell taskbar (native Windows
  notifications ship as WinRT toasts with a notification-area balloon
  fallback on that tray, and Linux notifications via
  `org.freedesktop.Notifications`).
- [x] Admin/root scan UX (#137): deterministic `privilege_hint` on
  `space scan` / `space junk` reports and text output when permission is
  denied; no escalation attempted.


### 6.7b Deep links, About, and the command palette (#163)

- **`limnium://` deep links** (declared in `Info.plist`): handled via
  `Application::on_open_urls` through a bounded queue drained by the
  app's poll loop. `limnium://open/<screen>` (or `limnium://<screen>`)
  navigates to Overview/Timeline/Explore/Restore/Review/Costs/Policy/
  Settings; `limnium://backup` triggers a manual backup (toast feedback);
  `limnium://pause` / `limnium://resume` toggle scheduled snapshots;
  unknown URLs show an "Unsupported Limnium link" toast and never act.
  Opening a link brings the app forward and reopens the window when it
  was closed.
- **About Limnium** (Settings card): version (`CARGO_PKG_VERSION`),
  Apache-2.0 license, website, source, and Open website / Documentation /
  Releases buttons (`App::open_url`).
- **Command palette** (`⌘K`): modal overlay listing the eight screens,
  Back Up Now, Pause/Resume scheduled snapshots, and Check for Updates…
  with case-insensitive multi-token filtering, wrap-around arrow
  selection, mouse click, and Esc to dismiss; pure command/filter/selection
  helpers live in `limnium-app/src/palette.rs` and are unit-tested.

### 6.8 Localization (issue #106)

The app is localized through the shared `limnium_cli::i18n` catalogs
(`locales/<tag>.json`, embedded at build time; see
[../i18n.md](../i18n.md) for the full architecture and translation
workflow).

- **Coverage** — sidebar navigation labels, screen titles/subtitles,
  shell/status-bar labels and status sentences, Overview cards and key
  actions (Back Up Now, Stop, Restore, Run Drill Now, Export Report…),
  onboarding step titles/subtitles and readiness sentences, Settings
  card titles/actions, the Language selector, native picker prompts,
  and core offline/error toasts. Long-form helper copy, detailed
  report/diagnostics body rows, and CLI per-argument help remain
  English fallback candidates.
- **Runtime selection** — `--locale <tag>` (app/CLI global flag) >
  `$LIMNIUM_LOCALE` > saved `AppPrefs::locale` > system
  `LC_ALL`/`LC_MESSAGES`/`LANG`/`LANGUAGE` > English. Selecting a pill
  in **Settings → Language** calls `LimniumApp::set_locale`, updates
  the UI without a restart, and saves the canonical tag.
- **Fallback** — missing or empty translation → English; missing in
  English too → the key; interpolation replaces `{name}` placeholders
  and leaves unknown ones intact. Behaviour is deterministic and unit
  tested.
- **Layout / truncation** — `geometry::display_width` counts CJK and
  fullwidth characters as 2 columns and combining marks as 0;
  `geometry::truncate_to_width` caps labels with a trailing ellipsis.
  Sidebar nav labels have a 14-column budget plus GPUI `.truncate()`
  (`flex_grow` + `flex_shrink`) so long German/Russian/French labels
  shrink rather than push badges/status out; subtitles truncate; the
  language pills wrap; all interactive pills keep the 28 pt hit target
  and focus ring.
- **Tests** — catalog sync (key set + placeholder parity across all 11
  locales), locale parsing/selection, interpolation/fallback, sidebar
  truncation for every locale/screen, onboarding/status localization,
  preferences round-trip, and CLI `--locale`/`$LIMNIUM_LOCALE` help +
  error tests. `scripts/i18n-status.sh --strict` is the coverage/status
  gate.

### 6.9 Restore to original location and drag-and-drop (#162)

- [x] Restore destination bar offers **Restore to original location** only
  when the selected snapshot's recorded `source` is a usable absolute
  path; clicking adopts the source directory as the restore root and
  labels it `original location: <path>` (also shown in the cost-preview
  confirmation sheet, which still gates every restore with Skip/Overwrite
  and resolved destination paths).
- [x] Pure path-safety helpers (`limnium-app/src/plan.rs`): the source
  must be absolute with no `..` components; every selected target
  `<root>/<path>` must normalize inside the root; invalid or unsafe
  sources fall back to the default restore root with an error message;
  `execute_restore` refuses escaping targets.
- [x] Missing source folders warn that the restore recreates the
  directory (the vault restore creates directories as needed).
- [x] Version-history rows and Timeline selected snapshot/version panels
  offer the same original-location action (preselects the row, adopts the
  validated source root, opens the confirmation sheet).
- [x] Drag-and-drop: GPUI 0.2.2 cannot initiate cross-app drags
  (`on_drag`/`on_drop` are in-window; `FileDropEvent` is inbound only);
  shipped as the explicit button/menu action first. Finder drag-out comes
  via the File Provider extension (#161).
- [x] Tests: destination resolution and path safety (`plan`), snapshot
  `source` parsing from the daemon reply (`model`).

## 7. CLI parity table (feature-parity law)

| GUI surface | CLI |
|---|---|
| Overview / status, RPO dot | `limnium status`, `limnium --daemon status` |
| Back Up Now | `limnium --daemon backup` (direct: `limnium backup <src>`) |
| Stop in-flight snapshot | `limnium --daemon cancel` |
| Timeline (all/file) | `limnium snapshots`, `limnium versions <path>` |
| Explorer logical/physical | `limnium vault usage`, `limnium vault slabs` |
| Explorer Live disk scan / snapshot scan | `limnium space scan <path>` / `limnium space snapshot [--seq N]` (`Request::SpaceScan` / `Request::SpaceSnapshot`; `--daemon space scan|snapshot`) |
| Explorer privileged re-scan for protected folders | app: **Scan as administrator…** (macOS Authorization Services shim, read-only, `--json-out` temp report, marked elevated); CLI: `sudo limnium space scan <path>` (macOS/Linux) or `limnium space scan <path>` from an Administrator terminal (Windows) |
| Explorer snapshot history / time-travel diff | `limnium space history [--source S] [--limit N]` / `limnium space diff FROM TO [--path P]` (`Request::SpaceHistory` / `Request::SpaceDiff`) |
| Explorer reclaim simulator | `limnium reclaim simulate …` (`Request::SpaceReclaim`; `--daemon reclaim simulate`) — previews retention/cleanup/tier/cost/fill; never mutates |
| Explorer/Review safe cleanup plan | `limnium reclaim cleanup …` / `limnium duplicates cleanup …` (`Request::SpaceCleanupPlan` / `Request::DuplicatesCleanupPlan`; `--daemon reclaim cleanup` / `--daemon duplicates cleanup`): builds a reviewed plan (optional pre-cleanup vault snapshot); never moves files |
| Explorer/Review safe cleanup execute / undo | `limnium reclaim execute --plan … --confirm <plan_id> [--dry-run] [--trash-dir D]` (`Request::SpaceCleanupExecute`), `limnium reclaim undo --plan … --to <dir>` (`Request::SpaceCleanupUndo`) — same confirmed flow as the GUI; moves to Trash, never deletes |
| Review live duplicates & similarity scan | `limnium duplicates scan …` (`Request::DuplicatesScan`; `--daemon duplicates scan`): paths/snapshots, min/max size, extensions, Jaccard, perceptual toggle, max-files, only-exact |
| Review exact-only cleanup plan | `limnium duplicates cleanup --path <dir> --policy <newest-wins\|largest-wins> --out plan.json` (same `select_exact_cleanup`; GUI uses the same exact-only plan request and confirmation gate) |
| Restore browser rows | `limnium ls <seq> [--path P]` (same `RestoreListing` data) |
| Restore selected rows + cost preview | `limnium restore <seq> --path <P> --to <dest>` (prints the projected retrieval cost before restoring; GUI destination defaults to `~/Limnium Restore/snapshot-<seq>` and is selectable via the native picker or manual path; "Restore to original location" sets the root to the snapshot's validated absolute, traversal-free `source` directory, i.e. `--to <source root>`; Skip/Overwrite maps to `--overwrite`; multiple selected rows = one `--path` restore each into the same root) |
| Restore to original location (#162) | app-local destination choice + confirmation sheet; CLI twin `limnium restore <seq> --path <P> --to <source root>`; unsafe/relative sources fall back to the default root with an error message |
| Drag-and-drop restore (#162) | not available in GPUI 0.2.2 (no cross-app drag-out API); shipped as button/menu actions above; Finder drag-out via File Provider extension (#161) |
| Consolidate stages | `limnium consolidate init/import/--analyze/--reconstruct/--merge` |
| Apply / undo | `limnium sync`, restore of the pre-apply snapshot |
| Costs & audit | `limnium vault cost`, `limnium audit history` |
| Settings — schedule / RPO | `limnium --daemon schedule --list`, `limnium --daemon schedule --rpo 15m` |
| Settings — sources | `limnium --daemon schedule --source <dir>`, `limnium --daemon schedule --remove-source <dir>` |
| Settings — backup exclusions | `limnium schedule --exclude <glob> --exclude-file <file> --exclude-min-size <bytes> --exclude-max-size <bytes> [--exclude-source <dir>] [--clear-exclusions]` |
| Settings — bootable recovery media | `limnium recovery media --image <installer> --device <disk-or-file> [--kit-to <dir>] [--confirm <plan_id>] [--no-verify] [--bin-dir <dir>]` (`Request::RecoveryMediaPlan` / `Request::RecoveryMediaWrite`; also `--daemon recovery media …`; planning is read-only and writing requires the exact plan id) |
| Settings — retention (read-only) | `limnium retention`, `limnium prune --dry-run` |
| Settings — providers / costs | `limnium costs` |
| Settings — vault / daemon | `limnium status`, `limnium daemon status` |
| Timeline search (query, metadata/content, filters) | `limnium find` / `limnium search` (same `SearchQuery`: `--metadata`, `--content`, `--include-secrets`, `--source`, `--tag`, `--extension`, `--from`/`--to`, `--limit`), or `--daemon find …` for the daemon IPC path (`Request::Search`) |
| Search result version history | `limnium versions <path> --history [--source P] [--tag T]` (`Request::PathHistory`) |
| Compare previous version | `limnium diff <from> <to> --path <path>` (`Request::Diff`) |
| Reveal in Finder / Open preview copy | `limnium restore <seq> --path <path> --to <preview dir>` (restores one version to `~/Limnium Restore/preview/snapshot-<seq>/…`; reveal/open is OS-only) |
| Restore drill panel | `limnium drill [--sample N] [--rpo-target 5m] [--rto-target 1m] [--json]` (`Request::Drill`; `--daemon drill` over IPC) |
| Drill compliance export | `limnium drill --json` (exact core `DrillReport`); HTML/Text are app-local renderings of the same report |
| Search / drill offline states | same CLI commands against the vault directly; the app never fabricates results from sample data |
| First-run onboarding — vault init/open | `limnium init [--recipient <hex>]` |
| First-run onboarding — sources / RPO | `limnium schedule --source <dir> --rpo <literal>` (or `--daemon schedule …` when connected) |
| First-run onboarding — encryption identity / signing key | `limnium key generate [--out]` / `key generate --pq [--out]`, `limnium key generate-signing [--out]` / `--ml-dsa`, `limnium key add <pub> --identity <file>`, `limnium key rotate --pq --identity <file> --recipient <mlkem768-x25519:hex>`, `limnium schedule --signing-key <pem>` |
| Settings — encryption & keys (read-only) | `limnium key list` |
| Settings — alert webhooks / test | `limnium notify [--list] [--webhook URL [--events …]] [--remove-webhook URL] [--clear] [--test [--event KIND]]` |
| Settings — Native notifications toggle / test | app-local (`native_notifications` in `~/.limnium/app-settings.json`, `$LIMNIUM_APP_PREFS` override); daemon-side alerting remains `limnium notify …` |
| Settings — Help & diagnostics export / log view | `limnium diagnostics [--out <file\|dir>] [--json] [--log-lines N]` |
| Settings — Language (app) | `limnium --locale <tag> …`, `$LIMNIUM_LOCALE` (shared locale list: EN, DE, ES, FR, IT, JA, KO, PT, RU, ZH-Hans, ZH-Hant) |
| Settings — AI assistant Q&A / history / tools / streaming | `limnium ai ask … [--context] [--path DIR] [--history-file FILE] [--tools] [--stream] [--dry-run] --json`, `limnium ai chat … [--include-vault] [--path DIR] [--tools] [--stream] [--dry-run] [--json]` (`Request::AiAsk` carries `history`, `tools`, `stream`; `--daemon ai ask/chat --stream` uses newline-delimited delta frames and live GUI asks stream the partial answer the same way) |
| Policy — legal holds | `limnium hold list` / `limnium hold add <seq>… [--dry-run]` / `limnium hold remove <seq>… [--dry-run]` (`Request::Holds` / `Request::HoldsSet`; the GUI dry-run toggle sends `dry_run: true` and shows the same report summary) |

Every GUI action goes through a daemon request that the CLI also
issues: `Backup`, `CancelBackup`, `Restore`, `Schedule` /
`ScheduleSet`, plus `Notifications` / `NotificationsSet` /
`NotifyTest` for alerting (#91). There is no GUI-only mutation. When
`limniumd` is offline, the onboarding wizard's vault init / key setup
and direct `daemon.json` edits call the same `limnium_cli::setup`
helpers as the CLI's direct (`limnium init`, `limnium key …`,
`limnium schedule`) paths — verified parity, not a second
implementation.

## 8. Implementation phases (GPUI)

1. **Shell + mock client (this PR)** — sidebar navigation, all screens
   as layouts with deterministic mock data behind the client trait
   (`VaultClient` in code pending the #27 rename; `MockClient` today;
   the daemon IPC client replaces it — same trait, no GUI changes).
   Sunburst widget (pure geometry, unit-
   tested) + timeline chart + review-queue interactions.
2. **IPC client** — JSON-RPC over the daemon socket; live telemetry
   replaces mocks (#25). No screen redesign expected — the trait was
   designed from the daemon's telemetry model.
3. **Real data depth** — explorer physical mode, cost model wiring
   (#20/#24), consolidate pipeline views (#28).
4. **Windows/Linux** — delivered: GPUI's Win32/DirectX and Wayland/X11
   backends share the same daemon IPC path and native trays; Windows CI
   (`app.yml` `windows` job) and `app-linux.yml` cover the app build.

**Current wiring status** (#26 closeout): the real-conflict flows are
wired over IPC — Back Up Now (`Request::Backup`), Stop
(`CancelBackup`), restore selection → cost preview → `Request::Restore`
with a result card, and Settings reads live `Status`, `Schedule`, and
`Costs` data with RPO and source edits via `Request::ScheduleSet`
(mirrored by `limnium --daemon schedule`). The offline sample client is
labelled everywhere. Issue #92 added the native folder pickers, the
restore destination / Skip–Overwrite conflict controls, `⌘1…7` (and
Ctrl fallback) screen navigation, Tab focus order, visible focus states,
Esc dismissal, the 28 pt hit-target floor and the contrast audit (§6).
Issue #113 added the Timeline snapshot search / time-travel panel over
`Request::Search` / `Request::PathHistory` / `Request::Diff` and
`Request::Restore` preview copies; issue #112 added the Overview restore
drill panel over `Request::Drill` with app-local last-drill persistence and
JSON/HTML/Text compliance export. Issue #95/#110 added the Explorer
**Live disk** mode over `Request::SpaceScan` / `SpaceSnapshot` /
`SpaceHistory` / `SpaceDiff` / `SpaceReclaim` plus the live-volume
sunburst and the confirmed safe cleanup flow over `SpaceCleanupPlan` /
`SpaceCleanupExecute` / `SpaceCleanupUndo` (also reachable via
`limnium --daemon reclaim cleanup|execute|undo`; the GUI requires the
explicit exact-plan-id confirmation and offers vault-backed undo). Issue
#96/#111 added the Review **Live duplicates & similarity scan** panel
over `Request::DuplicatesScan` with the exact-only cleanup plan
(`Request::DuplicatesCleanupPlan`) and the same confirmed execute/undo
flow. Perceptual hashing now covers PNG, JPEG, WebP, GIF, TIFF (including
planar layouts and palette images), HEIC/HEIF and AVIF still images and
image sequences, first keyframes of AV1/HEVC/VP9/H.264 video in
ISOBMFF (MP4/MOV) and Matroska/WebM, and WAV/MP3/FLAC/Ogg Vorbis/Ogg
Opus/Matroska/WebM/M4A/AAC/ALAC/AIFF/AIFC/CAF/ADPCM audio in addition to
BMP/PNM via pure-Rust crates (AIFF-C `ima4` ADPCM and MACE3/MACE6,
tiled and 1/2/4/8-bit palette TIFFs including JPEG-in-TIFF and packed
`Predictor` 2, H.264/HEVC/AV1 VUI color metadata with PQ/HLG HDR tone
mapping, and VP9-in-ISOBMFF are covered; other AIFF-C compression types
and VP9 transfer metadata remain documented gaps).
Finder browsing of snapshots ships as the read-only File Provider appex
outside GPUI with app-side domain registration through Settings → Finder
integration (`LimniumFileProviderDomain.dylib`) and snapshot manifests
get metadata-only Spotlight indexing through the Spotlight import
extension (§6.7); signed/notarized Finder verification remains the
owner-secret-gated platform residual; macOS Quick Look preview for
live-disk and live duplicate rows is delivered through the audited
`LimniumQuickLook.dylib` shim. Human
visual/pixel
review is issue #60; GPUI Windows/Linux visual maturity remains a
platform follow-up, with the Windows app built and tested on CI
(`app.yml` `windows` job) and the same IPC path as the CLI. Bootable
recovery media planning/writing ships through
`Request::RecoveryMediaPlan` / `Request::RecoveryMediaWrite` with the
same exact-plan-id confirmation gating as the cleanup/organizer flows
(Settings → **Bootable recovery media**; CLI twin `limnium recovery
media …`, also over `--daemon`).

**Onboarding, alerting, diagnostics wiring** (#91, #107): the GPUI app
opens a first-run **onboarding wizard** (vault init/open → sources →
RPO schedule → encryption identity / signing key → providers
placeholder → finish) when onboarding has not been completed or the
vault is missing/uninitialized; completion, skip, and the chosen vault
path persist in app-local settings (`~/.limnium/app-settings.json`,
override with `$LIMNIUM_APP_PREFS`). With `limniumd` connected, source
and RPO edits use `Request::ScheduleSet`; offline they use the shared
`limnium_cli::setup::apply_schedule_update` direct path and say plainly
that changes apply when the daemon starts. Settings gains **Alerts &
notifications** (webhook add/remove, Send Test Alert, recent in-app
alert history, and native OS notifications on all three desktop
platforms: the app polls `VaultClient::notifications()` every 15 s,
baselines existing alerts at startup, and posts one native notification
per new alert — macOS through the audited `LimniumNotify.dylib`
Objective-C shim, Linux through `org.freedesktop.Notifications.Notify`
on the session D-Bus (`linux_notify.rs`, `zbus`), Windows through a
WinRT toast (`ToastNotificationManager`, `ToastGeneric` template,
AppUserModelID `com.limnium.Limnium`) with a `Shell_NotifyIconW`
`NIF_INFO` notification-area balloon fallback (`win_tray.rs`) — with a
persisted `native_notifications` toggle and
test button; `limnium notify` CLI twin over the new `Notifications` /
`NotificationsSet` / `NotifyTest` IPC requests; the daemon raises
`snapshot_success`, `snapshot_failure`, `at_risk`, `low_space`,
`audit_anomaly`, and `duplicates_found` alerts, with opt-in `http://`
and `https://` webhooks over the HTTP client (in-process pure-Rust TLS
for HTTPS) and redacted URL labels everywhere),
**Encryption & keys** (read-only status), and **Help & diagnostics**
(Export Diagnostics via the native `prompt_for_new_path` save panel →
existing `limnium diagnostics` bundle collector/writer, in-app redacted
log/error viewer with Refresh and Copy Redacted Logs, opt-in
crash-reporting consent defaulting off with no uploader). See
[../onboarding-alerts-diagnostics.md](../onboarding-alerts-diagnostics.md)
for the support workflow, manual checklist, and acceptance gaps.

**Native notifications, the macOS menu-bar extra, and GPUI 0.2.2 API
limits**: the pinned GPUI has no public menu-bar extra / status-item /
system-tray API (an internal macOS `StatusItem` module exists but is
unexported), so macOS uses audited native shims instead of GPUI
surfaces. The **menu-bar extra** is `packaging/macos/status/LimniumStatus.m`
compiled to `Contents/Frameworks/LimniumStatus.dylib` (one `NSStatusItem`
with an `NSMenu`: status line, Open Limnium, Back Up Now, Pause/Resume,
Pause for 1 hour, Pause until tomorrow, separator, progress line,
separator, Quit Limnium (#159)). The status item is a template SF Symbol
(`drop.fill` protected, `arrow.triangle.2.circlepath` backing up,
`pause.circle.fill` paused, `exclamationmark.triangle.fill` at risk,
`wifi.slash` offline; text title fallback) and the full state title
rides the tooltip. It is loaded with `dlopen()` by
`limnium-app/src/statusbar.rs` with raw FFI isolated in one
`#[allow(unsafe_code)]` module. The shell entity is retained across
window closes so polling keeps running with no window open; Dock /
Finder activation (`cx.on_reopen`) and the menu-bar Open action reopen
the window when it was closed and activate it otherwise. Menu actions
enqueue codes polled every 1 s: Open activates and reopens, Back Up
Now rides `Request::Backup`, Pause for 1 hour / Pause until tomorrow send
`Request::PauseSchedule` with a timed deadline (daemon config
`paused_until_ms`; scheduled cycles skip while `now < deadline` and
resume automatically, CLI `limnium schedule --pause-for <30m|2h|1d>`),
Quit exits the app, and
Pause/Resume sends `Request::PauseSchedule` (`limnium schedule --pause`
/ `--resume` persists `daemon.json` `paused`; scheduled cycles and
continuous triggers skip while paused, manual backups still run,
status/telemetry report `schedule_paused` / `paused.reason = "user"`).
The persisted `menu_bar_status` pref (default on) and a Settings →
Alerts toggle control it; dev builds without the dylib show
`menu-bar extra unavailable`, tests never create real status items (pure
helpers/prefs only).

**Startup & window (#159)**: Settings → Startup & window carries the
macOS **Launch Limnium at login** toggle (writes/removes
`~/Library/LaunchAgents/com.limnium.Limnium.plist` pointing at the app
executable) and **Menu-bar only (hide Dock icon)** (switches the
activation policy to Accessory/Regular through the menu-bar shim).
Preferences persist in `app-settings.json` and are re-applied at launch.

**Finder integration (#161)**: Settings → **Finder integration** shows the
registration status of the `com.limnium.Limnium.FileProvider` File Provider
domain and offers **Enable Finder browsing** / **Disable Finder browsing**
(idempotent add/remove through the audited `LimniumFileProviderDomain.dylib`
shim, `dlopen()`ed by `limnium-app/src/file_provider_domain.rs`, with
bounded 5-second completion waits; status refreshes when Settings opens and
after each action). Dev builds without the shim (and non-macOS builds) show
`unavailable` and toast it on action. Finder visibility requires a signed,
notarized build (see §6.7).

**In-app daemon service setup**: Settings → **Background protection**
(and the onboarding Finish step when `limniumd` is offline) installs,
starts, and removes the per-user daemon service through the shared
`limnium_cli::service` module using the bundled daemon helper
(`Contents/Helpers/limniumd` in the macOS bundle, sibling `limniumd`
otherwise) — the same launchd LaunchAgent / systemd user unit / Windows
SCM service `limnium daemon install` manages, without requiring a
terminal. `limnium-app/src/service_ui.rs` holds the helper-path
resolution and status summary, both unit-tested.

**Linux tray (`StatusNotifierItem` + `DBusMenu`)**: `limnium-app/src/tray.rs`
implements the session-D-Bus tray directly in pure Rust with `zbus` 5 (MIT,
already in the lockfile through gpui's Linux tree) — no `ksni`/C dependency
and no GPUI tray API. At startup `statusbar::start_runtime` probes the
session bus for `org.kde.StatusNotifierWatcher` on a background thread
(`limnium-tray`); when a bus and a host (KDE Plasma, XFCE panel, GNOME
AppIndicator extension, waybar, ...) are present the runtime is active,
`set_enabled` exports `/StatusNotifierItem` and `/MenuBar`, owns
`org.kde.StatusNotifierItem-<pid>-1`, and registers with the watcher.
The SNI item reports `Title`, `Status` (`Active`/`NeedsAttention`),
`IconName`, and `ToolTip`; its DBusMenu exposes the disabled status line,
**Open Limnium**, **Back Up Now**, **Pause/Resume**, a separator, and the
progress line (visible while backing up). `Activate` maps to Open; DBusMenu
`Event("clicked")` maps to the same `StatusAction` queue as the macOS
shim, drained by the existing 1 s poll loop; `update` pushes the shared
`StatusDisplay` and emits `PropertiesChanged` / `NewTitle` / `NewIcon` /
`NewToolTip` / `NewStatus` / `LayoutUpdated`. With no session bus or no
host the probe returns unavailable/failed, nothing panics, the Settings →
Alerts row explains the requirement, and the in-app status bar and CLI
`limnium schedule --pause` / `--resume` stay available.

**Windows tray (notification area)**: `limnium-app/src/win_tray.rs`
implements the same tray model natively for `cfg(windows)` with the
`windows` 0.58 crate (no GPUI tray API). At startup `probe_state` calls
`win_tray::start()`, which probes for the Explorer shell taskbar
(`Shell_TrayWnd`) and spawns a `limnium-win-tray` thread owning a hidden
top-level message window; `enable(true)` adds the icon via
`Shell_NotifyIconW(NIM_ADD)` (system icon by state, tooltip from
`StatusDisplay` bounded to `NOTIFYICONDATAW::szTip`) and every `update`
posts a refresh that calls `NIM_MODIFY`. Right-click opens a
`TrackPopupMenu` popup built from the shared `tray::menu_entries` (status
line, **Open Limnium**, **Back Up Now**, **Pause/Resume**, separator,
live progress line — hidden entries dropped, trailing separator trimmed);
left-click queues Open. Menu selections feed the same `StatusAction`
queue drained by the 1 s poll loop; `StatusAction::Open` restores and
foregrounds the main window via the GPUI window handle captured on first
render (`Window::activate_window`, since GPUI's `Platform::activate` is a
no-op on Windows). A `TaskbarCreated` broadcast re-adds the icon after
Explorer restarts. Without the Explorer shell the probe returns
`Failed`, the Settings → Alerts row explains the requirement, and the
in-app status bar and CLI pause/resume stay available; the pure
tooltip/icon/menu helpers are unit-tested on every platform and the
Win32 service lives behind one audited `#[allow(unsafe_code)]` module.

The pinned GPUI also has no notification API; notifications dispatch
through `limnium-app/src/notify.rs` to a platform backend: macOS uses the
same audited shim pattern as Sparkle —
`packaging/macos/notify/LimniumNotify.m` compiles to
`Contents/Frameworks/LimniumNotify.dylib`, loaded with `dlopen()` with
raw FFI isolated in one `#[allow(unsafe_code)]` module (dev builds
without the dylib degrade to in-app history and webhooks); Linux uses a
pure-Rust `zbus` thread calling `org.freedesktop.Notifications.Notify`
with a stable `replaces_id`, urgency hint, 10 s timeout, and no actions
(`linux_notify.rs`; unavailable without a session bus or notification
daemon); and Windows posts a WinRT toast (`toast_xml` `ToastGeneric`
template, AppUserModelID `com.limnium.Limnium`) and falls back to
`Shell_NotifyIconW` `NIF_INFO` balloons on the existing tray icon
(`NIIF_INFO`/`NIIF_WARNING`/`NIIF_ERROR` from `NotifyLevel`); both need
the Explorer shell, the balloon fallback also needs the tray enabled,
and they degrade gracefully otherwise.
All three share `NotifyLevel`, `AlertTracker`, the
`native_notifications` pref, and the Settings → Alerts status row;
tests cover pure helpers only and never post real OS notifications.
Other OSes degrade to the same shell and the CLI/daemon path is
cross-platform.

## 9. UX/UI polish pass

A visual-system and core-flow pass over the GPUI shell, staying inside
the principles above (one primary action, numbers that matter, staged
review, IPC-first, Trust law, cost honesty). All rendering is original
GPUI vector/style code — no third-party assets, branding, or copied
artwork; DaisyDisk and Gemini remain interaction references only.

### 9.1 Shared visual system

- **Tokens** (`limnium-app/src/theme.rs`): the type scale
  (`TEXT_MICRO` 10.5 … `TEXT_HERO` 42), the 4-pt spacing scale
  (`SPACE_1`…`SPACE_5`), and radii (`RADIUS_CONTROL` / `RADIUS_CARD` /
  `RADIUS_SHEET`) are named constants used by the redesigned screens.
  Numeric displays use `widgets::tabular(...)` (system UI font with
  `tnum`/`lnum` features) so counters do not jitter.
- **Components** (`limnium-app/src/widgets.rs`): `icon_badge`,
  `lake_motif` (asset-free ripple illustration), `empty_card` (centered
  empty state with icon, title, and one-line explanation),
  `notice` (tinted inline banner for offline/error/loading notices),
  `meter` (full-width proportion bar), `stacked_bar` (normalized
  multi-segment bar), `donut` (multi-segment ring chart),
  `tabular`, and an extended `Glyph` set (`Alert`, `File`, `Info`,
  `ChevronLeft`, `ChevronRight`).
- **Hit-testable charts** (`limnium-app/src/geometry.rs`): sunburst
  sector hit-testing (`sunburst_hit`, `sunburst_center_hit`,
  `sunburst_ring`) and timeline nearest-dot hit-testing
  (`nearest_timeline_index` / `widgets::timeline_hit`) are pure,
  deterministic functions shared by the painter and the pointer
  handlers so painted geometry and clickable regions cannot drift.
  Date helpers `fmt_timestamp`, `fmt_short_timestamp`, and
  `fmt_day_label` render deterministic UTC labels.

### 9.2 Screen-level changes

- **App shell**: sidebar nav gains group overlines (Protect / Review &
  insight / System), an active-item accent rail, shortcut hints
  (`⌘1…8` / `Ctrl+1…8`), and a vault card with status, local-vault label,
  and stored-bytes readout. The screen header keeps the title/subtitle
  pair and shows status + live/sample chips with status dots (never
  colour alone).
- **Overview**: the hero adds a reduction bar (stored vs deduplicated
  bytes) drawn from the logical→stored ratio, with tabular hero numbers;
  the schedule and health stat cards carry inline meters (next-snapshot
  progress, scrub coverage). A **Health checks** panel (scrub coverage,
  last audit, redundancy 3-2-1, restore drill verdict) and a **Recent
  alerts** panel (four newest alert-center entries, honest calm/offline
  empty state) sit alongside the existing restore-drill panel.
- **Timeline**: the fixed-width 820 px chart is replaced by a
  responsive full-width interactive canvas. Dots are sized by new data,
  hovered dots show a halo and a live readout in the header, clicking a
  dot selects it, and previous/next step buttons move the selection
  (keyboard/pointer parity). Axis labels show oldest/newest day and the
  dot count; the empty chart shows an empty state. The same canvas
  powers per-file revisions (bright = changed, muted = carried).
- **Storage explorer (Logical)**: the sunburst now partitions the
  *current* node, so drilling zooms the rings. Hovering a ring highlights
  the arc and shows the item's name and size in the centre hole; the
  ring list highlights the matching row with its share of the parent.
  Clicking a folder arc drills straight into it; clicking the centre hole
  (or the Up row) pops a level; a clickable breadcrumb trail shows the
  full path. A **Color by: Kind | Change** toggle swaps the kind palette
  for the change dimension (accent = new in this snapshot, faded grey =
  carried forward). Legends explain both modes. The Physical view's
  production bar uses the normalized `stacked_bar` and per-tile meters
  instead of a hard-coded pixel width.
- **Restore browser**: the snapshot picker chips show sequence and
  short timestamp; the table header has a select-all checkbox and a
  live "all selected" label; rows carry a folder/file icon badge, a
  proper checkbox, accent selection styling, and tabular sizes. The
  selection bar shows an instructional state with a visibly disabled
  Restore button when nothing is selected, and adds a "Clear selection"
  action. The destination panel renders the effective path in its own
  well, and inline destination errors use `notice`. Empty listings show
  an empty state.
- **Review queue**: a Gemini-style summary hero adds a donut ring of
  exact / similar / unique bytes with a legend, the auto-resolved hero
  figure, the staged "what will happen" list, a review-progress meter,
  and the decision-report action. Cluster cards show a shared-chunks
  meter, mark the variant the suggested policy would keep
  ("suggested keep"), and separate evidence into an EVIDENCE row;
  undecided clusters remain the only actionable ones. The live
  duplicates panel groups scan controls in a well, puts advanced filters
  behind a **Filters** toggle, styles each tier section (exact /
  near / perceptual) with its own tone and caption, moves reclaimable/
  trust badges into the cluster header, and uses radio-style keep
  selection. Empty scan state and scan errors use the shared empty/notice
  components.
- **Settings**: the flat stack of cards is grouped under titled sections
  (Vault & daemon, Backup & protection, Storage & cloud, Interface,
  Alerts & assistant, System) with hairlines and one-line descriptions;
  paired cards (vault/daemon, schedule/retention, appearance/language)
  sit side by side. The offline banner uses `notice`.
- **Empty / loading / error states**: shared `empty_card` and `notice`
  components replace bare hint lines across the Timeline search,
  explorer list, restore rows, duplicates panel, and AI streaming panel
  (streaming notice + partial text).

### 9.3 Tests

Pure helpers carry unit tests: `geometry::interaction_tests`
(sunburst hit-testing, centre hit, timeline nearest index, timestamp
labels), `widgets::tests` (timeline hit-test tolerance), and
`screens::tests::suggested_keep_follows_cluster_policy`. Existing WCAG
AA token tests remain green.
