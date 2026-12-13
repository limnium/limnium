# UX references: DaisyDisk and Gemini 2, reverse-engineered

First-hand analysis of the two macOS apps whose interaction models map onto
Limnium's hardest screens. Sources: the installed apps themselves (DaisyDisk
4.34.2, Gemini 2.10.2 — bundle resources, `Localizable.strings`, nib
inventory, shipped help book) and the vendors' public documentation
(DaisyDisk user guide v4, MacPaw Gemini product pages). No binaries were
decompiled; nothing is copied — these are interaction patterns, which are
ideas, implemented fresh in GPUI.

Mapping to the roadmap: DaisyDisk is the reference for the **storage
explorer** (#26 screen 3); Gemini 2 is the reference for the **review
queue** (#28 step 3) and the **Overview** numbers. Both are references for
"paid-tool polish": one primary action per screen, numbers that matter,
staged destructive actions.

---

## 1. DaisyDisk 4.x — the sunburst storage explorer

### Anatomy (three layers)

1. **Source page** (disk list). A centered card listing scan sources —
   disks, folders, cloud accounts — each with name, a colored capacity
   bar, used-size, and one `Scan ›` action. Drag-and-drop target ("drop
   the disk here to scan it"), `Scan Folder…`, `Scan Cloud`,
   `Show Folder…`. Per-source context actions: Rescan, Quick/Full Rescan
   as Administrator, Star, Forget Scan Result, Eject, Show in Finder,
   Export Scan Result to CSV…, View Log, First Aid/Verify (hands off to
   Disk Utility). Permission gates are in-line and actionable ("To unlock
   scanning, please drag and drop … — a one-time action", Full Disk
   Access explainer with a button that opens System Settings).
2. **Sunburst report**. Concentric rings = hierarchy depth (innermost =
   children of the scanned root); angular width ∝ bytes; segments sorted
   by size; **grey = files, color = folders**; segments too thin to draw
   are consolidated into one semi-transparent **"smaller objects"** petal
   that expands on click. Hover shows the item in a **sidebar list**;
   click drills in; **click the center hole to go up**. Special space is
   first-class in the legend and the sidebar: *free + purgeable*, *hidden
   space* (containing *purgeable*, *other volumes*, *still hidden*),
   *restricted* (purple), *snapshots* — each with an in-place explainer
   ("This space is taken by system caches", "No action is required, the
   system will automatically purge this space as necessary", "'X' is
   required by macOS and should not be removed").
3. **The Collector** — the pattern worth stealing whole. A docked tray at
   the bottom of the report. You **tear off petals** (drag, context menu
   `Move "X" to Collector`, or `⌘⌫` while pointing) into it. Nothing is
   deleted until you press Delete. The Collector expands for review
   (works like the sidebar: preview, drag items back out, `×` to remove).
   The Collector **refuses** what must not be deleted (system folders,
   consolidated groups, read-only volumes) with a reason. Delete shows a
   **5-second cancel countdown**. Deletion is permanent (not Trash) —
   because the goal is actually recovering space — and the app is honest
   about it ("If you quit now, DaisyDisk will forget all the files you
   have collected for deletion"). After deletion: celebration
   ("Congrats! You've just freed up 84.2 GB") plus share/rate prompts.

### Interaction inventory

| Interaction | Behavior |
|---|---|
| Hover segment | Item + size in the sidebar; category legend highlights |
| Click segment | Drill down (animated zoom into that arc) |
| Click center | Navigate to parent |
| Drag segment out | Into Collector (stage for deletion) |
| `⌘⌫` over item | Move to Collector |
| Click "smaller objects" | Expand consolidated group into a full list |
| Spacebar | Quick Look preview |
| Scan in progress | Progress + cancel; per-source status text ("scanning…", "empty", "full", "overflow", "waiting for …") |

### What Limnium adopts

- Sunburst for the **logical** view of a snapshot's tree (rings = depth,
  width = bytes, hover-sidebar, click-drill, center-up).
- **"smaller objects"** consolidation — a vault with a million files is
  unreadable without it; expand-on-demand keeps O(visible) rendering.
- In-place **explainers for every special class** — ours: *deduplicated
  (shared with N other files)*, *carried forward*, *parity overhead*,
  *cold tier*, *encrypted*, *sparse*.
- The **Collector's staged-commit shape** for anything that changes the
  world: stage → review the exact set → commit → celebrate with the
  reclaimed/protected number.
- Source page shape for **vaults & sources** (the list you scan/import
  from), with permission/connection states handled inline, not in modal
  hell.

### What Limnium changes

- **No permanent deletion.** DaisyDisk deletes forever to reclaim space;
  Limnium's vault is append-only and every destructive-looking action is
  a vault operation with an undo (restore / un-reference / pre-apply
  snapshot). The 5-second cancel countdown is replaced by a review
  screen + decision report; the "quit now loses your collected files"
  warning becomes "your review queue is saved to the vault".
- The Collector's "reject system folders" guard becomes the **Trust-law
  guard**: exact duplicates auto-resolve; anything *similar* cannot be
  resolved without explicit review; the last copy of anything is
  un-selectable for removal (Gemini has the same guard — see below).
- DaisyDisk's grey-files/color-folders rule stays, but Limnium adds a
  **change dimension** the disk analyzer doesn't have: in an incremental
  snapshot, color also encodes *new in this snapshot* vs *carried
  forward* — the answer to "what did this backup actually cost me?"

---

## 2. Gemini 2 — the duplicate review queue

### Anatomy (the funnel)

1. **Start screen → Ready to scan.** Radical reduction: add locations
   (home folder preselected, `+` for more), then **one green button** —
   "Scan for Duplicates". The trial/unlock affordance is demoted to the
   window corner.
2. **Summary** (brief results). Dark, near-empty window. Left: a **ring
   chart** of categories (hover = amount per category, click = detail,
   click center = all). Right: "Scan Completed", the hero number
   ("**40.73 GB** Automatically selected"), then "**What will be
   removed:**" as a three-line breakdown (Duplicated folders 22.47 GB /
   Duplicated movies 9.88 GB / Copied photos 4.33 GB). Two actions:
   **Review Results** (secondary) and **Smart Cleanup** (primary).
3. **Detailed results** (the review workbench). Three columns:
   - **Left sidebar** — categories under two hard sections: **Exact
     Duplicates** and **Similar Files** (separate taxonomies, separate
     trust levels), with per-category totals; a persistent **Selected**
     total at the bottom.
   - **Middle** — the duplicate groups. Grid or list view; per-group
     selection-filter dropdown: *Automatically / Newest / Oldest / Any /
     Deselect All*; per-file rows with checkbox, and **difference icons**
     — small counters that show *which parameter differs* (play count,
     last played, modified date, album, artist, rating, app version,
     image size, extension, size on disk, bit rate, path).
   - **Right** — preview of the highlighted file with full metadata
     (size, modified, full path, camera, lens, ISO…).
   - Bottom bar: totals ("60.43 GB in 3045 files found in total") and
     the commit action ("46.68 GB Selected → Remove").
4. **Removal, three ways** (a preference, not a dialog): Move to Trash
   (default — restorable), Move to folder, Remove permanently. External
   disks without a Trash warn that removal can only be permanent.
   Removal runs with progress and **Stop**.
5. **Recovery.** The completion screen offers **Review Trashed / Review
   Moved → Put Back** (per item) and **Put All Back**. Honest note:
   auto-restore works only within the session; later restores go through
   Finder's Trash Put Back.
6. **Duplicates Monitor** — a menu-bar/status-item watcher that alerts
   when new duplicates appear in folders you previously cleaned.
7. **Preferences**: General (scan options), Ignore List (files, folders,
   extension groups — addable from results via context menu), **Smart
   Selection** (learned rules + Always/Never tabs), Removal (the three
   ways + "remove empty folders" + "replace with hard links"), Updates,
   Monitor.

### The safety model (this is the Trust law, already proven)

- **Exact duplicates vs similars are different tiers.** Smart Cleanup
  touches *only 100% safe duplicates by default*; similars are never
  auto-selected until the user teaches the rules.
- **Originals are always kept untouched.**
- **The last copy is un-selectable** without an explicit confirmation
  ("Are you sure you want to select the last copy of 'X' for
  removal?").
- **Learning is suggested, never silent**: the app proposes a rule after
  observing your choices; you accept it into Smart Selection.

### What Limnium adopts

- The **funnel**: entry (one CTA) → summary (hero number + what-will-
  change breakdown + Review/primary-Cleanup pair) → workbench (sidebar
  taxonomy / groups / preview) → staged apply → recovery screen.
- **Exact vs similar as hard sections** with different default trust
  (auto-resolve exact; review similar) — this *is* the Trust law, and
  Gemini proves users understand it.
- **Per-group policy filters** (newest-wins / largest-wins / keep-all /
  review) mapped from Gemini's Newest/Oldest/Automatically.
- **Difference evidence icons** — ours are drop-level: *shared chunks %,
  size delta, embedded-date delta, oracle path match, provenance tag*.
- **Preview with full provenance metadata**, honest about known vs
  inferred (#28's synthetic timelines).
- **Put Back as the default end-state of every apply** (#28: pre-apply
  snapshot of live folders; the vault is the undo).
- **Duplicates Monitor** → the daemon's watch mode (#16 event journal)
  surfaced as a menu-bar item.

### What Limnium changes

- Gemini's "learning" suggests rules from your history; Limnium's
  suggestions are **deterministic policy proposals** (newest-wins within
  a cluster by embedded date, etc.) with the reasoning shown — no
  opaque model.
- Gemini removes duplicates from the live disk; Limnium **never removes
  from sources**. Consolidate merges into a staging tree; sources stay
  immutable; the apply step syncs to the live folder with a pre-apply
  snapshot. The "Remove" button becomes "Sync staging → folder".
- No gamification (ranks/achievements) — trust product, not engagement
  product.

---

## 3. Pattern → Limnium screen map

| Reference pattern | Limnium screen | Adaptation |
|---|---|---|
| DaisyDisk source page | Overview / vault & sources list | vaults as first-class sources; connection/permission states inline |
| DaisyDisk sunburst | Storage explorer — logical mode | + new-vs-carried-forward change coloring |
| DaisyDisk "smaller objects" | Explorer, Restore browser | consolidation node with expand |
| DaisyDisk explainers | Explorer special classes | dedup/carry-forward/parity/cold/encrypted |
| DaisyDisk Collector | Every staged action (merge, prune, restore bulk) | stage → decision report → apply → undo via vault |
| Gemini one-CTA entry | Backup now / first-run | "Protect this Mac" single action |
| Gemini Summary ring | Overview + consolidate summary | hero number = logical→stored reduction (#26) |
| Gemini Exact/Similars split | Review queue sections | Trust law made visual |
| Gemini selection filters | Cluster policy suggestions | deterministic, reason shown |
| Gemini difference icons | Cluster evidence chips | drop-level evidence |
| Gemini Trash-default removal | Apply = sync staging with pre-apply snapshot | undo is a restore, always |
| Gemini Review Trashed/Put Back | Decision report + undo screen | vault-backed undo |
| Gemini Duplicates Monitor | Menu bar extra | daemon status + quick actions |
