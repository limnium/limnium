# Use cases

The use-case catalog from [#29](https://github.com/limnium/limnium/issues/29),
simple → complex, kept honest about what exists today and what is still
a roadmap issue. Every row links the enabling issues and the commands
that drive it; commands marked **planned** are not in the CLI yet.

| # | Use case | Enabled by | Try it / status |
|---|---|---|---|
| U1 | Single laptop, local-disk backups | [daemon #25](https://github.com/limnium/limnium/issues/25), [flat snapshot model #17](https://github.com/limnium/limnium/issues/17), [incremental engine #16](https://github.com/limnium/limnium/issues/16) | **Available.** `limnium init`; `limnium backup ~/Documents --tag first`; `limnium schedule --source ~/Documents --rpo 5m`; `limnium daemon install`; `limnium restore <seq> --to DIR` |
| U2 | Single laptop + cloud (B2 / R2 / Wasabi) | [tiered slab locator #2](https://github.com/limnium/limnium/issues/2), [cross-cloud object layer #20](https://github.com/limnium/limnium/issues/20), [provider guide & cost model #24](https://github.com/limnium/limnium/issues/24) | Local vault available now (U1). Cloud providers, storage classes and projected-cost output are **planned** (#2, #20, #24). |
| U3 | Household / multi-machine, cross-host dedup | [multi-host dedup registry #7](https://github.com/limnium/limnium/issues/7), [incremental engine #16](https://github.com/limnium/limnium/issues/16), [flat snapshot model #17](https://github.com/limnium/limnium/issues/17) | Single-host dedup available now (`limnium backup` into one vault from multiple sources); concurrent cross-host snapshots into one shared vault available via multi-host shared mode (`Vault::open_multi_host`, `limnium backup --multi-host`, `limniumd --multi-host`; see `docs/multi-host.md`). Shared vault serve/agent ([#30](https://github.com/limnium/limnium/issues/30)) is **planned** (#30). |
| U4 | 3-2-1 across two providers | [multi-provider redundancy #21](https://github.com/limnium/limnium/issues/21), [retention policy engine #18](https://github.com/limnium/limnium/issues/18), [tiered locator #2](https://github.com/limnium/limnium/issues/2) | Retention available now: `limnium retention --daily 30 --weekly 12 --monthly 24 --yearly 7`; `limnium prune --dry-run --daily 14 --weekly 8`; `limnium prune --keep-latest 30`. Multi-provider mirror/stripe+parity and object-lock are **planned** (#21). |
| U5 | Cold archive tiering (Glacier Deep) at ~$1/TB | [tiered slab locator #2](https://github.com/limnium/limnium/issues/2), [cost-aware scrub/verify #6](https://github.com/limnium/limnium/issues/6), [provider guide & cost model #24](https://github.com/limnium/limnium/issues/24) | Local vault + sampled/full `limnium verify` available now. Storage-class placement, hydration cache and `vault cost` projections are **planned** (#2, #24); cost honesty is a product law. |
| U6 | **Recovery forensics** — consolidate degraded / recovered sources (exact + near-dup + fragments), reconstruct paths and embedded-date timelines, merge to a clean tree | [consolidate #28](https://github.com/limnium/limnium/issues/28), [review UX #32](https://github.com/limnium/limnium/issues/32), [frame audits #58](https://github.com/limnium/limnium/issues/58) | **Available.** `limnium backup <source> --tag macA`; `limnium backup <recovered> --tag macB-recovered --recovered`; `limnium backup <icloud> --tag icloud-now`; `limnium consolidate analyze --min-containment 0.80`; `limnium consolidate reconstruct 2 --oracle 1`; `limnium consolidate merge --policy newest-wins --to ~/staging --reconstruct 2 --oracle 1`. See [recovery-forensics.md](recovery-forensics.md). |
| U7 | Bare-metal restore / machine migration | [universal metadata fidelity #23](https://github.com/limnium/limnium/issues/23), [point-in-time restore UX + delta restore `sync` #19](https://github.com/limnium/limnium/issues/19) | Whole-snapshot and per-path restores available now: `limnium restore <seq> --to DIR`, `limnium restore <seq> --path sub/tree --to DIR` (mtime + mode restored). `limnium sync` delta restore is **planned** (#19). |
| U8 | Ransomware recovery | [object-lock immutability #21](https://github.com/limnium/limnium/issues/21), [client-side encryption #5](https://github.com/limnium/limnium/issues/5), [parity repair #65](https://github.com/limnium/limnium/issues/65), [crafted/scrub verify #6](https://github.com/limnium/limnium/issues/6), [#22](https://github.com/limnium/limnium/issues/22) | Integrity tooling available now: `limnium verify`, `limnium verify --frames --sample 64`, `limnium parity create`, `limnium repair`; immutable snapshots never overwrite history. Encryption defaults and object-lock immutability are **planned** (#5, #21). |
| U9 | Cross-platform (macOS ⇄ Windows ⇄ Linux) | [universal metadata fidelity #23](https://github.com/limnium/limnium/issues/23), [Windows IPC/service #55](https://github.com/limnium/limnium/issues/55) | **Available.** The CLI/daemon build and test on macOS, Linux and Windows (`limnium restore` restores mtimes on all three); the GPUI desktop app is macOS-first ([#26](https://github.com/limnium/limnium/issues/26)). |
| U10 | Servers / VMs / databases — the case Time Machine tells users to exclude | [incremental engine #16](https://github.com/limnium/limnium/issues/16), [CDC sub-file dedup #10](https://github.com/limnium/limnium/issues/10), [extract/restore throughput #9](https://github.com/limnium/limnium/issues/9) | **Available.** `limnium backup /var/lib/vm --chunk-kb 64` (content-defined chunking: a 20 GB VM with 1 MB changed costs megabytes); unchanged trees read zero content bytes. |

| U11 | Own your cloud photos — repair a Google Takeout export | [takeout repair #326](https://github.com/limnium/limnium/issues/326) | **Available.** `limnium import takeout --source ~/takeout --to ~/Pictures/GoogleTakeoutClean`; then `limnium backup ~/Pictures/GoogleTakeoutClean --tag takeout`. See [takeout.md](takeout.md). |

| U12 | Verified archival handoff — BagIt 1.0 / RO-Crate packages | [preservation packages #327](https://github.com/limnium/limnium/issues/327) | **Available.** `limnium export bagit --snapshot 1 --to ./bag --rocrate`; `limnium export bagit-verify --dir ./bag`. See [preservation.md](preservation.md). |

| U13 | Evidence case files — signed chain-of-custody reports and selective proofs | [custody workflow #328](https://github.com/limnium/limnium/issues/328) | **Available.** `limnium custody seal 1 --hold --out case.json --sign --signing-key key.pem`; `limnium custody verify case.json`; `limnium custody proof 1 docs/file --case-report case.json --out proof.json`. See [custody.md](custody.md). |

| U14 | Digital legacy / emergency access — threshold recovery kit | [legacy kit #329](https://github.com/limnium/limnium/issues/329) | **Available.** `limnium legacy create --out ~/legacy-kit --threshold 2 --shares 3 --identity alice.id`; `limnium legacy verify --dir ~/legacy-kit`. See [legacy.md](legacy.md). |

| U15 | Camera cards and removable media — verified ingest before reuse | [verified ingest #331](https://github.com/limnium/limnium/issues/331) | **Available.** `limnium ingest --source /Volumes/CARD --to ~/Pictures/Library --date 2027-01-02 --near-duplicates --json`; add an explicit `--vault` (or `--snapshot`) to snapshot the library into the vault after the verified copy. Never modifies the source or ejects media. See [ingest.md](ingest.md). |

| U16 | Portable vault-on-stick kit — restore on any machine | [portable kit #332](https://github.com/limnium/limnium/issues/332) | **Available.** `limnium --vault ~/.limnium/vault portable create --out /Volumes/STICK` (or `--airgap-ref <EXPORT_SET>` and repeatable `--platform LABEL=DIR`); `limnium portable verify --dir /Volumes/STICK`. Includes restore scripts, static `index.html`, `SHA256SUMS`, and loopback-only read-only server launchers; no keys or secrets. See [portable.md](portable.md). |

| U17 | Fresh-machine migration without cruft — reviewable restore plan, secret checklist, verifiable target | [migration planner #342](https://github.com/limnium/limnium/issues/342) | **Available.** `limnium --vault ~/.limnium/vault migrate plan --snapshot 1 --out plan.json --json`; `limnium migrate verify --plan plan.json --target /Users/<new> --hash-sample 16 --json`. Separates restore data, secret files, cache/library exclusions, native app-managed data and checklists. See [fresh-machine-migration.md](fresh-machine-migration.md). |

## U6 — the flagship: two-Mac recovery forensics

The full scenario is in [#28](https://github.com/limnium/limnium/issues/28):
Machine A (older), Machine B recovered to a flat dump (recovery names,
untrusted mtimes, fragments and variants), and today's iCloud copy are
imported as **provenance-tagged snapshots into one dedup domain** — the
sources are never modified.

```sh
limnium init ~/lake
limnium --vault ~/lake backup ~/macA --tag macA
limnium --vault ~/lake backup /recovered --tag macB-recovered --recovered
limnium --vault ~/lake backup ~/iCloud --tag icloud-now

# 0. Preflight large sources (read-only): sizes, iCloud placeholders/
#    dataless files, special files, memory risk and safe top-level batches.
#    Backup refuses sources whose worst-case memory exceeds the host-safe
#    budget (override deliberately with --memory-budget); if a backup is
#    interrupted, `limnium --vault ~/lake gc --orphans --execute` removes
#    unregistered slabs/temp files left behind.
limnium --vault ~/lake backup /recovered --plan --json

# 1. Analyze (pure read): exact duplicates collapse by content hash;
#    near-duplicates cluster by drop overlap OR fragment containment
#    (prefix/suffix/slice relations, --min-containment default 0.80).
limnium --vault ~/lake consolidate analyze --json

# 2. Reconstruct: recovered files regain original paths from oracle
#    snapshots (known / inferred / untrusted provenance), with bounded
#    embedded-date timelines (PDF/Office/EXIF/MP4, --no-embedded-dates
#    to disable). --recovered marks untrusted names/mtimes.
limnium --vault ~/lake consolidate reconstruct 2 --oracle 1 --json

# 3. Merge: clean staging tree + .limnium-merge-report.json; recovered
#    winners use reconstructed paths (_unmatched/ for orphans), losers
#    stay restorable in the vault (the vault is the undo). Refuses a
#    non-empty destination unless --force; never deletes unrelated files.
limnium --vault ~/lake consolidate merge --policy newest-wins \
  --to ~/staging --reconstruct 2 --oracle 1
```

Nothing is deleted without a decision report; exact duplicates resolve
automatically, similar files go to review ([#32](https://github.com/limnium/limnium/issues/32)).
Trusted snapshots always outrank `--recovered` snapshots on timestamp
comparisons, and `--recovered` provenance survives cross-vault `copy`.
The deterministic two-Mac acceptance corpus lives in
`limnium-core/tests/consolidate_acceptance.rs`; recovery-forensics
coverage lives in `limnium-core/tests/recovery_forensics.rs` and
`limnium-cli/tests/recovery_forensics_cli.rs`. Full workflow, timeline
evidence rules, and limits: [recovery-forensics.md](recovery-forensics.md).

## Where to go next

- [README](../README.md) — quickstart and repository topology.
- [Exceeding iCloud](icloud.md) — iPhone/iPad backup import, Photos
  library backup/export, and continuous encrypted sync (#94).
- [App UX specification](design/app-ux.md) — how the desktop client
  drives the same CLI/daemon operations.
- [Issue tree](https://github.com/limnium/limnium/issues) — roadmap
  from #1; issues carry their own design and acceptance criteria.
