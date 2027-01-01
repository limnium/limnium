# Industry analyst briefing kit

A briefing pack for Gartner / IDC / Forrester / GigaOm-style analyst
conversations. Everything here is sourced from the public repository;
no analyst ranking, vendor placement, or customer exists or is claimed.
Briefings themselves are owner-gated external engagements.

## 60-second company summary

Limnium ("the place of the lake") is an open-source, pre-1.0 backup and
multi-tier access system for macOS, Windows, and Linux. It combines
content-defined sub-file deduplication, Merkle-verified integrity with
Reed-Solomon parity repair, client-side encryption (classical and opt-in
post-quantum), multi-tier storage from local NVMe to S3-compatible and
cloud object storage, and random-access restore from any snapshot. The
product is Apache-2.0 licensed (`limnium/limnium`); the storage engine
(`limnifs/limnifs`) is a separate pinned crate dependency.

## Evidence links (use these, not marketing claims)

| Topic | Public evidence |
|---|---|
| Threat model, assets, attackers, residual risks | `docs/security/threat-model.md` |
| Security whitepaper (cryptography, format, limitations) | `docs/trust/whitepaper.md` / `.html` |
| Audit readiness pack + status (audit **not yet performed**) | `docs/security/audit-readiness.md` |
| Supply chain: SBOM, provenance, reproducible builds, SLSA target status | `docs/security/supply-chain.md` |
| Vulnerability disclosure policy and advisory process | `SECURITY.md`, `docs/security/vulnerability-disclosure.md` |
| Compliance mappings + evidence packs (ISO 27001, SOC 2, NIS2, DORA, GDPR, EU AI Act) | `docs/compliance.md` |
| Reproducible benchmark scorecard and committed JSON | `bench/SCORECARD.md`, `bench/scorecard.json`, `bench/results/` |
| Architecture / operations docs | `README.md`, `docs/` (policy, providers, replication, air-gap, verifiable storage, recovery) |
| Roadmap and issue tree | GitHub issues in `limnium/limnium` |
| Trust and transparency kit index | `docs/trust/README.md` |

## Capability matrix (honest, source-backed)

Compared with open-source incumbents (restic, borg, kopia, rsync/tar,
Time Machine, Arq, Duplicacy). "—" means out of scope or not claimed;
"verify" means confirm from the linked docs rather than assuming.

| Capability | Limnium | restic | borg | kopia | Notes / evidence |
|---|---|---|---|---|---|
| Content-defined sub-file dedup | Yes | Yes | Yes | Yes | Flat content-addressed slab namespace; engine `limnifs` |
| Random-access single-file restore | Yes (no full-snapshot restore) | Yes | Partial (FUSE) | Yes | `docs/universal-restore.md` |
| Client-side encryption | Yes (opt-in vault key; XChaCha20-Poly1305) | Yes | Yes | Yes | Unencrypted default unless `--recipient` |
| Post-quantum envelope + ML-DSA manifest profiles | Yes (opt-in) | — | — | — | X25519+ML-KEM-768 envelopes; ML-DSA-65 manifests |
| Hardware key custody | Yes (Secure Enclave / CNG TPM / TPM 2.0) | — | — | — | `limnium keys bind` (#204) |
| Merkle-verified integrity + parity repair | Yes (BLAKE3, Reed-Solomon `.ec`) | Yes (verify) | Yes (verify) | Yes (verify) | `limnium repair`, `verify --deep` |
| Proof of retrievability / selective disclosure | Yes | — | — | — | `limnium por`, `limnium prove` |
| Rollback detection (signed catalog anchor + witness) | Yes | — | — | — | `limnium anchor`, `limnium-witness` |
| WORM / Object Lock + legal holds | Yes | Partial (object lock) | — | Partial | S3/GCS/Azure locks + local audit chain |
| Cryptographic erasure + DSR | Yes (per-drop-key vaults) | — | — | — | `limnium erase`, `limnium dsr` |
| Data residency policy + egress ledger | Yes | — | — | — | `limnium residency` |
| Signed compliance evidence packs | Yes (self-assessment) | — | — | — | `limnium compliance pack --framework ...` |
| Tiered storage / archive profiles | Yes | Partial (rclone backends) | — | Yes (storage classes) | `balanced` vs `archive` profiles |
| Native desktop app | Yes (GPUI, macOS/Windows/Linux) | CLI/GUI wrappers | CLI | CLI/GUI | `limnium-app` |
| Air-gapped default | Yes | Yes | Yes | Partial | Network is opt-in per feature |
| No telemetry | Yes | Yes | Yes | verify | Limnium has no telemetry; optional alert webhooks/metrics opt-in |
| Independent security audit | **Not yet performed** | verify upstream | verify upstream | verify upstream | Readiness pack committed; owner-gated engagement |
| Certifications (SOC 2 / ISO 27001) | **None claimed** | n/a | n/a | n/a | Self-assessment evidence mappings only |

## Differentiation narrative

1. **Restore economics:** flat snapshots with content-addressed slabs
   make restoring one file from a 10 TB snapshot a ranged read rather
   than a tree walk through layers.
2. **Verifiable storage:** signed manifests, signed catalog anchors,
   PoR spot checks, verify coverage, and restore drills create audit
   evidence that third parties can verify offline.
3. **Sovereignty and compliance evidence:** residency policy with a
   hash-chained egress ledger, DSR/eDiscovery workflow, and signed
   framework-mapped compliance packs with explicit gaps.
4. **Recovery-first design:** deterministic drills, recovery media kits,
   threshold recovery shares, hardware custody, and opt-in post-quantum
   protections.
5. **Honest open-source posture:** reproducible builds, SBOM/provenance,
   committed benchmarks with skipped tools disclosed, and a public list
   of limitations.

## Roadmap / vision narrative

The public issue tree in `limnium/limnium` is the roadmap (#1 umbrella
plus the 2027 issue series: assurance, compliance, trust, resilience,
sources, governance, crypto agility, enterprise platform). Priorities
for 1.0: independent security audit completion, signed release tags and
platform signing, SSO/RBAC hooks, and broader real-world validation.
Never state a delivery date or feature as shipped unless it is merged
and documented.

## Briefing logistics (owner-gated)

- Analyst selection, outreach messages, and scheduling are owner-gated
  external actions; prepare drafts and evidence links only.
- Do not share confidential roadmap, customer, or audit information
  before publication; point to public repository artifacts.
- Capture questions and requests as issues or notes for follow-up.

## Questions to anticipate

- **"Has Limnium been audited?"** No — the readiness pack, scope, and
  report template are public; publication happens only after a real
  report exists.
- **"What is your benchmark methodology?"** `docs/trust/benchmark-methodology.md`;
  committed results in `bench/results/`; verdicts only within same-run
  comparisons.
- **"How do you handle GDPR erasure in immutable backups?"**
  Cryptographic erasure of per-drop key envelopes with DSR decision
  reports and ledger; requires per-drop-key vaults, remote copies are
  explicitly out of scope.
- **"What certifications do you hold?"** None; self-assessment mappings
  and evidence packs with explicit gaps are available.
