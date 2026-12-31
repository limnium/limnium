# Case study and testimonial template (illustrative scenarios)

> **Status: TEMPLATE — illustrative scenarios only.** The scenarios below
> are **NOT real customers** and must never be published as customer
> stories. They describe representative audiences so that design
> partners and maintainers can validate workflows and draft sanitized
> case studies once a real participant gives explicit written consent to
> the exact published text. No customer name, quote, metric, or logo is
> real until the signed consent is on file (owner-gated).

## Case study template

### Title
`<Audience>: <outcome in one sentence>` — only after a real partner
approves the wording.

### Metadata (complete from verified facts)

| Field | Value |
|---|---|
| Partner / anonymized label | *(name, or "An anonymized <audience> team", with consent level)* |
| Audience | personal / creators · developers / homelab · SMB / IT · regulated / sovereign · archives |
| Environment | *(OSes, storage tier, providers, vault size order of magnitude)* |
| Setup period | *(dates)* |
| Consent level | named / anonymized / internal-only |
| Approved by | *(partner contact + date; owner sign-off; keep off-repo if personal data)* |

### Problem
What the team was doing before (e.g. Time Machine + manual drives,
restic scripts, cloud sync without versioning), and what was painful.
State only what the partner confirmed.

### Solution
How Limnium was deployed: vault init/encryption/profile, sources,
schedule/policy, retention/WORM, verification/drills, providers/
residency, and any CLI/daemon/app usage. Link to the docs pages used.

### Results (measured, not estimated)
Only numbers the partner actually measured or that come from committed
runs. If no measurement exists, say what was observed qualitatively and
label it as such. Example fields: backup window change, restore time
for a real file, storage saved (dedup + compression), verification
coverage, drills passed, residency/egress policy applied.

### Honest limitations noticed
What did not fit, what workarounds were used, and open gaps from the
threat model. This section is mandatory; a case study without it is not
published.

### Quote / testimonial format
- Quote must be written or explicitly approved by the named person
  (or approved as "anonymized <role> at <audience>") and kept verbatim.
- Include attribution line and consent date.
- Never paraphrase a quote into a stronger claim than approved.

## Illustrative reference scenarios (NOT customers)

Use these to test workflows and to draft sanitized outlines. They are
explicitly hypothetical and must be labeled "illustrative scenario" if
shown anywhere.

### 1. Personal / creators — "The family photo archive"
- **Illustrative setup:** one laptop + external SSD + optional object
  storage; 2 TB photos/video; Time Machine + iCloud previously.
- **Workflow to exercise:** `limnium init --recipient ...`, continuous
  photo backup, retention (GFS), `limnium verify`, `limnium drill`,
  offsite provider or air-gap export.
- **Useful feedback:** restore a single photo from a previous version,
  dedup of edited exports, recovery after drive loss, UI friction.
- **Honest limits:** no cloud account required; keys must be backed up
  offline; remote copies need their own encryption consideration.

### 2. Developers / homelab — "The home lab and build cache"
- **Illustrative setup:** Linux/macOS servers, NAS/WebDAV/S3-compatible
  storage, Docker volumes, Git-LFS/build artifacts.
- **Workflow to exercise:** CLI/daemon automation, remote
  `limnium serve` + `limnium agent`, container/volume backups
  (`limnium docker` / `device`), policy schedules, hooks, shell
  completion, `--json` automation.
- **Useful feedback:** daemon IPC ergonomics, provider failover,
  incremental transfer, partial restore, concurrent snapshot behavior.
- **Honest limits:** daemon IPC trust is the OS user; provider
  credentials are references only; remote reads need connectivity.

### 3. SMB / IT — "The shared studio drive"
- **Illustrative setup:** mixed macOS/Windows, 10–50 users, NAS +
  object storage, backup windows, alerting to chat webhooks.
- **Workflow to exercise:** shared folder snapshots, retention/holds,
  scoped `serve` tokens, alert center/webhooks, `limnium compliance
  report`, restore drills, access review evidence.
- **Useful feedback:** multi-host setup, alert noise, hold workflows,
  report readability, restore without admin access.
- **Honest limits:** no built-in SSO/RBAC/MFA (explicit gap); TLS must
  be enabled or terminated in a proxy; dual-control approval is
  organizational.

### 4. Regulated / sovereign — "The EU in-region archive"
- **Illustrative setup:** EU-only object storage or air-gapped media,
  legal holds, WORM/Object Lock, audit evidence for ISO 27001/SOC 2 /
  NIS2 / DORA / GDPR.
- **Workflow to exercise:** `limnium residency apply` (allowed regions,
  air-gap, egress ledger), WORM locks + holds, signed `compliance
  report` and `compliance pack --framework ...`, `verify-erasure`,
  `dsr search|export|delete`, anchor/witness, recovery media.
- **Useful feedback:** residency report and ledger clarity, pack gaps
  and attestations, DSR decision reports, audit readiness pack, anchor
  offsite verification.
- **Honest limits:** no certifications or completed audit; residency
  enforces operator-declared provider regions; DSR deletion requires
  per-drop-key vaults and local key envelopes only.

### 5. Archives / long-term — "The decades vault"
- **Illustrative setup:** tens of TB, cold/archive tier, parity repair,
  format longevity concerns, rare restores.
- **Workflow to exercise:** archive profile, tier transitions,
  redundancy/parity + `limnium repair`, scheduled `verify`/`scrub`,
  periodic `drill`, format fixtures (`scripts/format-fixture.sh`),
  air-gap export to media.
- **Useful feedback:** long restore/verify times, repair behavior,
  format/version compatibility, storage cost, media rotation.
- **Honest limits:** provider durability is shared responsibility; local
  vault is mutable without WORM; metadata may remain plaintext unless
  sealed.

## Publication checklist

- [ ] Real partner (not illustrative) and signed consent on file.
- [ ] Every metric verified; unmeasured claims labeled qualitative.
- [ ] "Honest limitations" section included.
- [ ] Exact text approved by the partner; owner approved external post.
- [ ] No fabricated logos, quotes, names, or benchmark numbers.
