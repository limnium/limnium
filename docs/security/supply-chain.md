# Supply chain: SBOM, provenance, reproducible builds, and model provenance

This document describes Limnium's supply-chain controls as implemented
in the repository. It is deliberately explicit about what is enforced
by CI, what is a target, and what remains owner-gated. Related:
[threat-model §7 and §11](threat-model.md#7-supply-chain-sbom-and-release-integrity),
[release documentation](../release.md), and
[audit readiness](audit-readiness.md).

## 1. Source and dependency inputs

- **Lockfile:** `Cargo.lock` is committed and every release build uses
  `--locked`. The engine crates (`limnifs-core`, `limnifs-write`,
  `limnifs-format`) are consumed from crates.io at the exact versions
  pinned in `Cargo.toml`; the engine source is never modified here.
- **Toolchain:** `rust-toolchain.toml` pins the workspace channel; the
  release and reproducibility workflows pin the exact Rust toolchain
  (`1.100.1`) used for release packaging. The workspace MSRV is 1.85
  and is enforced on every PR by `.github/workflows/cli.yml`.
- **Pure Rust product graph:** the CLI/daemon dependency graph is pure
  Rust with no C build dependencies (`unsafe_code = "deny"` at the
  workspace level; the few platform FFI blocks carry audited targeted
  allowances). The desktop app's macOS packaging includes first-party
  Objective-C shims compiled at package time (listed in
  `docs/release.md`).
- **License boundary:** `cargo-deny` (`deny.toml`) denies GPL/AGPL/LGPL
  and unknown sources/registries. The allow-list is permissive
  (MIT/Apache-2.0/BSD/ISC/Unicode/CC0 plus a small documented exception
  set for the pinned GPUI tree, Symphonia MPL-2.0, and webpki-roots).
- **CI gates:** `fmt`, clippy pedantic `-D warnings`
  (`--all-targets --all-features`), tests on macOS/Linux/Windows, MSRV
  1.85, `cargo-deny`, nightly fuzzing, soak and fault-matrix jobs.

## 2. SBOM

Two generators are used, both producing CycloneDX JSON:

| Context | Generator | Notes |
|---|---|---|
| Release workflow (`.github/workflows/release.yml`) | `syft dir:. -o cyclonedx-json` at pinned version `v1.58.0` | Covers workspace crates, binaries, and the full resolved dependency graph; attached to the GitHub release, checksummed in `SHA256SUMS`, and covered by build-provenance attestations. |
| PR / release dry-run and local verification | `scripts/sbom.py` | Deterministic CycloneDX 1.5 JSON built from `cargo metadata --locked` (stdlib Python, no network, no external tool). Used by `.github/workflows/assurance.yml` and `release-dry-run.yml`. |

Both outputs are validated by `scripts/validate-sbom.py`, which checks
the CycloneDX envelope (`bomFormat`, `specVersion`, `version`),
component identity (`type`, `name`, `version`, unique `bom-ref`/`purl`),
license shape, and dependency-graph reference integrity. The validator
ships with `--self-test` (positive and negative fixtures) and runs in
CI. A tampered or incomplete SBOM fails the assurance job.

Verify a downloaded release SBOM locally:

```sh
python3 scripts/validate-sbom.py sbom.cyclonedx.json
# Check the published checksum:
shasum -a 256 -c SHA256SUMS
# Check the build-provenance attestation:
gh attestation verify sbom.cyclonedx.json --repo limnium/limnium
```

The SBOM is generated for the checked-out tagged tree and is itself
listed in the release provenance attestation, so consumers can tie the
binary, checksums, and SBOM to the same workflow run.

## 3. Build provenance and SLSA target

**Target:** SLSA v1.0 Build Level 3 for release artifacts — pinned and
reproducible inputs, hosted build environment, non-falsifiable
provenance, and provenance verified by consumers.

**Current status (honest):** the release pipeline implements the
mechanical controls below; it has not been formally assessed or
certified against SLSA, and no SLSA level is claimed.

Implemented controls:

- GitHub-hosted runners build from a clean tagged checkout of this
  repository; the release workflow only accepts an existing tag (the
  owner creates tags; the workflow never creates or pushes tags).
- Every artifact is attested with Sigstore keyless build provenance via
  `actions/attest-build-provenance` (pinned commit SHA): macOS DMG,
  `SHA256SUMS`, `sbom.cyclonedx.json`, Homebrew templates, Linux
  tarball/AppImage/deb/rpm + `SHA256SUMS-linux`, and Windows
  zip/MSI + `SHA256SUMS-windows`. Consumers verify with
  `gh attestation verify <asset> --repo limnium/limnium`.
- All GitHub Actions are pinned to 40-character commit SHAs;
  `.github/workflows/assurance.yml` fails any workflow that introduces
  an unpinned `uses:`, a `write-all` permission, or a missing
  `permissions:` block.
- Dependency review (`actions/dependency-review-action`) is prepared
  for repositories with the GitHub dependency graph / GitHub Advanced
  Security enabled; that repository setting is owner-gated and currently
  unsupported on `limnium/limnium`, so `cargo-deny` (license + advisory
  gate) and the assurance RustSec triage job are the enforced dependency
  controls today. If the owner enables dependency graph, re-add the
  pinned `actions/dependency-review-action` job to `assurance.yml`.
- Workflows are linted with `zizmor` and `actionlint` (pinned) and
  scored with the OpenSSF Scorecard action (pinned, scheduled).
- Reproducibility (below) is part of the L3-style evidence: two
  independent clean builds must match byte-for-byte.

Owner-gated gaps before any formal SLSA claim: branch protection and
required-review settings, signed release tags, platform signing for
Linux/Windows, and an independent assessment of the build platform.

## 4. Reproducible builds

Controls (see [`docs/release.md`](../release.md#reproducible-builds)
for the full description):

- `SOURCE_DATE_EPOCH` set from the tag commit time, `TZ=UTC`,
  `LC_ALL=C`, `ZERO_AR_DATE=1`, `CARGO_INCREMENTAL=0`;
- `--remap-path-prefix` for the repository and Cargo registry;
- `--locked` build with the pinned release toolchain;
- deterministic archive ordering and fixed zip timestamps;
- `lipo` slice ordering and bundle mtime normalization for the macOS
  app.

Verification:

- **Linux tarball and Windows zip:**
  `.github/workflows/reproducibility.yml` rebuilds an existing tag twice
  on fresh runners with no Cargo cache and runs
  `scripts/reproducibility-report.py`; a SHA-256 mismatch fails the run.
  The report (`reproducibility.json` + `REPRODUCIBILITY.md`) is attached
  to the release as `limnium-<version>-reproducibility.zip` or kept as
  a workflow artifact.
- **macOS DMG payload:** `scripts/reproduce-release.sh <tag>` rebuilds
  unsigned and compares normalized Mach-O hashes
  (`scripts/macho-unsigned-hash.py`) for `Limnium`, `limnium`, and
  `limniumd` against the published DMG.
- **Not compared, by design:** `.deb`, `.rpm`, `.AppImage` (packager
  timestamps), the WiX MSI (database timestamps), and the DMG container
  itself (codesign/UDIF metadata). The report states this explicitly.

Reproducible-build verification instructions are published in
`docs/release.md` and must be mirrored on the download page. The
threat-model §11 checkbox stays open until a tagged run produces a
matching report (tag creation is owner-gated).

## 5. Release artifact integrity

| Artifact | Checksums | Provenance | Reproducibility |
|---|---|---|---|
| macOS DMG + `SHA256SUMS` | `shasum -a 256 -c` | Sigstore attestation | Mach-O payload via `reproduce-release.sh` |
| `sbom.cyclonedx.json` | in `SHA256SUMS` | Sigstore attestation | deterministic generator `scripts/sbom.py` (dry-run); release SBOM validated |
| Linux tarball / AppImage / deb / rpm | `SHA256SUMS-linux` | Sigstore attestation | tarball compared by `reproducibility.yml` |
| Windows zip / MSI | `SHA256SUMS-windows` | Sigstore attestation | zip compared by `reproducibility.yml` |
| Homebrew cask/formula | checksum references | Sigstore attestation | rendered from release inputs |

## 6. MBOM: optional AI model provenance

Limnium bundles **no AI/embedding models** in release artifacts. The
opt-in on-device semantic search (`limnium semantic`) downloads a small
static embedding model only when the user explicitly invokes it, and
pins its provenance:

| Property | Value |
|---|---|
| Model | `minishlab/potion-base-2M` (Model2Vec static embeddings) |
| License | MIT |
| Revision | `389b9f64be5aa4ae7a6bc6fe95ef20ce485ae5da` |
| Dimension / max tokens | 64 / model default |
| `config.json` | 200 bytes, SHA-256 `b2a89173391ca774c2d7323090a993a9a1553faa5b40eb37bb7cec6685fbea47` |
| `tokenizer.json` | 683,666 bytes, SHA-256 `e67e803f624fb4d67dea1c730d06e1067e1b14d830e2c2202569e3ef0f70bb50` |
| `model.safetensors` | 7,559,256 bytes, SHA-256 `f95ffde02ad06f63ae38eb9d400038cd5ccaf8411ec3cb650c6025113f96cbb8` |

The pins live in `limnium-core/src/embedding.rs` (`pinned_model`,
`PINNED_MODEL_REVISION`). A download whose bytes do not match the pins
is refused; every installed model directory carries
`limnium-model.json`, and loading re-hashes the files and fails closed on
any mismatch. No model is sent to a provider; inference is pure Rust on
the local CPU. Optional AI assistant commands (`limnium ai`) use a
user-configured OpenAI-compatible endpoint and are opt-in; see
`docs/ai.md`.

## 7. Vulnerability and advisory program

See [SECURITY.md](../../SECURITY.md),
[vulnerability-disclosure.md](vulnerability-disclosure.md), and
[advisory-template.md](advisory-template.md). RustSec advisories are
checked on every PR and release by `cargo-deny`; `deny.toml` carries an
explicit, reasoned ignore list, and `scripts/rustsec-triage.py`
validates that every ignore has a reason, flags stale or malformed
entries, and summarizes new advisories for triage.
