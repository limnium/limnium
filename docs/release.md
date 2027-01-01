# Releasing Limnium

This document covers the direct-distribution release pipeline for
issues #98–#104 and #108: the macOS `Limnium.app` pipeline (packaging,
Developer ID signing and notarization, the DMG + checksums, the GitHub
release workflow, the Homebrew cask/formula templates, reproducible
builds, and the Sparkle 2 update feed) and the cross-platform Linux /
Windows packaging pipeline (GPUI Linux and Windows app builds, Linux
tarball/.deb/.rpm, Windows zip + optional MSI, service install, and
release workflow integration). See
[Cross-platform distribution](#cross-platform-distribution-linux-and-windows-108)
for Linux and Windows.

The macOS pipeline is a Cargo/GPUI port of RNP for Mail's
direct-distribution scripts (`release-direct.sh`,
`release-preflight.sh`, `reproduce-release.sh`, `release.yml`).

## Bundle shape

`scripts/package-macos-app.sh` assembles `Limnium.app`:

```
Limnium.app/
  Contents/
    Info.plist                         packaging/macos/Info.plist.in
    MacOS/
      Limnium                          GPUI app (limnium-app binary)
    Helpers/
      limnium                          embedded CLI helper (limnium-cli)
      limniumd                         embedded daemon helper (limnium-cli)
    Resources/
      AppIcon.icns                     scripts/generate-app-icon.py
      PrivacyInfo.xcprivacy
    Frameworks/                        native runtime shims + Sparkle 2
      Sparkle.framework                pinned Sparkle 2.11.0 (fetched + SHA-256 verified)
      LimniumSparkle.dylib             Objective-C Sparkle shim compiled at package time
      LimniumNotify.dylib              Objective-C notification shim compiled at package time
      LimniumStatus.dylib              Objective-C menu-bar extra (NSStatusItem) shim compiled at package time
      LimniumQuickLook.dylib           Objective-C Quick Look (QLPreviewView) shim compiled at package time
      LimniumTrash.dylib               Objective-C native Trash (NSFileManager) shim compiled at package time
      LimniumKeychain.dylib            Objective-C OS keychain (Security.framework) shim compiled at package time
      LimniumPrivilege.dylib           Objective-C Authorization Services shim for opt-in elevated scans compiled at package time
      LimniumFileProviderDomain.dylib  Objective-C File Provider domain registration (NSFileProviderManager) shim compiled at package time
```

- **Universal binary**: `aarch64-apple-darwin` + `x86_64-apple-darwin`
  built with `cargo build --release --locked` and combined with `lipo`.
  Missing targets are skipped with a warning; `--host-only` builds just
  the host slice for local testing. `release-preflight.sh
  --require-universal` fails if either slice is missing.
- **Minimum deployment target**: macOS 14.0
  (`LSMinimumSystemVersion = 14.0`, cask `depends_on macos: ">= :sonoma"`).
- **Bundle identifier**: `com.limnium.Limnium` (documented choice; the
  owner must register it in the Developer portal before signing).
  Update `packaging/macos/Info.plist.in`, `scripts/release-preflight.sh`,
  `limnium-app/src/self_test.rs`, the Homebrew zap paths, and the appcast
  if this ever changes.
- **URL scheme**: `limnium://` (registered via `CFBundleURLTypes`).
- **Category**: `public.app-category.utilities`.
- **Copyright**: `Copyright © 2026 The Limnium Authors. Licensed under the
  Apache License, Version 2.0.`
- **Version/build**: `CFBundleShortVersionString` is the workspace
  version from `Cargo.toml` (`--version` can override at package time);
  `CFBundleVersion` is the monotonic numeric build number
  `major*1000000 + minor*1000 + patch` (for 0.1.0 -> `1000`), matching
  `sparkle:version` in the appcast.
- **Helpers**: `limnium` and `limniumd` are embedded in
  `Contents/Helpers/`, not `Contents/MacOS/` — APFS is case-insensitive
  by default, so a `limnium` helper in `MacOS/` would collide with the
  `Limnium` executable. The CLI resolves `limniumd` from its own
  directory (for `limnium daemon install`), which works in
  `Contents/Helpers/`. `Limnium --self-test` reads `../Info.plist` via
  `plutil`, checks the icon/privacy resources, runs
  `../Helpers/<helper> --version`, and exits before any window is
  created.
- **Icon**: `scripts/generate-app-icon.py` reuses the GPUI lake mark
  (accent cyan -> azure tile with three ink ripple arcs) and writes a
  multi-resolution `packaging/macos/AppIcon.icns` (committed). It needs
  Pillow and `iconutil` at regeneration time only — packaging never
  needs Pillow or the network.
- **Entitlements / Hardened Runtime**: `packaging/macos/Limnium.entitlements`
  (App Sandbox explicitly off — vaults live in `~/.limnium` and
  `limniumd` is a launchd user agent). Every Mach-O in the bundle is
  signed with `--options runtime` and the same entitlements; the bundle
  seal is applied last. `--sign-identity` selects a Developer ID
  identity; without a found identity the script ad-hoc signs (or skips
  signing with `--unsigned`).
- **Privacy manifest**: `packaging/macos/PrivacyInfo.xcprivacy` is
  copied to `Contents/Resources` (`UserDefaults` reason CA92.1; no
  tracking, no collected data).

## Scripts

| Script | Purpose |
|---|---|
| `scripts/generate-app-icon.py` | Regenerate `packaging/macos/AppIcon.icns` (local only, Pillow + `iconutil`). |
| `scripts/fetch-sparkle.sh` | Download, SHA-256-verify, and cache the pinned Sparkle 2 distribution (framework + `sign_update`) under `build/sparkle/`. |
| `scripts/package-macos-app.sh` | Build universal release binaries, assemble `Limnium.app`, render Info.plist, fetch/embed `Sparkle.framework`, compile the `LimniumSparkle.dylib`, `LimniumNotify.dylib`, `LimniumStatus.dylib`, `LimniumQuickLook.dylib`, `LimniumTrash.dylib`, `LimniumKeychain.dylib`, `LimniumPrivilege.dylib`, and `LimniumFileProviderDomain.dylib` shims plus the File Provider/Spotlight appexes, codesign inside-out, run `Limnium --self-test`. |
| `scripts/release-preflight.sh <app>` | Local audit: plist keys, entitlements/privacy lint, icon, helpers, `codesign --verify --deep --strict`, Hardened Runtime flag, `otool -L` audit, Sparkle framework + shim presence/linkage, `LimniumNotify.dylib`, `LimniumStatus.dylib`, `LimniumQuickLook.dylib`, `LimniumTrash.dylib`, `LimniumKeychain.dylib`, `LimniumPrivilege.dylib` (plus Security.framework linkage), and `LimniumFileProviderDomain.dylib` (plus FileProvider.framework linkage) presence, informational `spctl`. |
| `scripts/release-macos.sh` | Package -> preflight -> notarize+staple app -> DMG (create-dmg or hdiutil with Applications link) -> notarize+staple DMG -> `spctl` -> `SHA256SUMS`. `--dry-run` prints the plan without writing anything. Sparkle embedding is required unless `SPARKLE_ALLOW_MISSING=1`. |
| `scripts/ci-release-dry-run.sh` | No-secret dry-run used by PR CI: plan + ad-hoc package + DMG + preflight + checksum verification. |
| `scripts/package-linux.sh` | Build/collect the Linux release binaries (CLI, daemon, app) and write the deterministic `limnium-<version>-<arch>-linux.tar.gz`, optional `.deb` (dpkg-deb), optional `.rpm` (rpmbuild), and `SHA256SUMS` (see below). |
| `scripts/package-linux-appimage.sh` | Stage a deterministic Linux AppDir (`AppRun`, `limnium.desktop`, 256px icon extracted from `AppIcon.icns`, `bin/{limnium-app,limnium,limniumd}`) and build `limnium-<version>-<arch>.AppImage` with `appimagetool` (or `$APPIMAGETOOL`), updating the outer checksum file; gracefully skips with guidance when appimagetool is absent (see below). |
| `scripts/package-windows.ps1` | Build/collect `limnium.exe` + `limniumd.exe` + optional `limnium-app.exe` and write the deterministic `limnium-<version>-x86_64-windows.zip` + `SHA256SUMS`; optional WiX MSI when `candle.exe`/`light.exe` are available. |
| `scripts/ci-release-dry-run-cross.sh` | No-secret cross-platform dry-run used by PR CI: Linux tarball/.deb/.rpm (+ optional AppImage when the app is built and appimagetool is available), checksum verification, unpack + `--version`/`--help`/`--self-test` smoke; plan-only on non-Linux hosts. |
| `scripts/reproduce-release.sh <tag>` | Rebuild a release from its tag and compare unsigned Mach-O slices against the published DMG. |
| `scripts/reproducibility-report.py` | Merge the two independent Linux/Windows rebuild comparisons into `reproducibility.json`/`REPRODUCIBILITY.md`; exits non-zero on mismatch. |
| `scripts/sbom.py` | Deterministic CycloneDX 1.5 SBOM from `cargo metadata --locked` (stdlib Python; dry-runs and offline checks). |
| `scripts/validate-sbom.py` | Validate a CycloneDX JSON SBOM (structure, unique refs, dependency graph, required crates); `--self-test` included. |
| `scripts/assurance-checks.py` | CI/local gates: RFC 9116 `security.txt`, SECURITY.md links, audit readiness pack, SHA-pinned Actions + workflow permissions, script self-tests, conservative secret scan. |
| `scripts/rustsec-triage.py` | Validate `deny.toml` ignores (id + reason) and triage `cargo deny --format json check advisories` / `cargo audit` reports. |
| `scripts/macho-unsigned-hash.py` | Normalized SHA-256 of a stripped Mach-O (ignores `__LINKEDIT` vmsize page-rounding left by signing). |
| `scripts/update-appcast.py` | Insert/update a signed `<item>` in the Sparkle appcast template. |
| `scripts/update-homebrew-templates.py` | Render release-ready cask/formula copies with version, sha256, revision. |

Quick local runs:

```sh
# Package + ad-hoc sign into a scratch directory (no Apple credentials):
scripts/package-macos-app.sh --host-only --output /tmp/limnium-out

# Preflight audit:
scripts/release-preflight.sh /tmp/limnium-out/Limnium.app

# Release plan (no side effects, no secrets needed):
scripts/release-macos.sh --dry-run --output /tmp/limnium-dist --build-dir /tmp/limnium-build

# Full unsigned pipeline -> DMG + SHA256SUMS in /tmp:
scripts/ci-release-dry-run.sh   # honours CI_RELEASE_HOST_ONLY=1 for a fast run

# Reproduce a published release:
scripts/reproduce-release.sh v0.1.0
```

`package-macos-app.sh --skip-build` reuses existing
`target/<triple>/release` binaries. `--sparkle-public-key` /
`SPARKLE_PUBLIC_ED_KEY` sets `SUPublicEDKey`; the checked-in placeholder
is 32 zero bytes (not a real key — every signature fails until the owner
replaces it).

Sparkle 2.11.0 is fetched on first use by `scripts/fetch-sparkle.sh`
(checksum-verified, cached in `build/sparkle/2.11.0`, which is
gitignored). For offline or pinned builds pass
`--sparkle-framework DIR` / `SPARKLE_FRAMEWORK` (a local
`Sparkle.framework`), `SPARKLE_TARBALL_FILE`, or `--no-sparkle` to skip
the updater (the app then falls back to the releases page).

## Signing, notarization, and secrets

### Local environment variables (mirroring RNP)

| Variable | Meaning |
|---|---|
| `DEVELOPMENT_TEAM` | Apple Developer Team ID; used to pick the identity in the keychain. |
| `SIGNING_IDENTITY` | `Developer ID Application: ...` (default `Developer ID Application`). |
| `ASC_API_KEY_P8` | Path to the App Store Connect API `.p8` key file. |
| `ASC_API_KEY_ID` | App Store Connect API key ID. |
| `ASC_ISSUER_ID` | App Store Connect issuer ID. |
| `RELEASE_TAG` | Tag being released, e.g. `v0.1.0`. Must match the workspace version in `Cargo.toml` (a pre-release suffix such as `-rc.1` is allowed). |
| `CREATE_DMG` | Path to `create-dmg` (default: `create-dmg` on `PATH`); falls back to `hdiutil`. |
| `REQUIRE_SIGNING` | `1` = fail instead of falling back to ad-hoc signing when the identity is missing. |

Without `SIGNING_IDENTITY` in the keychain (or with `--dry-run`) the script
prints warnings, ad-hoc signs, and skips notarization. With all
credentials it:

1. builds and ad-hoc/Developer-ID signs `Limnium.app` (Hardened Runtime,
   entitlements, inner-to-outer signing of embedded code),
2. runs `scripts/release-preflight.sh --require-universal`,
3. zips the app with `ditto`, runs
   `xcrun notarytool submit --wait --timeout 30m`, then
   `xcrun stapler staple` + `validate` on the app,
4. creates `Limnium-X.Y.Z.dmg` (with `/Applications` drop link),
5. submits/staples the DMG with `notarytool` + `stapler`,
6. asserts `spctl -a -t exec -vv Limnium.app`,
7. writes `dist/SHA256SUMS` (`shasum -a 256 Limnium-X.Y.Z.dmg`).

### GitHub repository secrets / variables

Required for signed + notarized releases (owner-provided; never commit
credentials):

| Secret | Purpose |
|---|---|
| `APPLE_CERTIFICATE_P12` | base64 Developer ID Application certificate `.p12`. |
| `APPLE_CERTIFICATE_P12_PASSWORD` | `.p12` password. |
| `APPLE_KEYCHAIN_PASSWORD` | Temporary CI keychain password. |
| `APPLE_TEAM_ID` | Apple Developer Team ID. |
| `APPLE_ASC_API_KEY_ID` | App Store Connect API key ID. |
| `APPLE_ASC_ISSUER_ID` | App Store Connect issuer ID. |
| `APPLE_ASC_API_KEY_P8` | base64 App Store Connect `.p8` key. |
| `APPLE_SIGNING_IDENTITY` | Optional; defaults to `Developer ID Application`. |
| `SPARKLE_EDDSA_PRIVATE_KEY` | Optional; Sparkle 2 EdDSA private key for appcast signing. |

Optional repository variable: `SPARKLE_PUBLIC_ED_KEY` (base64 Ed25519
public key -> `SUPublicEDKey`).

**Ownership handoff**: the owner provisions the Developer ID Application
certificate, Team ID, and App Store Connect API key (App Manager or
Developer role), stores them as the secrets above, registers
`com.limnium.Limnium`, generates the Sparkle key pair (see below), and
decides which version gets tagged. Credentials live only in the GitHub
secrets store / the local keychain; nothing credential-related is written
to the repository or build artifacts.

### Provisioning the owner secrets (exact commands)

The workflow reads these exact names: `APPLE_ASC_API_KEY_P8` (not
`APPLE_ASC_API_KEY`), requires `APPLE_CERTIFICATE_P12_PASSWORD` for the
`.p12`, and reads `SPARKLE_PUBLIC_ED_KEY` as a **repository variable**
(`vars.SPARKLE_PUBLIC_ED_KEY`), not a secret.

1. **Developer ID Application certificate + `.p12`**: in Xcode → Settings
   → Accounts → Manage Certificates, create a Developer ID Application
   certificate (or create one via Certificates, Identifiers & Profiles
   with a CSR). Download the `.cer`, import it into the login keychain,
   and confirm:

   ```sh
   security find-identity -v -p codesigning
   ```

   In Keychain Access → My Certificates, right-click the certificate →
   Export… → Personal Information Exchange (`.p12`), set an export
   password, and save `DeveloperIDApplication.p12`. Record the 10-character
   Team ID from the Apple Developer membership page.

2. **App Store Connect API key**: in App Store Connect → Users and Access
   → Integrations (Keys) → App Store Connect API, create a Team Key with
   the Developer (or App Manager) role, download `AuthKey_<KEY_ID>.p8`,
   and record the Key ID and Issuer ID.

3. **Base64-encode the binary credentials without line breaks**:

   ```sh
   base64 -i DeveloperIDApplication.p12 | tr -d '\n' > /tmp/limnium-cert.b64
   base64 -i AuthKey_<KEY_ID>.p8 | tr -d '\n' > /tmp/limnium-asc.b64
   ```

4. **Set the GitHub secrets and variable** (use a separate random CI
   keychain password; never reuse your login password):

   ```sh
   gh secret set APPLE_CERTIFICATE_P12 --repo limnium/limnium < /tmp/limnium-cert.b64
   gh secret set APPLE_CERTIFICATE_P12_PASSWORD --repo limnium/limnium --body '<p12 export password>'
   gh secret set APPLE_KEYCHAIN_PASSWORD --repo limnium/limnium --body "$(openssl rand -base64 32)"
   gh secret set APPLE_TEAM_ID --repo limnium/limnium --body '<TEAM_ID>'
   gh secret set APPLE_ASC_API_KEY_ID --repo limnium/limnium --body '<KEY_ID>'
   gh secret set APPLE_ASC_ISSUER_ID --repo limnium/limnium --body '<ISSUER_ID>'
   gh secret set APPLE_ASC_API_KEY_P8 --repo limnium/limnium < /tmp/limnium-asc.b64
   # Optional; omit to let the packaging script resolve the identity by Team ID:
   gh secret set APPLE_SIGNING_IDENTITY --repo limnium/limnium \
     --body 'Developer ID Application: <Name> (<TEAM_ID>)'
   gh secret list --repo limnium/limnium
   ```

   Follow the Sparkle key steps below to set `SPARKLE_EDDSA_PRIVATE_KEY`
   and `SPARKLE_PUBLIC_ED_KEY`, then verify
   `gh variable list --repo limnium/limnium`.

Manual verification commands:

```sh
codesign --verify --deep --strict --verbose=2 Limnium.app
codesign -d --verbose=4 Limnium.app            # flags=0x10000(runtime)
spctl -a -t exec -vv Limnium.app
xcrun stapler validate Limnium-X.Y.Z.dmg
shasum -a 256 -c SHA256SUMS
```

## GitHub release workflow (`.github/workflows/release.yml`)

- Triggers: `workflow_dispatch` with an explicit `version` input (`x.y.z`,
  optional leading `v`), or a push of a `v*` tag.
- **Owner-gated**: the workflow accepts the supplied version/tag, verifies
  the git tag already exists (`gh api .../git/ref/tags/<tag>`), and checks
  out that tag. It never invents a version, never creates a tag, and never
  pushes tags. `release-macos.sh` additionally refuses a tag that does not
  match the workspace version in `Cargo.toml` — bump the version on a PR
  first, then the owner pushes the tag.
- Jobs: `resolve` validates the version and that the `vX.Y.Z` tag exists;
  `deny` runs `cargo-deny` (advisory + license scan) on the release
  commit; `build-and-release`, `linux-package`, and `windows-package`
  build packages and attest build provenance; `smoke-test` re-downloads
  and checks the published DMG. All actions are pinned to commit SHAs and
  workflow permissions are minimal (`contents: read` by default;
  `contents: write`, `id-token: write`, `attestations: write` only in the
  packaging jobs).
- Runner: `macos-15` with the release Rust toolchain pinned to **1.100.1**
  (set via `RUSTUP_TOOLCHAIN`, which overrides the repo's
  `rust-toolchain.toml` `stable` channel) + both Apple targets, Cargo
  cache, and (when present) a selected `Xcode_16.4.app`; falls back to the
  runner default with a notice.
- Job `build-and-release`:
  1. detects signing/notary secrets (missing => `::warning::`, ad-hoc build,
     no notarization — safe fork/no-secret path),
  2. imports the `.p12` with `Apple-Actions/import-codesign-certs@v7` and
     decodes the `.p8` from base64,
  3. installs `create-dmg` (optional; `hdiutil` fallback if unavailable)
     and runs `scripts/release-macos.sh` (which fetches/embeds Sparkle
     2.11.0 + compiles the shim, and passes `--require-sparkle` to
     packaging and preflight),
  4. generates a CycloneDX SBOM with pinned `syft` `v1.58.0`
     (`syft dir:. -o cyclonedx-json`), validates it with
     `scripts/validate-sbom.py --require-crate limnifs-core`, and
     appends its hash to `SHA256SUMS`,
  5. renders the Homebrew templates from `SHA256SUMS` + tag commit SHA and
     stages uniquely named release copies (`limnium-cask.rb`,
     `limnium-formula.rb`; GitHub release asset names must be unique),
  6. attests build provenance (`actions/attest-build-provenance`) for the
     DMG, `SHA256SUMS`, the SBOM, and the staged Homebrew files,
  7. creates or updates the GitHub Release with `Limnium-X.Y.Z.dmg`,
     `SHA256SUMS`, `sbom.cyclonedx.json`, `limnium-cask.rb`, and
     `limnium-formula.rb` (`gh release create --generate-notes
     --verify-tag` or `gh release upload --clobber`),
  8. signs the DMG with Sparkle's `sign_update` (from the same pinned
     `scripts/fetch-sparkle.sh` cache used by packaging) and uploads the
     updated `appcast.xml` as a release asset (skipped with a warning when
     `SPARKLE_EDDSA_PRIVATE_KEY` is unset).
- Job `smoke-test` (`needs: [resolve, build-and-release]`): downloads
  `Limnium-X.Y.Z.dmg` + `SHA256SUMS` + `sbom.cyclonedx.json` via
  `gh release download`, verifies `shasum -a 256 -c SHA256SUMS`, mounts
  the DMG with `hdiutil attach`, asserts `spctl -a -t exec -vv` when the
  app carries a Developer ID signature (ad-hoc fork builds warn and
  skip), runs `Limnium.app/Contents/MacOS/Limnium --self-test`, verifies
  `Contents/Frameworks/Sparkle.framework` and `LimniumSparkle.dylib` are
  present, checks `Contents/Helpers/limnium --version`,
  `Contents/Helpers/limniumd --version`, `Contents/Helpers/limnium
  --help`, and detaches.
- Releases only ever publish from this workflow's tag/dispatch trigger;
  PRs never trigger it. After `build-and-release` creates the release,
  the `linux-package` and `windows-package` jobs attach their artifacts
  to it (see "Cross-platform distribution" below).

### Release checklist

1. Bump the workspace version in `Cargo.toml` on a PR with green CI.
2. Update `docs/security/threat-model.md` and the `SECURITY.md`
   supported-versions table for the release.
3. Owner pushes the `vX.Y.Z` tag from the merged commit.
4. Run (or observe) the `release` workflow with `version: X.Y.Z`.
5. Verify the attached assets:
   - `shasum -a 256 -c SHA256SUMS` (macOS: DMG + SBOM),
     `sha256sum -c SHA256SUMS-linux`, and the Windows checksum file;
   - `gh attestation verify <artifact> --repo limnium/limnium` for the
     DMG, Linux/Windows archives, checksum files, and
     `sbom.cyclonedx.json`;
   - `scripts/reproduce-release.sh vX.Y.Z` for a reproducible-build
     comparison where feasible, and `gh workflow run reproducibility.yml
     -f version=X.Y.Z` for the independent two-build report (#197).
6. Capture the release's vault format fixture (#217): `scripts/format-fixture.sh
   X.Y.Z` from the tagged tree, add its row to `docs/format-support.md`,
   and open a PR — every later build must keep restoring it.
7. Update the site / Homebrew templates / appcast as described below.

### PR dry-run (`.github/workflows/release-dry-run.yml`)

Runs `scripts/ci-release-dry-run.sh` on pull requests touching packaging,
scripts, workflows, or the crates — with no Apple secrets. It packages an
ad-hoc signed universal app + DMG, runs the preflight audit, and verifies
`SHA256SUMS`. It uploads the dry-run DMG/checksums as a workflow artifact
and never publishes a release. The `assurance-dry-run` job generates and
validates the deterministic SBOM (`scripts/sbom.py` +
`scripts/validate-sbom.py`), records `SHA256SUMS` and a provenance note
(unsigned; signed Sigstore attestations exist only in the release
workflow), and uploads them as artifacts. `continue-on-error: true` keeps it
informational while the pipeline beds in; make it required once stable.

## Cross-platform distribution (Linux and Windows, #108)

GPUI 0.2.2 (pinned) supports macOS, Linux, and Windows (Win32/DirectX),
so the GPUI desktop app ships on all three platforms. The workspace
crates, JSON-RPC IPC (Unix-domain socket / Windows named pipe), service
installer, and vault format are shared across platforms; on Windows the
app calls `limnium_cli::ipc::call` over `\\.\pipe\limnium-<vault-hash>`
through the same `ipc::call` path as macOS/Linux (no Unix-only gating).

### Artifacts per platform

| Platform | Artifact | Contents | Signing |
|---|---|---|---|
| macOS 14+ | `Limnium-X.Y.Z.dmg` | signed `Limnium.app` (GPUI app + `Contents/Helpers/{limnium,limniumd}` + Sparkle) | Developer ID + notarized/stapled; Sparkle EdDSA appcast |
| macOS | `SHA256SUMS`, `sbom.cyclonedx.json`, `limnium-cask.rb`, `limnium-formula.rb`, `appcast.xml` | DMG + SBOM hashes, SBOM, cask/formula, update feed | checksum |
| Linux `<arch>` | `limnium-X.Y.Z-<arch>-linux.tar.gz` | `bin/limnium`, `bin/limniumd`, `bin/limnium-app` (when built), `share/doc/limnium/README.md`, `share/systemd/user/limniumd.service`, inner `SHA256SUMS` | unsigned; SHA-256 + build provenance |
| Linux `<deb-arch>` | `limnium_X.Y.Z_<deb-arch>.deb` (optional; only when `dpkg-deb` is available) | same binaries + sample systemd user unit in `/usr/lib/systemd/user` | unsigned |
| Linux `<arch>` | `limnium-X.Y.Z-1.<arch>.rpm` (optional; only when `rpmbuild` is available) | same binaries + sample systemd user unit + README | unsigned |
| Linux `<arch>` | `limnium-X.Y.Z-<arch>.AppImage` (optional; when `appimagetool` is available on the runner) | self-contained GPUI app: `AppRun`, `limnium.desktop`, 256px `limnium.png`/`.DirIcon`, `bin/limnium-app`, `bin/limnium`, `bin/limniumd` | unsigned; SHA-256 + build provenance |
| Linux | `SHA256SUMS-linux` | hashes of the tarball and optional `.deb`/`.rpm`/`.AppImage` | checksum |
| Windows x86_64 | `limnium-X.Y.Z-x86_64-windows.zip` | `limnium.exe`, `limniumd.exe`, `limnium-app.exe`, `README.md`, inner `SHA256SUMS` | unsigned; SHA-256 + build provenance |
| Windows x86_64 | `limnium-X.Y.Z-x86_64.msi` (optional; only when WiX is available) | Program Files install of the same binaries | unsigned |
| Windows | `SHA256SUMS-windows` | hashes of the zip and optional MSI | checksum |

`<arch>` is `x86_64` or `aarch64` (Linux host arch); `<deb-arch>` is
the Debian name (`amd64` / `arm64`). The macOS `SHA256SUMS` asset keeps
its existing single-DMG meaning; Linux and Windows use distinct
`SHA256SUMS-linux` / `SHA256SUMS-windows` assets so release uploads
never clobber it.

### App source portability (`limnium-app`)

The Linux build shares the same GPUI source; the macOS-only assumptions
removed for it are:

- `updater/sparkle.rs` already stubs `SparkleRuntime` on non-macOS, and
  no `Contents/Frameworks/LimniumSparkle.dylib` exists next to the
  Linux binary, so the runtime probe stays `Unavailable` and **Check for
  Updates…** opens the releases page. `updater.rs` binds `secondary-q`
  (cmd-Q on macOS, Ctrl+Q elsewhere).
- `self_test.rs` gates the `Limnium.app` Info.plist/Resources/Sparkle
  checks with `#[cfg(target_os = "macos")]`; on Linux and Windows
  `--self-test` checks `limnium` and `limniumd` next to the
  `limnium-app` binary (`limnium.exe` / `limniumd.exe` on Windows).
  `main.rs` also accepts `--help`.
- `client.rs` is platform-agnostic: `DaemonClient` pings and calls
  `limnium_cli::ipc::call` on every platform (Unix-domain socket on
  macOS/Linux, named pipe on Windows) and degrades to the offline state
  when the daemon is unreachable; there are no Unix-only stubs left.
- `screens.rs` uses platform wording ("Show in file manager" outside
  macOS); `client.rs` uses the shared `home_dir()` (`HOME` /
  `%USERPROFILE%`); `prefs.rs` stays at `~/.limnium/app-settings.json`
  on every platform. On Windows the tray `Open` action restores and
  foregrounds the main window through the saved GPUI window handle
  (`Window::activate_window`), because GPUI's `Platform::activate` is a
  no-op on Windows.
- `win_tray.rs` implements the Windows notification-area tray
  (`Shell_NotifyIconW`, hidden message window, `TrackPopupMenu`) for
  `cfg(windows)` using the `windows` 0.58 crate (same audited-`unsafe`
  pattern as `limnium-cli/src/pipe.rs` and `limnium-core/src/trash.rs`);
  tooltip/icon/menu entries are derived from the shared
  `statusbar::StatusDisplay` and `tray::menu_entries` model and the pure
  helpers are tested on every platform. On Windows only an Explorer
  shell taskbar is required; without it the tray is a graceful no-op.
- `notify.rs` dispatches native notifications per platform: the macOS
  `LimniumNotify.dylib` shim, Linux `linux_notify.rs`
  (`org.freedesktop.Notifications` over `zbus`), and Windows native
  toasts through WinRT (`ToastNotificationManager`, AppUserModelID
  `com.limnium.Limnium`) with a notification-area balloon fallback
  through the tray runtime; a missing host/server degrades to the
  explanatory unavailable state.

Linux build dependencies for GPUI 0.2.2 (Ubuntu 22.04):
`build-essential pkg-config libxkbcommon-dev libxkbcommon-x11-dev
libxcb1-dev libfreetype6-dev libfontconfig1-dev`. `wayland-sys` is built
with `dlopen` and `ash` with `loaded`, so libwayland/libvulkan headers
are not linked; the `wayland-backend` build script still needs a C
compiler, while `x11rb`/`xkbcommon` link `libxcb`, `libxkbcommon`, and
`libxkbcommon-x11`. Runtime libraries for the Linux app:
`libxkbcommon0 libxkbcommon-x11-0 libxcb1 libfreetype6 libfontconfig1
libwayland-client0 libwayland-cursor0 libvulkan1`. GPUI renders with Vulkan (blade) on
Wayland or X11.

CI: `.github/workflows/app-linux.yml` runs `cargo clippy -p limnium-app
--all-targets -- -D warnings`, `cargo test -p limnium-app`, and
`cargo build -p limnium-app` on `ubuntu-22.04` with the same path
filters as `app.yml`. It is marked `continue-on-error: true`
(informational) until it has a green history; drop that flag to make it
a blocking gate alongside `app.yml`.

The Windows app builds with GPUI's Win32/DirectX backend via the
runner's MSVC toolchain (`windows` 0.58 bindings and `ring`'s C build
run locally on `windows-latest`); no extra apt/choco packages are
needed. `.github/workflows/app.yml` now has a `windows` job
(`windows-latest`, 60 min timeout) running the same clippy/test/build
commands as the macOS job, and `app.yml` path filters already cover the
app and workspace manifests. Cross-checking `x86_64-pc-windows-msvc`
from macOS without MSVC headers stops at `ring`'s C compile, so the
Windows CI runner (or a Windows dev box) is the authoritative compile
gate for `cfg(windows)` code.

### Linux packaging (`scripts/package-linux.sh`)

```sh
# Build CLI + daemon + GPUI app and package (Linux host):
scripts/package-linux.sh --with-app --output dist --checksums-name SHA256SUMS-linux

# CLI + daemon only (fast dry-run):
scripts/package-linux.sh --no-app

# Package prebuilt binaries (also works on macOS for packaging tests):
scripts/package-linux.sh --skip-build --bin-dir target/release --no-deb

# Plan only:
scripts/package-linux.sh --dry-run
```

Flags: `--output`, `--version` (default workspace version), `--arch`
(`x86_64`/`aarch64`, default host), `--bin-dir` (with `--skip-build`),
`--skip-build`, `--with-app` (build the GPUI app too), `--no-app`,
`--no-deb`, `--no-rpm`, `--checksums-name`, `--host-only` (default; no
cross builds are configured), `--dry-run`. Output layout in the tarball
root `limnium-X.Y.Z-<arch>-linux/`:

```
bin/limnium, bin/limniumd, bin/limnium-app (optional)
share/doc/limnium/README.md        rendered from packaging/linux/README.md.in
share/systemd/user/limniumd.service sample user unit
SHA256SUMS                         checksums of the files above
```

Determinism: `SOURCE_DATE_EPOCH` (default: tag/HEAD commit time),
`TZ=UTC`, `LC_ALL=C`, `CARGO_INCREMENTAL=0`, fixed file modes
(`0755` binaries, `0644` docs), all staged mtimes set to
`SOURCE_DATE_EPOCH`, GNU tar `--sort=name --format=gnu --owner=0
--group=0 --numeric-owner --mtime`, and `gzip -n`. A `.deb` is built
with `dpkg-deb --root-owner-group --build` when `dpkg-deb` exists and is
skipped with a note on other hosts; `--no-deb` disables it. A `.rpm`
(`limnium-X.Y.Z-1.<arch>.rpm`) is rendered from
`packaging/linux/limnium.spec.in` and built with `rpmbuild -bb` (using a
private `_topdir` under the work directory, `_build_id_links none`, and
the staged binaries/README/unit in `SOURCES`) when `rpmbuild` exists and
is skipped with a note otherwise; `--no-rpm` disables it. Both optional
package formats are included in the outer checksums when built. The
outer checksum file defaults to `SHA256SUMS` and is named
`SHA256SUMS-linux` in the release workflow to keep the macOS
`SHA256SUMS` intact.

Install (tar):

```sh
tar -xzf limnium-X.Y.Z-x86_64-linux.tar.gz
cd limnium-X.Y.Z-x86_64-linux
install -Dm0755 bin/limnium     ~/.local/bin/limnium
install -Dm0755 bin/limniumd    ~/.local/bin/limniumd
install -Dm0755 bin/limnium-app ~/.local/bin/limnium-app   # when present
limnium daemon install          # systemd user unit, enabled + started
limnium daemon status
```

or `sudo dpkg -i limnium_X.Y.Z_amd64.deb` / `sudo rpm -i
limnium-X.Y.Z-1.x86_64.rpm`. Manual systemd install:

```sh
install -Dm0644 share/systemd/user/limniumd.service \
    ~/.config/systemd/user/limniumd.service
systemctl --user daemon-reload
systemctl --user enable --now limniumd.service
```

The sample unit (`packaging/linux/limniumd.service`) runs
`limniumd --vault %h/.limnium/vault` with `Restart=on-failure`; the CLI
command `limnium daemon install` writes an equivalent unit to
`~/.config/systemd/user/limniumd.service` and calls `systemctl --user
daemon-reload/enable/restart`. `limnium daemon uninstall` stops and
removes it; vaults and keys under `~/.limnium` are never touched.
(There is no separate `limnium service install` command — the service
actions live under `limnium daemon install|status|uninstall`.)

### Shell completions and man pages (#213)

`limnium completions --shell <bash|zsh|fish|powershell|elvish>` prints a
completion script for both `limnium` and `limniumd` (default: bash), and
`limnium man --out <dir>` renders roff pages from the same clap tree:
`limnium.1`, one page per subcommand (`limnium-backup.1`,
`limnium-key-add.1`, …), and `limniumd.1`. Both are generated from the
binary itself, so they never drift from `--help`.

- The Linux tarball ships them under `share/man/man1/`,
  `share/bash-completion/completions/limnium`,
  `share/zsh/site-functions/_limnium`, and
  `share/fish/vendor_completions.d/limnium.fish`; the `.deb` installs the
  same files under `/usr/share` (zsh from `vendor-completions/`), and the
  `.rpm` spec installs them under `/usr/share` as well.
- The Homebrew formula installs the three completions with
  `generate_completions_from_executable` and the man pages with
  `man1.install`.
- `scripts/package-linux.sh --skip-build` runs the staged binary to render
  them; when the binary cannot run on the packaging host (a foreign
  `--bin-dir`) the script prints a warning and ships without them.

```sh
limnium completions --shell zsh > ~/.local/share/zsh/site-functions/_limnium
limnium man --out ~/.local/share/man/man1
man limnium
```

### Linux AppImage (`scripts/package-linux-appimage.sh`)

```sh
# Stage/build the AppImage from release binaries (Linux host):
scripts/package-linux-appimage.sh --skip-build --output dist --checksums-name SHA256SUMS-linux

# Build binaries first, keep the staged AppDir for inspection:
scripts/package-linux-appimage.sh --output dist --appdir-dir /tmp/limnium-AppDir

# Plan only:
scripts/package-linux-appimage.sh --dry-run
```

The script stages a deterministic AppDir: `AppRun` (`#!/bin/sh`,
`exec "$HERE/bin/limnium-app" "$@"` with `bin/` on `PATH` so the helper
binaries next to the app are found), `limnium.desktop` from
`packaging/linux/limnium.desktop` (also under
`usr/share/applications/`), and a 256px PNG icon extracted from the
committed `packaging/macos/AppIcon.icns` (`ic08` entry, stdlib Python
only; `--icon FILE` overrides) copied to `limnium.png`, `.DirIcon`, and
`usr/share/icons/hicolor/256x256/apps/limnium.png`, alongside
`bin/limnium-app`, `bin/limnium`, and `bin/limniumd`. Modes and mtimes
are fixed and `SOURCE_DATE_EPOCH` is exported (AppImage/squashfs
reproducibility is best-effort; the staged AppDir is fully
deterministic). Flags: `--output`, `--version`, `--arch`, `--bin-dir`,
`--skip-build`, `--icon`, `--appdir-dir`, `--checksums-name`,
`--no-checksum`, `--dry-run`.

`appimagetool` is discovered via `$APPIMAGETOOL` or `PATH`. The
release workflow downloads the upstream continuous
`appimagetool-x86_64.AppImage` (not checksum-pinned; a failed download
only warns, and the script then skips gracefully). When it is
not available the script still stages the AppDir, prints the download
guidance (for example
`https://github.com/AppImage/AppImageKit/releases/download/continuous/appimagetool-x86_64.AppImage`,
with `APPIMAGE_EXTRACT_AND_RUN=1` to run without FUSE), and exits 0
without writing an artifact — AppImage is never required for local
tests or other packages. When present, the script runs
`appimagetool --no-appstream "$APPDIR" <out>` with `ARCH` and
`SOURCE_DATE_EPOCH` set, writes
`limnium-<version>-<arch>.AppImage`, and updates (or creates) the outer
checksum file with its SHA-256 line while preserving the other entries.
A non-zero `appimagetool` run is a warning and a graceful skip like the
optional `.deb`/`.rpm` paths.

Run it:

```sh
chmod +x limnium-X.Y.Z-x86_64.AppImage
./limnium-X.Y.Z-x86_64.AppImage
```

The image carries the app, CLI, and daemon; `limniumd` is still
installed/started separately (systemd user unit or `limnium daemon
install`). The AppImage needs the same runtime libraries as the tarball
app (Vulkan, X11/Wayland, xkbcommon, fontconfig/FreeType).

### Windows packaging (`scripts/package-windows.ps1`)

```powershell
# Build limnium.exe + limniumd.exe + limnium-app.exe and package (Windows host):
pwsh ./scripts/package-windows.ps1 -WithApp -OutputDir dist -ChecksumsName SHA256SUMS-windows

# CLI + daemon only:
pwsh ./scripts/package-windows.ps1 -NoApp -OutputDir dist -ChecksumsName SHA256SUMS-windows

# Plan only:
pwsh ./scripts/package-windows.ps1 -DryRun
```

Parameters: `-Version` (default workspace version), `-Arch` (default
`x86_64`), `-OutputDir`, `-BinDir` (with `-SkipBuild`), `-SkipBuild`,
`-WithApp` (also build `limnium-app` and require `limnium-app.exe`),
`-NoApp` (never include `limnium-app.exe` even if present in `BinDir`),
`-NoMsi` (skip the optional WiX MSI), `-ChecksumsName`, `-DryRun`.
Without `-NoApp`, an existing `limnium-app.exe` in `BinDir` is included
automatically. Output: `limnium-X.Y.Z-x86_64-windows.zip` containing
`limnium-X.Y.Z-x86_64-windows/{limnium.exe,limniumd.exe,limnium-app.exe,README.md,SHA256SUMS}`
(`limnium-app.exe` omitted when excluded) plus the outer
`SHA256SUMS-windows` (or `-ChecksumsName`). The zip is written in a
fixed entry order with `SOURCE_DATE_EPOCH` timestamps (clamped to the
zip format's 1980 floor) and `Optimal` compression.

Optional MSI: when WiX v3 `candle.exe` and `light.exe` are on `PATH`,
the script renders `packaging/windows/limnium.wxs` (substituting the
version, optional `limnium-app.exe` component, and staged source
directory), runs `candle.exe -arch x64` + `light.exe`, and writes
`limnium-X.Y.Z-x86_64.msi` (same binaries under `Program Files\Limnium`;
`MajorUpgrade` enabled). The WiX source declares one component per
binary (`Guid="*"` auto-generation is only valid for single-file
components with an unversioned keypath — LGHT0367 otherwise). Without
WiX — or if candle/light fail — the script warns, skips the MSI, and
exits 0 so the complete zip still attaches (the Actions pwsh wrapper
otherwise propagates `light.exe`'s exit code); `-NoMsi` forces the skip.

The Windows README (`packaging/windows/README.md.in`) documents:

- `limnium.exe --version`, `--help`, `limniumd.exe --version`, and
  (`limnium-app.exe --version`, `--help`, `--self-test` when included);
- verify with `Get-FileHash -Algorithm SHA256 <file>` or
  `certutil -hashfile <file> SHA256` against `SHA256SUMS-windows` (and
  the inner `SHA256SUMS`);
- service install from an elevated prompt:
  `.\limnium.exe daemon install` (registers `limniumd` via
  `sc.exe create limniumd binPath= "...\limniumd.exe --vault ... --service-run"
  start= auto` and starts it), `limnium.exe daemon status`,
  `limnium.exe daemon uninstall`;
- the SCM dispatcher handshake (#165): `limniumd --service-run` calls
  `StartServiceCtrlDispatcherW`, registers a control handler, reports
  `SERVICE_RUNNING` from the daemon's ready hook (vault open, named-pipe
  IPC endpoint live) so `sc query` shows RUNNING with no 30 s/1053 start
  timeout, and maps `SERVICE_CONTROL_STOP` / `SERVICE_CONTROL_SHUTDOWN`
  to the same graceful exit as an IPC `Shutdown` request
  (`limnium-cli/src/service.rs`);
- `limniumd.exe --once` for Task Scheduler; default vault
  `%USERPROFILE%\.limnium\vault` (`--vault` or `%LIMNIUM_VAULT%`);
- the GPUI desktop app (`limnium-app.exe`): a daemon client over the
  same named pipe (`\\.\pipe\limnium-<vault-hash>`) as the CLI, with the
  in-app status bar and a Windows notification-area tray (status
  tooltip/icon, Open Limnium — restores and foregrounds the window —
  Back Up Now, Pause/Resume, live progress) when the Explorer shell is
  present, graceful no-op otherwise. Native alert notifications use the
  same tray runtime: a WinRT toast (`ToastGeneric` XML from `toast_xml`,
  AppUserModelID `com.limnium.Limnium`) first, falling back to a
  `Shell_NotifyIconW` `NIF_INFO` balloon on the existing icon whenever
  the toast path fails (needs the Explorer shell; the balloon fallback
  also needs the tray enabled); graceful error otherwise. The app binary
  is a console-subsystem executable, so the headless `--self-test` /
  `--help` smoke flags print to stdout.

### Third-party package manifests (Nix, Flatpak, Scoop, Chocolatey, winget)

`packaging/` carries the remaining distribution entries (#213). Only our
own Scoop bucket is ours to publish to; **every other destination is a
third-party repository and the submission is an owner action** (law 3):
copy the rendered file into a PR against that repository yourself.

| Template | Destination | Who publishes |
|---|---|---|
| `flake.nix` (repository root) | `nix build .` / `nix run .` | anyone; no submission needed |
| `packaging/flatpak/org.limnium.Limnium.yml` | Flathub (`flathub/org.limnium.Limnium`) | owner (draft: the module builds with network; a Flathub revision vendors the cargo sources with `flatpak-cargo-generator` and sets the release tag) |
| `packaging/scoop/limnium.json` | `limnium/scoop-bucket` (our repository) | us — commit the rendered manifest |
| `packaging/chocolatey/limnium.nuspec` + `tools/` | community.chocolatey.org | owner (`choco pack`, `choco push`) |
| `packaging/winget/*.yaml` | `microsoft/winget-pkgs` | owner (`manifests/l/limnium/limnium/<version>/`; the installer manifest also needs the MSI `ProductCode`) |

The templates carry `__VERSION__`, `__SHA256__`, and (winget) `__PRODUCT_CODE__`
placeholders. `scripts/update-distribution-manifests.py` fills them from the
release artifacts; the Windows release job runs it and attaches
`limnium-<version>-distribution-manifests.zip` (listing the submission steps
in its README) to the release, checksummed in `SHA256SUMS-windows`.

```sh
scripts/update-distribution-manifests.py --version X.Y.Z \
    --zip dist/limnium-X.Y.Z-x86_64-windows.zip \
    --msi dist/limnium-X.Y.Z-x86_64.msi \
    --output-dir dist/distribution-manifests
```

### Release workflow integration

- `.github/workflows/release.yml` keeps the existing
  `build-and-release` (macOS signing/notarization/Sparkle/appcast) and
  `smoke-test` (DMG) jobs untouched and adds:
  - `linux-package` (`ubuntu-22.04`, `needs: build-and-release`):
    checks out the release tag, installs the GPUI apt dependencies plus
    `rpm`, runs `scripts/package-linux.sh --with-app --checksums-name
    SHA256SUMS-linux`, downloads `appimagetool` (continuous x86_64
    AppImage; download failure only warns), runs
    `scripts/package-linux-appimage.sh --skip-build ... --checksums-name
    SHA256SUMS-linux` (gracefully skipped when appimagetool is absent),
    verifies `SHA256SUMS-linux` + inner `SHA256SUMS`, unpacks the
    tarball, smoke-tests `bin/limnium --version`, `--help`,
    `bin/limniumd --version`, `bin/limnium-app --version`, `--help`,
    `--self-test`, inspects the `.deb` and `.rpm` when built, extracts
    the `.AppImage` with `--appimage-extract` and smoke-tests
    `squashfs-root/AppRun --version`/`--help`/`--self-test` when built,
    and attaches `limnium-X.Y.Z-<arch>-linux.tar.gz`, the optional
    `.AppImage`, optional `limnium_X.Y.Z_<deb-arch>.deb`, optional
    `limnium-X.Y.Z-1.<arch>.rpm`, and `SHA256SUMS-linux` to the
    existing GitHub Release via `gh release upload --clobber`.
  - `windows-package` (`windows-latest`, `needs: build-and-release`):
    checks out the release tag, runs `scripts/package-windows.ps1
    -WithApp -Version $env:VERSION -OutputDir dist -ChecksumsName
    SHA256SUMS-windows`, verifies outer/inner checksums, runs
    `limnium.exe --version`, `--help`, `limniumd.exe --version`, and
    `limnium-app.exe --version`, `--help`, `--self-test` from the
    unpacked zip, and attaches the zip, optional MSI (when the runner
    had WiX), and `SHA256SUMS-windows` to the release.
  - Both jobs consume
    `needs.build-and-release.outputs.{tag,version}`, so the
    `workflow_dispatch` `version` input / `v*` tag-push semantics and
    the "tag must already exist; never invent a version or push tags"
    rule are unchanged. The Linux/Windows jobs build from the checked
    out tag, so no version is hard-coded.
- `.github/workflows/release-dry-run.yml` adds two no-secret jobs:
  - `linux-dry-run` (`ubuntu-22.04`) runs
    `scripts/ci-release-dry-run-cross.sh` (build CLI + daemon, package
    unsigned tarball + optional `.deb`/`.rpm`, verify checksums, unpack
    and smoke-test `limnium --version`, `--help`, `limniumd --version`)
    and uploads the artifacts. Set `CI_DRY_RUN_WITH_APP=1` (and install
    the GPUI apt deps) to include the app; with the app built the script
    also runs `package-linux-appimage.sh` (graceful skip when
    appimagetool is absent) and smoke-tests an extracted AppImage when
    one is produced.
  - `windows-dry-run` (`windows-latest`) runs
    `scripts/package-windows.ps1 -WithApp`, verifies checksums, and
    smoke-tests the unpacked zip including `limnium-app.exe --version`,
    `--help`, `--self-test` (and uploads the optional MSI when built).
  Both are `continue-on-error: true` and are triggered by the same
  packaging/script paths as the macOS dry-run.
- `scripts/ci-release-dry-run-cross.sh` on non-Linux hosts validates
  `package-linux.sh` and `package-linux-appimage.sh` syntax and prints
  their `--dry-run` plans (and the Windows `-DryRun` plan when `pwsh` is
  available); on Linux it is the full unsigned package + verify + smoke
  path.

### Signing status and provenance

- **macOS**: Developer ID signed, notarized, stapled, and Gatekeeper
  checked; Sparkle 2 appcast signed with the owner's EdDSA key.
- **Build provenance attestations**: every packaging job
  (`build-and-release`, `linux-package`, `windows-package`) attests its
  artifacts with `actions/attest-build-provenance` (pinned commit SHA)
  before attaching them to the release. This produces Sigstore-backed
  build-provenance attestations bound to this repository, workflow,
  commit, and run. Verify any attached asset with:

  ```sh
  gh attestation verify Limnium-X.Y.Z.dmg --repo limnium/limnium
  gh attestation verify limnium-X.Y.Z-x86_64-linux.tar.gz --repo limnium/limnium
  gh attestation verify limnium-X.Y.Z-x86_64-windows.zip --repo limnium/limnium
  gh attestation verify sbom.cyclonedx.json --repo limnium/limnium
  ```

- **Linux and Windows**: currently unsigned by a platform certificate.
  Integrity is the SHA-256 checksum (`SHA256SUMS-linux` /
  `SHA256SUMS-windows` for the archive and the inner `SHA256SUMS` for
  extracted files) plus the build-provenance attestations above.
  Platform signing (Linux repository/checksum signing such as
  GPG/minisign or a package repo; Windows Authenticode) is a follow-up
  and should verify signatures in the same smoke jobs; the layout keeps
  the archive + checksum pair ready for it.
- The CycloneDX SBOM generated in `build-and-release` (`syft dir:.`)
  covers the Cargo workspace and therefore the shared Linux/Windows
  dependency graph too; its SHA-256 is appended to `SHA256SUMS`.

### GPUI 0.2.2 tray / desktop limitations

- GPUI 0.2.2 exposes no system-tray, menu-bar-extra, or status-item
  API on any platform (the internal macOS `StatusItem` module is
  unexported), so each platform's tray is implemented natively from the
  shared `statusbar::StatusDisplay` / `tray::menu_entries` model. The
  macOS menu-bar extra is delivered through the `LimniumStatus.dylib`
  `NSStatusItem` shim (see `docs/onboarding-alerts-diagnostics.md` §2);
  it requires the packaged `Limnium.app`.
- **Linux**: the GPUI backend ignores `set_menus` (no in-app menu bar),
  but the app serves a pure-Rust `org.kde.StatusNotifierItem` +
  `com.canonical.dbusmenu` session-D-Bus tray (`tray.rs`, `zbus` on a
  background thread) when a session bus and tray host are present, with
  a graceful no-op otherwise. Pause/resume scheduled snapshots via
  `limnium schedule --pause` / `--resume` stays available. Native alert
  notifications call `org.freedesktop.Notifications.Notify` over the
  same session bus (`linux_notify.rs`, `zbus` background thread) when a
  notification daemon is present, with a graceful no-op otherwise.
- **Windows**: the GPUI Win32/DirectX backend runs the app; the tray is
  a Win32 notification-area icon (`win_tray.rs`: `Shell_NotifyIconW`,
  hidden message window, `TrackPopupMenu`, tooltip/icon updates via
  `NIM_MODIFY`, re-added after Explorer restarts via `TaskbarCreated`)
  when the Explorer shell is present, graceful no-op otherwise. `Open`
  restores/foregrounds the app window; menu actions share the same
  `StatusAction` queue as macOS/Linux. Native alert notifications are
  WinRT toasts (`ToastGeneric` template, AppUserModelID
  `com.limnium.Limnium`) with a `Shell_NotifyIconW` `NIF_INFO` balloon
  fallback on the existing tray icon (`NIIF_INFO`/`NIIF_WARNING`/
  `NIIF_ERROR` by level); they need the Explorer shell, the fallback
  also needs the tray enabled, and they fail gracefully otherwise.
- **macOS**: app menu (Check for Updates…, Quit), menu bar, and the
  menu-bar extra (`LimniumStatus.dylib`: status title/menu, Open
  Limnium, Back Up Now, Pause/Resume scheduled snapshots, live progress;
  persisted `menu_bar_status` toggle in Settings → Alerts). Native
  macOS alert notifications are delivered through the
  `LimniumNotify.dylib` shim, Quick Look preview through
  `LimniumQuickLook.dylib`, and native move-to-Trash through
  `LimniumTrash.dylib`; Linux/Windows deliver native alert notifications
  through their own backends above (no Quick Look shim; Quick Look stays
  macOS-only).
- **Move-to-Trash per platform** (#137): packaged macOS helpers load
  `LimniumTrash.dylib` (`NSFileManager trashItemAtURL:`) for
  Finder-restorable Trash moves; Linux uses the pure-Rust freedesktop.org
  Trash specification (`.trashinfo` + `files/`, `$XDG_DATA_HOME/Trash` or
  same-filesystem `$topdir/.Trash-$uid`); Windows uses the Recycle Bin
  via `SHFileOperationW` (`FOF_ALLOWUNDO`; no programmatic undo). An
  explicit `--trash-dir` always uses same-volume rename, and any
  unavailable native API falls back to the rename-into-Trash path.

## Reproducible builds

`scripts/release-macos.sh` and `scripts/package-macos-app.sh` build with:

- `--locked` (no lockfile drift),
- the toolchain from `rust-toolchain.toml` (`stable`, MSRV 1.91 for the
  workspace; engine crates declare 1.85),
- `SOURCE_DATE_EPOCH` (tag commit timestamp by default),
- `ZERO_AR_DATE=1`, `TZ=UTC`, `LC_ALL=C`,
- `CARGO_INCREMENTAL=0`,
- `MACOSX_DEPLOYMENT_TARGET=14.0` (matches `LSMinimumSystemVersion`),
- `RUSTFLAGS` with
  `--remap-path-prefix=<repo>=/limnium` and
  `--remap-path-prefix=$HOME/.cargo=/cargo`,
- deterministic `lipo -create` slice order (aarch64 then x86_64) and
  bundle mtimes set to `SOURCE_DATE_EPOCH` after signing.

`scripts/reproduce-release.sh <tag>` either clones the tag (default
`https://github.com/limnium/limnium.git`) or uses `--source-dir`, sets
`SOURCE_DATE_EPOCH` to the tag commit time, builds an unsigned app with
the same flags, mounts the published DMG (or `--published-dmg <file>`, or
`--published-app <Limnium.app>` for an extracted bundle),
strips signatures (`codesign --remove-signature`), thins both binaries to
the host architecture, and compares SHA-256 for `Limnium`, `limnium`, and
`limniumd`. `codesign --remove-signature` leaves the `__LINKEDIT` segment
`vmsize` at whatever page-rounded value signing used, so the comparison
uses `scripts/macho-unsigned-hash.py`, which zeroes that field (and any
remaining `LC_CODE_SIGNATURE` command) before hashing — the same
normalization is applied to both sides. `--host-only` avoids
cross-compiling locally; the published universal slice is still thinned
for comparison.

- **Known non-reproducible differences** (excluded from the comparison):

  - Apple's code signature blob embeds a timestamp-server token; notarization
    tickets are per-submission.
  - `__LINKEDIT` vmsize page-rounding from signing; normalized by
    `scripts/macho-unsigned-hash.py` after `codesign --remove-signature`.
- The DMG itself (HFS+ volume metadata, timestamps, compression) is not
  byte-identical; only the Mach-O payload is compared.
- A different Rust toolchain minor release can change codegen. Use the
  same `rust-toolchain.toml` channel/target (and ideally the same
  toolchain version) as the release runner.
- Missing architecture slices (e.g. `--host-only`) will not match a
  universal build; install both `aarch64-apple-darwin` and
  `x86_64-apple-darwin` targets.
- Sparkle's `edSignature` in `appcast.xml` is computed over the published
  DMG, so reproducing a build does not reproduce the appcast signature.

### Reproducible-build verification workflow (#197)

`.github/workflows/reproducibility.yml` proves the deterministic
artifacts reproduce, independently of anyone's laptop:

```sh
gh workflow run reproducibility.yml -f version=X.Y.Z
```

- Four fresh jobs rebuild the **existing** tag (`vX.Y.Z` must already
  exist; the workflow never creates tags) — Linux twice on
  `ubuntu-22.04`, Windows twice on `windows-latest` — with the release's
  pinned Rust 1.100.1, the tag's own packaging scripts, and **no Cargo
  cache**, then run `scripts/package-linux.sh --with-app --no-deb
  --no-rpm` / `scripts/package-windows.ps1 -WithApp` exactly as the
  release does.
- The `compare` job runs `scripts/reproducibility-report.py` per platform
  against the two builds of `limnium-X.Y.Z-<arch>-linux.tar.gz` and
  `limnium-X.Y.Z-x86_64-windows.zip`, writes `reproducibility.json` and
  `REPRODUCIBILITY.md` (artifact name, both SHA-256 values, match,
  toolchain of each build), and **fails on any mismatch** so drift never
  reaches users silently.
- The report is zipped as `limnium-X.Y.Z-reproducibility.zip`, attached to
  the GitHub release when one exists, and kept as a workflow artifact
  otherwise.
- Not compared, by design (documented in the report itself): `.deb`,
  `.rpm`, `.AppImage`, the WiX MSI, and the macOS DMG — see the known
  differences above and `scripts/reproduce-release.sh` for the Mach-O
  payload comparison that covers macOS.
- `docs/security/threat-model.md` §11 keeps its "reproducible-build
  verification" checkbox until a tagged run has produced a matching
  report; tick it with a link to that run.

Verification instructions are published here and mirrored on the download
page; the supply-chain overview (SBOM validation, provenance, SLSA target
status, model provenance) is in
[`docs/security/supply-chain.md`](security/supply-chain.md), and the CI
gates live in `.github/workflows/assurance.yml`.

## Sparkle 2 auto-updater

Info.plist (from `packaging/macos/Info.plist.in`) already carries:

| Key | Value |
|---|---|
| `SUFeedURL` | `https://www.limnium.org/updates/appcast.xml` |
| `SUPublicEDKey` | `SPARKLE_PUBLIC_ED_KEY` / `--sparkle-public-key` (placeholder = 32 zero bytes until replaced) |
| `SUEnableInstallerLauncherService` | `true` |
| `SUEnableAutomaticChecks` | `true` (opt-out weekly checks) |
| `SUScheduledCheckInterval` | `604800` (one week) |
| `SUShowReleaseNotes` | `true` |
| `SUAutomaticallyUpdate` | `false` (Sparkle prompts before installing) |

Appcast template: `packaging/appcast/appcast.xml`. One `<item>` per
release with `<sparkle:version>` (numeric build number),
`<sparkle:shortVersionString>`, `<sparkle:minimumSystemVersion>14.0`,
release-notes HTML in `<description>`, and the signed enclosure:

```xml
<enclosure
  url="https://github.com/limnium/limnium/releases/download/vX.Y.Z/Limnium-X.Y.Z.dmg"
  sparkle:edSignature="..."
  length="..."
  type="application/octet-stream" />
```

`scripts/update-appcast.py` inserts or replaces the item (accepts HTML
notes, Markdown notes, or a default "see release notes" link), preserving
older items. `release.yml` uses the live feed at
`https://www.limnium.org/updates/appcast.xml` as the base when it is
reachable and well-formed, falling back to
`packaging/appcast/appcast.xml`; it uses Sparkle's `sign_update` from the
cached, checksum-verified Sparkle 2.11.0 distribution
(`scripts/fetch-sparkle.sh`, job-level `SPARKLE_VERSION` /
`SPARKLE_CACHE_DIR` shared with packaging), writes
`SPARKLE_EDDSA_PRIVATE_KEY` to a temporary key file, signs
`Limnium-X.Y.Z.dmg`, updates the appcast with the returned
`edSignature` + `length` + GitHub-generated release notes, and uploads
`dist/appcast.xml` as a release asset. If the secret is absent the step
warns and skips gracefully.

Owner setup (one-time):

1. Run Sparkle 2.11.0's `generate_keys` from the repository's pinned tools
   helper. It creates the Ed25519 key pair in your login keychain and
   prints the public key:

   ```sh
   DIST="$(scripts/fetch-sparkle.sh --dist)"
   "$DIST/bin/generate_keys"
   "$DIST/bin/generate_keys" -p > /tmp/limnium-sparkle-public.txt
   "$DIST/bin/generate_keys" -x "$HOME/limnium-sparkle-private-key.txt"
   ```

   Back up `~/limnium-sparkle-private-key.txt` offline; it is the private
   signing seed. If the key already exists in the keychain, `-p` and `-x`
   read it instead of replacing it.

2. Store the exported private key file's contents as the
   `SPARKLE_EDDSA_PRIVATE_KEY` secret, and the public key as the
   `SPARKLE_PUBLIC_ED_KEY` **repository variable** (the workflow passes it
   to packaging; it is not read as a secret):

   ```sh
   gh secret set SPARKLE_EDDSA_PRIVATE_KEY --repo limnium/limnium \
     < "$HOME/limnium-sparkle-private-key.txt"
   gh variable set SPARKLE_PUBLIC_ED_KEY --repo limnium/limnium \
     --body "$(cat /tmp/limnium-sparkle-public.txt)"
   ```

3. Set both before cutting the first signed release: packaging embeds
   `SUPublicEDKey` at build time, and the release workflow signs
   `appcast.xml` only when `SPARKLE_EDDSA_PRIVATE_KEY` exists.

4. After the first signed release, deploy its `appcast.xml` release asset
   to `https://www.limnium.org/updates/appcast.xml` in the separate site
   repository (the workflow uploads the asset and reads the live feed as
   its base when present, but never pushes to the site repo):

   ```sh
   gh release download vX.Y.Z --repo limnium/limnium \
     --pattern appcast.xml -O /tmp/appcast.xml
   # In a limnium/limnium.github.io branch:
   mkdir -p public/updates
   cp /tmp/appcast.xml public/updates/appcast.xml
   ```

   Merge that change through a site PR; the site deploy publishes it at
   `https://www.limnium.org/updates/appcast.xml`. Repeat for each release
   (the workflow picks up the newly deployed live feed for the next entry).

### Runtime integration and opt-out

- **Framework distribution**: Sparkle 2.11.0 is not vendored in git.
  `scripts/fetch-sparkle.sh` downloads `Sparkle-2.11.0.tar.xz` from the
  official Sparkle GitHub release, verifies its SHA-256
  (`34940e60a4f8a0b1c3bcbb8a6ecc15a0708b55d0b667e9a3bfc732df354bb89e`,
  matching the GitHub release asset digest), and caches
  `Sparkle.framework` + `bin/` under `build/sparkle/2.11.0/` (gitignored).
  `package-macos-app.sh` calls it automatically; `--sparkle-framework DIR`
  / `SPARKLE_FRAMEWORK` uses a local copy instead, `SPARKLE_TARBALL_FILE`
  uses a local tarball, and `--no-sparkle` skips embedding.
- **Shim**: `packaging/macos/sparkle/LimniumSparkle.m` is a small
  Objective-C shim (one of the audited C/Objective-C shims, alongside
  `LimniumNotify.m`, `LimniumStatus.m`, `LimniumQuickLook.m`,
  `LimniumTrash.m`, `LimniumKeychain.m`, and `LimniumPrivilege.m`) wrapping
  `SPUStandardUpdaterController` / `SPUUpdater` behind a C ABI:
  start, check, automatic-checks get/set, check interval, version, feed
  URL, last error. `package-macos-app.sh` compiles it at package time
  with `xcrun --sdk macosx clang -fobjc-arc -dynamiclib` into
  `Contents/Frameworks/LimniumSparkle.dylib` (universal when both Rust
  slices build). It is never linked into the Rust binary:
  `limnium-app/src/updater/sparkle.rs` loads it with `dlopen` from
  `Contents/MacOS/../Frameworks/`, with raw FFI isolated in one audited
  `unsafe` module (`unsafe_code` is denied workspace-wide except for this
  module's SAFETY-commented blocks). Dev builds and `cargo test` therefore
  work without Sparkle or Xcode.
- **Startup**: `updater::install` probes for the shim and starts the
  updater controller on the main thread via `SPUUpdater startUpdater:`
  (the error-returning entry point, so a misconfigured/unbundled run
  degrades instead of showing Sparkle's misconfiguration alert). Sparkle
  reads `SUFeedURL`, `SUPublicEDKey`, `SUEnableAutomaticChecks=true`, and
  `SUScheduledCheckInterval=604800` (weekly) from Info.plist;
  `SUAutomaticallyUpdate=false` keeps downloads/installs
  user-confirmed. Sparkle schedules the weekly background check and shows
  its standard update prompt/UI.
- **Menu**: **Limnium → Check for Updates…** invokes the updater
  controller's `checkForUpdates:` when the runtime is active.
- **Toggle**: **Settings → Updates** shows the live runtime status
  (Sparkle version, feed, automatic-check state) and an automatic weekly
  checks toggle backed by `SPUUpdater.automaticallyChecksForUpdates`.
  Sparkle persists that choice in the app's user defaults and reschedules
  its check cycle. Checks are opt-out: the default is on, matching
  `SUEnableAutomaticChecks=true` in Info.plist.
- **Fallback**: when the shim is absent (dev/test builds or `--no-sparkle`)
  or fails to load/start, app launch and `--self-test` still succeed and
  **Check for Updates…** opens
  `https://github.com/limnium/limnium/releases/latest` in the default
  browser. No automatic network requests are made without the embedded
  runtime.
- **Signing / preflight / self-test**: `package-macos-app.sh` signs every
  Mach-O inside `Contents/Frameworks` (the shims, Sparkle's `Autoupdate`,
  XPC services, `Updater.app`, and `Sparkle.framework` itself) inside-out
  with Hardened Runtime + Developer ID (or ad-hoc locally), then the
  helpers/main executable and the app seal. Ad-hoc signatures have no
  Team ID, so the local ad-hoc path adds
  `com.apple.security.cs.disable-library-validation` to a temporary copy
  of the entitlements (otherwise dyld rejects loading the in-bundle
  shims/framework into the hardened process); Developer ID builds keep
  the strict `packaging/macos/Limnium.entitlements` because every slice
  shares the same Team ID. `release-preflight.sh`
  requires `Sparkle.framework` + `LimniumSparkle.dylib` with
  `--require-sparkle`, checks the shim links Sparkle, checks universal
  slices for universal builds, requires `LimniumNotify.dylib`,
  `LimniumStatus.dylib`, `LimniumQuickLook.dylib`,
  `LimniumTrash.dylib`, `LimniumKeychain.dylib`,
  `LimniumPrivilege.dylib`, and `LimniumFileProviderDomain.dylib` (all
  universal when `--require-universal`), and audits all Mach-O
  dependencies with `otool -L`. `Limnium --self-test`
  verifies the Sparkle framework/shim when present (printing a note when
  Sparkle is absent, still passing) and requires
  `Contents/Frameworks/LimniumNotify.dylib`,
  `Contents/Frameworks/LimniumStatus.dylib`,
  `Contents/Frameworks/LimniumQuickLook.dylib`,
  `Contents/Frameworks/LimniumTrash.dylib`,
  `Contents/Frameworks/LimniumKeychain.dylib`,
  `Contents/Frameworks/LimniumPrivilege.dylib`, and
  `Contents/Frameworks/LimniumFileProviderDomain.dylib` in a bundle.
  `release-macos.sh` passes `--require-sparkle` by default
  (`SPARKLE_ALLOW_MISSING=1` restores optional packaging).
- **Privacy / air-gapped**: automatic checks are opt-out and can be turned
  off in Settings → Updates (persisted by Sparkle) or removed entirely by
  building with `--no-sparkle`. Manual checks request
  `https://www.limnium.org/updates/appcast.xml`; updates are never
  installed without confirmation (`SUAutomaticallyUpdate=false`), and
  nothing is uploaded.
- **End-to-end update test**: installing version N, publishing an N+1
  appcast entry signed with the owner's key, and verifying Sparkle
  prompts, installs, and relaunches is still a manual test: it requires
  the owner's `SPARKLE_EDDSA_PRIVATE_KEY` / matching `SUPublicEDKey`, a
  Developer ID signed + notarized build, and an interactive macOS
  session. It has not been run here. Local verification covered fetching
  + checksum-verifying Sparkle 2.11.0, an ad-hoc host-only packaged
  bundle (preflight + `--self-test`), the `--no-sparkle` fallback, the
  shim compiling (including a universal arm64+x86_64 compile) and loading
  into Sparkle, and appcast/`sign_update` parsing.

Manual end-to-end checklist (owner, once keys exist):

1. Generate the Ed25519 pair with Sparkle's `generate_keys`; store the
   private key as `SPARKLE_EDDSA_PRIVATE_KEY` and the public key as the
   `SPARKLE_PUBLIC_ED_KEY` variable (exact commands above).
2. Bump the workspace version on a PR and merge it; decide the version.
   Push the owner-only tag `vX.Y.Z` from the merged commit (or dispatch
   `release.yml` with `version=X.Y.Z` at the tag ref) and wait for the
   release workflow to finish. Verify its log shows signing, notarization
   and stapling with no `ad-hoc` warning.
3. Verify the published artifacts:

   ```sh
   shasum -a 256 -c SHA256SUMS
   gh attestation verify Limnium-X.Y.Z.dmg --repo limnium/limnium
   spctl -a -t exec -vv /Applications/Limnium.app
   xcrun stapler validate /Applications/Limnium.app
   codesign -dv --verbose=4 /Applications/Limnium.app
   xcrun stapler validate Limnium-X.Y.Z.dmg
   defaults read /Applications/Limnium.app/Contents/Info SUPublicEDKey
   defaults read /Applications/Limnium.app/Contents/Info SUFeedURL
   ```

   `spctl` must report accepted, `codesign` must show the Developer ID and
   Team ID, `SUPublicEDKey` must equal `SPARKLE_PUBLIC_ED_KEY`, and
   `SUFeedURL` must be `https://www.limnium.org/updates/appcast.xml`.
4. Download the release asset `appcast.xml` and publish it at
   `public/updates/appcast.xml` in the site repository (commands above);
   confirm `curl -fsSL https://www.limnium.org/updates/appcast.xml |
   xmllint --noout -` succeeds and the entry carries the new
   `sparkle:version`, `sparkle:edSignature`, `length`, and release notes.
5. Launch version N, choose **Limnium → Check for Updates…**, and verify
   Sparkle prompts, installs N+1, and relaunches the app.
6. Disable automatic checks in **Settings → Updates**, relaunch, and
   confirm the toggle stays off and no feed request is made; re-enable it
   and confirm the weekly schedule returns.
7. Update user-facing copy after a verified notarized release: the site
   download badge/body and verification commands (`src/data/download.ts`
   in `limnium/limnium.github.io`), the comparison packaging row
   (`src/data/comparisons.ts`), all 11 locale catalogs
   (`meta.download.description`, `download.lead`,
   `download.badge.signed`, and solution/compare limits that mention
   pending notarization), docs/getting-started pages, and the threat
   model's release-tags owner action; then close issue #198.

A workflow run without
   `SPARKLE_EDDSA_PRIVATE_KEY` should warn and skip the appcast step
   without failing.

## Native notification shim

macOS native alert notifications use a second Objective-C shim next to
Sparkle (see `docs/onboarding-alerts-diagnostics.md` §2):

- **Source**: `packaging/macos/notify/LimniumNotify.m` wraps
  `UNUserNotificationCenter` (with a legacy `NSUserNotificationCenter`
  fallback) behind a C ABI: `limnium_notify_abi_version`,
  `limnium_notify_available`, `limnium_notify_request_authorization`,
  `limnium_notify_post`, `limnium_notify_last_error`. Center work is
  marshalled to the main thread; authorization state is lock-protected;
  processes without a bundle identifier report unavailable instead of
  raising.
- **Packaging**: `scripts/package-macos-app.sh` compiles it with
  `xcrun --sdk macosx clang -fobjc-arc -dynamiclib -Wall` for the same
  host/universal `-arch` slices as the app and links only system
  frameworks (`Foundation`, `UserNotifications`) into
  `Contents/Frameworks/LimniumNotify.dylib`. It is built regardless of
  `--no-sparkle`. The generic inside-out signing loop signs it with the
  same Hardened Runtime flags; local ad-hoc builds add
  `com.apple.security.cs.disable-library-validation` so the hardened
  process can load the in-bundle dylib.
- **Runtime**: `limnium-app/src/notify.rs` `dlopen()`s
  `Contents/MacOS/../Frameworks/LimniumNotify.dylib`, verifies ABI 1,
  probes availability, requests authorization once at launch, and posts
  new daemon alerts once each (15 s poll, startup baseline, max 3 per
  poll, 200 remembered identities). Dev builds without the dylib show
  "native notifications unavailable"; Linux and Windows dispatch the
  same `notify` API to `linux_notify.rs` (`org.freedesktop.Notifications`
  over the session D-Bus) and `win_tray.rs` (WinRT
  `ToastNotificationManager` toast first, `Shell_NotifyIconW` `NIF_INFO`
  balloon fallback). `Settings → Alerts` has the persisted
  `native_notifications` toggle (default on) and a test button.
- **Preflight / self-test**: `release-preflight.sh` fails when
  `LimniumNotify.dylib` is missing (and when non-universal under
  `--require-universal`); `Limnium --self-test` checks it is present and
  non-empty; `release.yml` smoke also checks the file in the mounted
  DMG.
- **Manual verification**: the live macOS permission prompt and banner
  delivery were not exercised automatically (tests never post OS
  notifications); use the checklist in
  `docs/onboarding-alerts-diagnostics.md` §5 on a packaged bundle.

## Native menu-bar extra shim

The macOS menu-bar extra uses a third Objective-C shim next to Sparkle
and notifications (see `docs/onboarding-alerts-diagnostics.md` §2):

- **Source**: `packaging/macos/status/LimniumStatus.m` owns one
  `NSStatusItem` (`NSStatusBar systemStatusBar
  statusItemWithLength:NSVariableStatusItemLength`) with an `NSMenu`
  (disabled status line, Open Limnium, Back Up Now, Pause/Resume,
  separator, disabled progress line) behind a C ABI:
  `limnium_status_abi_version`, `limnium_status_available`,
  `limnium_status_create`, `limnium_status_destroy`,
  `limnium_status_update`, `limnium_status_take_action`,
  `limnium_status_last_error`. Menu callbacks enqueue bounded action
  codes (32-slot lock-protected queue; 1 open, 2 backup_now, 3
  toggle_pause); Open also calls `NSApp activateIgnoringOtherApps:YES`.
  AppKit work runs on the main thread and exceptions return negative
  codes instead of crashing.
- **Packaging**: `scripts/package-macos-app.sh` compiles it with
  `xcrun --sdk macosx clang -fobjc-arc -dynamiclib -Wall` for the same
  host/universal `-arch` slices and links only system frameworks
  (`Foundation`, `AppKit`) into
  `Contents/Frameworks/LimniumStatus.dylib`; the generic inside-out
  signing loop covers it like the other shims.
- **Runtime**: `limnium-app/src/statusbar.rs` `dlopen()`s
  `Contents/MacOS/../Frameworks/LimniumStatus.dylib`, verifies ABI 1,
  probes availability, and creates/destroys the status item from the
  persisted `menu_bar_status` preference (Settings → Alerts toggle;
  default on). The app polls actions every 1 s (bounded to 8 per poll)
  and refreshes title/status/tooltip/progress from `VaultStatus`: Open
  activates the app, Back Up Now sends `Request::Backup`, Pause/Resume
  sends `Request::PauseSchedule` (`limnium schedule --pause`/`--resume`;
  scheduled cycles and continuous triggers skip while paused, manual
  backups still run).
- **Preflight / self-test**: `release-preflight.sh` fails when
  `LimniumStatus.dylib` is missing (and when non-universal under
  `--require-universal`); `Limnium --self-test` checks it is present and
  non-empty; `release.yml` smoke also checks the file in the mounted
  DMG.
- **Manual verification**: tests never create real status items (pure
  helpers/prefs only); use the checklist in
  `docs/onboarding-alerts-diagnostics.md` §5 on a packaged bundle.

## Native Quick Look shim

Quick Look preview for live-disk and live duplicate rows uses a fourth
Objective-C shim (#137):

- **Source**: `packaging/macos/quicklook/LimniumQuickLook.m` hosts one
  `QLPreviewView` inside a reusable `NSPanel` behind a C ABI:
  `limnium_quicklook_abi_version`, `limnium_quicklook_available`,
  `limnium_quicklook_can_preview`, `limnium_quicklook_preview`,
  `limnium_quicklook_close`, `limnium_quicklook_last_error`. AppKit work
  is marshalled to the main thread; missing paths, unavailable Quick Look
  classes, and raised exceptions return negative codes with thread-local
  error text. Repeated `preview()` calls update the same panel; `close()`
  tears it down.
- **Packaging**: `scripts/package-macos-app.sh` compiles it with
  `xcrun --sdk macosx clang -fobjc-arc -dynamiclib -Wall` for the same
  host/universal `-arch` slices and links only system frameworks
  (`Foundation`, `AppKit`, `QuickLookUI`) into
  `Contents/Frameworks/LimniumQuickLook.dylib`; the generic inside-out
  signing loop covers it like the other shims.
- **Runtime**: `limnium-app/src/quicklook.rs` `dlopen()`s
  `Contents/MacOS/../Frameworks/LimniumQuickLook.dylib`, verifies ABI 1,
  and probes availability; `main.rs` starts it with the other runtimes.
  Dev builds without the dylib and non-macOS builds compile a graceful
  unavailable stub; the UI shows a toast when unavailable. Live-disk
  rows and live duplicate member rows carry the Quick Look button only
  after `resolve_live_path` / `resolve_live_member_path` accepts the
  path. Settings → Help & diagnostics shows the runtime summary.
- **Preflight / self-test**: `release-preflight.sh` fails when
  `LimniumQuickLook.dylib` is missing (and when non-universal under
  `--require-universal`); `Limnium --self-test` checks it is present and
  non-empty; `release.yml` smoke also checks the file in the mounted
  DMG.
- **Manual verification**: tests never open a real Quick Look panel;
  use the packaged-app checklist in `docs/design/app-ux.md` §6.7.

## Native Trash shim

Safe-cleanup execution on packaged macOS uses the native Trash shim
(#137) so moved files support Finder's Put Back:

- **Source**: `packaging/macos/trash/LimniumTrash.m` wraps
  `NSFileManager trashItemAtURL:resultingItemURL:error:` behind a C ABI:
  `limnium_trash_abi_version`, `limnium_trash_available`,
  `limnium_trash_move`, `limnium_trash_last_result`,
  `limnium_trash_last_error`. Exceptions are caught; each thread carries
  its own result/error buffers.
- **Packaging**: `scripts/package-macos-app.sh` compiles it with
  `xcrun --sdk macosx clang -fobjc-arc -dynamiclib -Wall` for the same
  host/universal `-arch` slices and links only `Foundation` into
  `Contents/Frameworks/LimniumTrash.dylib`; the generic signing loop
  covers it.
- **Runtime**: `limnium-core/src/trash.rs` (macOS cfg) `dlopen()`s
  `Contents/MacOS/../Frameworks/LimniumTrash.dylib` (also reachable from
  `Contents/Helpers/limnium{,d}`) and resolves the `NSFileManager`
  resulting Trash path for `CleanupMove.to`. When the shim is absent or
  fails, `execute_cleanup_plan` falls back to the legacy rename into
  `~/.Trash`. Linux uses the pure-Rust freedesktop.org Trash
  implementation in the same module (no shim); Windows uses the Recycle
  Bin through `SHFileOperationW` (`FOF_ALLOWUNDO`) when available,
  falling back to `--trash-dir`.
- **Preflight / self-test**: `release-preflight.sh` fails when
  `LimniumTrash.dylib` is missing (and when non-universal under
  `--require-universal`); `Limnium --self-test` checks it is present and
  non-empty; `release.yml` smoke also checks the file in the mounted
  DMG.
- **Manual verification**: tests use temp trash dirs and injected
  freedesktop env dirs (never the real user Trash); on a packaged bundle
  confirm a confirmed `reclaim execute` lands in `~/.Trash` and Finder's
  Put Back restores it.

## OS keychain shim

`keychain:SERVICE/ACCOUNT` credential references use the platform OS
keychain; on macOS this is the `LimniumKeychain.dylib` shim so the Cargo
build has no link-time dependency on Security.framework:

- **Source**: `packaging/macos/keychain/LimniumKeychain.m` wraps
  `SecItemCopyMatching` / `SecItemAdd` / `SecItemUpdate` /
  `SecItemDelete` for generic passwords behind a C ABI:
  `limnium_keychain_abi_version`, `limnium_keychain_get`,
  `limnium_keychain_free`, `limnium_keychain_set`,
  `limnium_keychain_delete`, `limnium_keychain_last_error`. New items use
  `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`; returned values are
  malloc'd, copied, and zeroed before free; each thread carries its own
  last-error buffer.
- **Packaging**: `scripts/package-macos-app.sh` compiles it with
  `xcrun --sdk macosx clang -fobjc-arc -dynamiclib -Wall` for the same
  host/universal `-arch` slices and links `Foundation` + `Security` into
  `Contents/Frameworks/LimniumKeychain.dylib`; the generic signing loop
  covers it.
- **Runtime**: `limnium-core/src/credentials.rs` (macOS cfg) `dlopen()`s
  `Contents/MacOS/../Frameworks/LimniumKeychain.dylib` (also reachable
  from `Contents/Helpers/limnium{,d}`) and verifies ABI 1. When the shim
  is absent (for example an unpackaged dev build) resolution returns an
  explicit keychain-unavailable error — there is no plaintext fallback.
  Linux uses the freedesktop.org Secret Service (`org.freedesktop.secrets`)
  over the session D-Bus via `zbus`; Windows uses Credential Manager
  (`CredReadW`/`CredWriteW`/`CredDeleteW`) through `windows` 0.58.
- **Preflight / self-test**: `release-preflight.sh` fails when
  `LimniumKeychain.dylib` is missing or does not link Security.framework
  (and when non-universal under `--require-universal`);
  `Limnium --self-test` checks it is present and non-empty;
  `release.yml` smoke also checks the file in the mounted DMG.
- **Manual verification**: automated tests use an in-memory keychain
  backend and never touch a real OS keychain; on a packaged bundle
  confirm `limnium secret set keychain:limnium-test/api --stdin` /
  `limnium secret delete keychain:limnium-test/api` round-trips and is
  visible to the matching OS keychain tool.

## Privilege shim (opt-in elevated scan, #160)

The **Scan as administrator…** action in the Live disk panel uses the
`LimniumPrivilege.dylib` shim so the Cargo build never links Authorization
Services:

- **Source**: `packaging/macos/privilege/LimniumPrivilege.m` requests
  `kAuthorizationRightExecute` through Authorization Services (the standard
  macOS administrator dialog) and runs one bundled helper with an explicit
  argv vector via `AuthorizationExecuteWithPrivileges` (no shell). C ABI:
  `limnium_privilege_abi_version`, `limnium_privilege_available`,
  `limnium_privilege_run`, `limnium_privilege_last_error`,
  `limnium_privilege_last_output`; ABI 1. A fresh `AuthorizationRef` is
  freed with `kAuthorizationFlagDestroyRights`; credentials are never
  logged or persisted.
- **Packaging**: `scripts/package-macos-app.sh` compiles it with
  `xcrun --sdk macosx clang -fobjc-arc -dynamiclib -Wall` for the same
  host/universal `-arch` slices and links `Foundation` + `Security` into
  `Contents/Frameworks/LimniumPrivilege.dylib`; the generic signing loop
  covers it. `release-preflight.sh` requires it, its Security.framework
  linkage, and universal slices under `--require-universal`;
  `Limnium --self-test` checks it is present and non-empty; `release.yml`
  smoke checks it in the mounted DMG.
- **Runtime**: `limnium-app/src/privilege.rs` (macOS cfg) `dlopen()`s
  `Contents/MacOS/../Frameworks/LimniumPrivilege.dylib`, verifies ABI 1, and
  runs `Contents/Helpers/limnium space scan --json-out <temp> … -- <path>`;
  the report is parsed into `SpaceScanReport`, the user-only temp dir is
  removed, and the app marks the result elevated (`space_scan_elevated` +
  badge). Dev builds and non-macOS builds report an unavailable error and
  hide the button; CLI parity is `sudo limnium space scan` on Linux/macOS
  and an Administrator terminal on Windows (docs/space-duplicates.md).
- **Manual verification**: on a packaged bundle scan a folder with
  permission-denied entries, click **Scan as administrator…**, cancel the
  dialog once (toast, previous results kept), then approve it (results
  replace the report and show the elevated badge); confirm no credentials
  are stored in Keychain/login items.

## Homebrew packaging

Templates (placeholders `__VERSION__`, `__SHA256__`, `__REVISION__` filled
by `scripts/update-homebrew-templates.py`):

- `packaging/homebrew-cask/limnium.rb` — cask `limnium`, canonical URL
  `https://github.com/limnium/limnium/releases/download/v#{version}/Limnium-#{version}.dmg`
  with `verified:`, `appcast "https://www.limnium.org/updates/appcast.xml"`,
  `auto_updates true`, `app "Limnium.app"`, macOS 14+, and a safe `zap`
  that only trashes caches/preferences/saved state — it **never touches
  vaults, keys, or `~/.limnium`** (default vault `~/.limnium/vault`).
- `packaging/homebrew-formula/limnium.rb` — CLI/daemon formula building
  `limnium` and `limniumd` from the release tag source with
  `cargo build --release --locked -p limnium-cli --bins`; `test` runs
  `limnium --version`, `limniumd --version`, and `limnium --help`.

Each release renders release-ready copies to
`dist/homebrew-cask/limnium.rb` and `dist/homebrew-formula/limnium.rb`
with the DMG SHA-256 (from `SHA256SUMS`) and the tag commit SHA, and
attaches them to the GitHub Release as `limnium-cask.rb` and
`limnium-formula.rb` (release asset names must be unique — rename back to
`limnium.rb` when copying into a tap).

**Owner submission only**: copy the rendered files into PRs against
`Homebrew/homebrew-cask` / `Homebrew/homebrew-core` yourself.
Automation and agents must not open pull requests against third-party
repositories (including Homebrew). Before submitting, run locally once a
signed release exists:

```sh
brew install --cask --no-quarantine packaging/homebrew-cask/limnium.rb
brew audit --cask --strict packaging/homebrew-cask/limnium.rb
brew install --build-from-source packaging/homebrew-formula/limnium.rb
brew test limnium
```

## Website / download page instructions

The site repository is separate and is **not edited from this repo**.
Use these instructions when updating it:

- **Download button**: point to the latest GitHub release DMG, resolved
  from `https://api.github.com/repos/limnium/limnium/releases/latest`:
  find the asset whose name ends with `.dmg` and use its
  `browser_download_url`; keep
  `https://github.com/limnium/limnium/releases/latest` as the fallback
  when the API call fails (same pattern as RNP's `website/index.html`).
- **Homebrew line**: `brew install --cask limnium` (link to the Homebrew
  cask once the owner's submission is accepted).
- **Update feed**: host the signed appcast at
  `https://www.limnium.org/updates/appcast.xml` (matching `SUFeedURL`) by
  deploying the `appcast.xml` release asset from each GitHub release.
- **Getting-started / installation page** should document:
  - `brew install --cask limnium`, or download the DMG from the latest
    release, open it, drag `Limnium` to `/Applications`, eject, launch.
  - macOS 14 or later; both the app and the DMG are signed with a
    Developer ID and notarized/stapled.
  - Gatekeeper verification:
    `spctl -a -t exec -vv /Applications/Limnium.app` and
    `shasum -a 256 -c SHA256SUMS` against the release asset.
  - Smoke check: `Limnium.app/Contents/MacOS/Limnium --self-test` and
    `Limnium.app/Contents/Helpers/limnium --version` (CLI/daemon helpers
    ship in `Contents/Helpers` inside the app bundle; the GUI is a client
    of `limniumd`).
  - Where the CLI/daemon formula lives (`brew install limnium` once
    accepted) and the privacy/update-setting note (auto-update checks are
    opt-out; disable for air-gapped use).

## Known limitations / follow-ups

- Apple notarization and stapling depend on owner-provided Developer ID
  and App Store Connect credentials; the local pipeline was exercised in
  ad-hoc/unsigned dry-run mode only.
- The Sparkle runtime is embedded and wired at runtime (see "Runtime
  integration and opt-out" above); the full end-to-end update
  prompt/install/relaunch test still needs owner signing keys
  (`SPARKLE_EDDSA_PRIVATE_KEY` + matching `SUPublicEDKey`) and an
  interactive macOS session, and has not been run here.
- The Homebrew templates need the first published release's SHA-256 and
  revision; submission to Homebrew is intentionally left to the owner.
- The site repository is not touched here; the instructions above are for
  the owner/site deploy.
- Linux and Windows artifacts are unsigned by a platform certificate
  (SHA-256 checksums + Sigstore build-provenance attestations only);
  platform signing (Linux repo/checksum signing, Windows Authenticode)
  is a follow-up; release tags remain owner-signed. The Linux release
  packaging, the GPUI Linux app build, the Windows packaging, and the
  Windows app build were authored without a local Linux/Windows host
  (checked locally by inspection, shell/YAML lint, a macOS `--skip-build`
  packaging smoke with stub binaries, and an MSVC-target `clippy`
  cross-check of `win_tray.rs` via a standalone Windows-target crate;
  the full workspace cross-build stops at `ring`'s C compile without
  MSVC headers); they are verified on CI by `app-linux.yml`, `app.yml`'s
  Windows job, `release-dry-run.yml` (Linux/Windows jobs), and the
  `release.yml` `linux-package` / `windows-package` jobs.
- `app-linux.yml` is informational (`continue-on-error: true`) until it
  has a green CI history; promote it to blocking once verified.
- GPUI exposes no tray/menu-bar-extra API (the Linux GPUI backend
  ignores `set_menus`); the native trays are the macOS
  `LimniumStatus.dylib` shim, the Linux pure-Rust `StatusNotifierItem`
  service (`tray.rs`, needs a session bus + tray host), and the Windows
  `win_tray.rs` notification-area tray (needs the Explorer shell
  taskbar). Native alert notifications are delivered on all three
  platforms (macOS shim, Linux `org.freedesktop.Notifications` needing a
  desktop notification daemon, Windows WinRT toast with an `NIF_INFO`
  balloon fallback, both needing the Explorer shell and the fallback
  additionally needing the tray enabled); Quick Look remains
  macOS-only. The Windows Recycle Bin move-to-Trash (`SHFileOperationW`)
  has no programmatic undo; explicit `--trash-dir` stays available.
- The Windows service uses `sc.exe`; `limniumd --service-run` hosts the
  SCM dispatcher handshake (`StartServiceCtrlDispatcherW`, #165) and
  reports `SERVICE_RUNNING` once the vault is open and the named-pipe
  IPC endpoint is live, so `sc query` shows RUNNING and
  STOP/SHUTDOWN stop the daemon gracefully
  (`limnium-cli/src/service.rs`).
- Linux `.deb` output depends on `dpkg-deb` and `.rpm` output depends on
  `rpmbuild` (each skipped gracefully with a note when absent); the
  Windows MSI depends on WiX `candle.exe`/`light.exe` (skipped gracefully
  with a warning when absent); the Linux `.AppImage` depends on
  `appimagetool` (downloaded in the release workflow; skipped gracefully
  with guidance when absent, best-effort reproducible).

## Distribution, appliance, and marketplace (issue #305)

See `docs/distribution.md` for the complete cross-platform packaging
matrix (including the Windows MSIX manifest in `packaging/msix/`, the
headless container in `packaging/docker/`, the Helm chart in
`packaging/helm/limnium/`, and the Ansible playbook in
`packaging/ansible/`), the deterministic SBOM generator
(`scripts/generate-sbom.py`), and `docs/marketplace.md` for the exact
owner-gated steps for app stores, package managers, GHCR, and cloud
marketplaces. All signing keys, notarization, store submissions, and
version/tag decisions remain the owner's.
