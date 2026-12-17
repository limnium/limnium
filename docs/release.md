# Releasing Limnium on macOS

This document covers the direct-distribution macOS release pipeline for
issues #99–#104: packaging `Limnium.app`, Developer ID signing and
notarization, the DMG + checksums, the GitHub release workflow, the
Homebrew cask/formula templates, reproducible builds, and the Sparkle 2
update feed.

The pipeline is a Cargo/GPUI port of RNP for Mail's direct-distribution
scripts (`release-direct.sh`, `release-preflight.sh`,
`reproduce-release.sh`, `release.yml`).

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
    Frameworks/                        Sparkle.framework when provided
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
| `scripts/package-macos-app.sh` | Build universal release binaries, assemble `Limnium.app`, render Info.plist, embed/sign Sparkle if supplied, codesign, run `Limnium --self-test`. |
| `scripts/release-preflight.sh <app>` | Local audit: plist keys, entitlements/privacy lint, icon, helpers, `codesign --verify --deep --strict`, Hardened Runtime flag, `otool -L` audit, Sparkle presence, informational `spctl`. |
| `scripts/release-macos.sh` | Package -> preflight -> notarize+staple app -> DMG (create-dmg or hdiutil with Applications link) -> notarize+staple DMG -> `spctl` -> `SHA256SUMS`. `--dry-run` prints the plan without writing anything. |
| `scripts/ci-release-dry-run.sh` | No-secret dry-run used by PR CI: plan + ad-hoc package + DMG + preflight + checksum verification. |
| `scripts/reproduce-release.sh <tag>` | Rebuild a release from its tag and compare unsigned Mach-O slices against the published DMG. |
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
- Runner: `macos-15` with the stable Rust toolchain + both Apple targets,
  Cargo cache, and (when present) a selected `Xcode_16.4.app`; falls back
  to the runner default with a notice.
- Job `build-and-release`:
  1. detects signing/notary secrets (missing => `::warning::`, ad-hoc build,
     no notarization — safe fork/no-secret path),
  2. imports the `.p12` with `Apple-Actions/import-codesign-certs@v7` and
     decodes the `.p8` from base64,
  3. installs `create-dmg` (optional; `hdiutil` fallback if unavailable)
     and runs `scripts/release-macos.sh`,
  4. generates a CycloneDX SBOM (`syft dir:. -o cyclonedx-json`),
  5. renders the Homebrew templates from `SHA256SUMS` + tag commit SHA,
  6. creates or updates the GitHub Release with `Limnium-X.Y.Z.dmg`,
     `SHA256SUMS`, `sbom.cyclonedx.json`, and the rendered Homebrew files
     (`gh release create --generate-notes --verify-tag` or `gh release
     upload --clobber`),
  7. signs the DMG with Sparkle's `sign_update` and uploads the updated
     `appcast.xml` as a release asset (skipped with a warning when
     `SPARKLE_EDDSA_PRIVATE_KEY` is unset).
- Job `smoke-test` (`needs: build-and-release`): downloads only
  `Limnium-X.Y.Z.dmg` + `SHA256SUMS` via `gh release download`, verifies
  `shasum -a 256 -c SHA256SUMS`, mounts the DMG with `hdiutil attach`,
  asserts `spctl -a -t exec -vv` when the app carries a Developer ID
  signature (ad-hoc fork builds warn and skip), runs
  `Limnium.app/Contents/MacOS/Limnium --self-test`,
  `Contents/Helpers/limnium --version`, `Contents/Helpers/limniumd
  --version`, `Contents/Helpers/limnium --help`, and detaches.
- Releases only ever publish from this workflow's tag/dispatch trigger;
  PRs never trigger it.

### PR dry-run (`.github/workflows/release-dry-run.yml`)

Runs `scripts/ci-release-dry-run.sh` on pull requests touching packaging,
scripts, workflows, or the crates — with no Apple secrets. It packages an
ad-hoc signed universal app + DMG, runs the preflight audit, and verifies
`SHA256SUMS`. It uploads the dry-run DMG/checksums as a workflow artifact
and never publishes a release. `continue-on-error: true` keeps it
informational while the pipeline beds in; make it required once stable.

## Reproducible builds

`scripts/release-macos.sh` and `scripts/package-macos-app.sh` build with:

- `--locked` (no lockfile drift),
- the toolchain from `rust-toolchain.toml` (`stable`, MSRV 1.85 for the
  engine crates),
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
`packaging/appcast/appcast.xml`; it downloads Sparkle's `sign_update`
tool (pinned `SPARKLE_VERSION`, currently 2.11.0), writes
`SPARKLE_EDDSA_PRIVATE_KEY` to a temporary key file, signs
`Limnium-X.Y.Z.dmg`, updates the appcast with the returned
`edSignature` + `length` + GitHub-generated release notes, and uploads
`dist/appcast.xml` as a release asset. If the secret is absent the step
warns and skips gracefully.

Owner setup (one-time):

1. Run Sparkle's `generate_keys` (from the Sparkle release tools) to create
   the Ed25519 key pair.
2. Store the private key as the `SPARKLE_EDDSA_PRIVATE_KEY` secret.
3. Set the repository variable `SPARKLE_PUBLIC_ED_KEY` to the public key
   (or pass `--sparkle-public-key` locally) so packed apps carry the real
   `SUPublicEDKey`.
4. Deploy the `appcast.xml` release asset to
   `https://www.limnium.org/updates/appcast.xml` in the site repository
   (the site repository is not part of this repo; the workflow does not
   push to it).

### Current runtime status and opt-out

- **Implemented**: Info.plist Sparkle keys, appcast template, signature
  step (with graceful missing-secret skip), app-side **Check for Updates…**
  menu item (`limnium-app/src/updater.rs`, bound to the app menu, with
  `Quit Limnium` on Cmd-Q). While the Sparkle framework is not embedded,
  the menu action opens the public releases page
  (`https://github.com/limnium/limnium/releases/latest`) in the browser.
- **Not yet embedded**: `Sparkle.framework` is a prebuilt universal
  macOS framework plus Swift/Objective-C `SPUStandardUpdaterController`
  shim; embedding it requires Xcode/Swift tooling and the Sparkle binary
  that are not available in this environment (there is no Xcode project
  in this Cargo workspace). The packaging pipeline is ready for it:
  place `Sparkle.framework` at `packaging/macos/Sparkle.framework` (or
  pass `--sparkle-framework` / `SPARKLE_FRAMEWORK`), and
  `package-macos-app.sh` copies it to `Contents/Frameworks/` and signs
  its nested XPC services/helper apps + framework inside-out;
  `release-preflight.sh --require-sparkle` audits its presence. Then wire
  the menu action and a weekly timer to the Sparkle updater controller.
- **Privacy / air-gapped**: update checks are opt-out (`SUEnableAutomaticChecks`
  true by default; `SUAutomaticallyUpdate` false). Without the Sparkle
  runtime embedded the app makes no automatic network requests at all;
  users can set `SUEnableAutomaticChecks` to `false` (or disable
  automatic checks in Sparkle's UI once embedded) to stay fully
  air-gapped. Manual checks only open the release page.
- **End-to-end update test** (install N, publish N+1 appcast, verify
  Sparkle prompt/install/relaunch) is a manual test that requires the
  embedded runtime and owner signing keys; it has not been run here.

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
(uploaded as release assets) with the DMG SHA-256 (from `SHA256SUMS`)
and the tag commit SHA.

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
- The Sparkle runtime (`Sparkle.framework` + Swift/ObjC shim) is not
  embedded yet (see "Current runtime status" above); the appcast feed,
  signing step, and app-side menu action are in place.
- The Homebrew templates need the first published release's SHA-256 and
  revision; submission to Homebrew is intentionally left to the owner.
- The site repository is not touched here; the instructions above are for
  the owner/site deploy.
