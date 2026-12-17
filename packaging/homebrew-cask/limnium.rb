# frozen_string_literal: true
#
# Homebrew Cask template for Limnium.
#
# Source of truth: packaging/homebrew-cask/limnium.rb in limnium/limnium.
# On each release the GitHub workflow fills version + sha256 from the
# signed DMG and writes a release-ready copy to
# dist/homebrew-cask/limnium.rb:
#
#   scripts/update-homebrew-templates.py --version X.Y.Z \
#       --sha256 <dmg-sha256> --revision <tag-commit-sha> --output-dir dist
#
# SUBMISSION IS OWNER-GATED: copy the rendered file into a PR against
# Homebrew/homebrew-cask yourself. Agent automation must never open
# pull requests against third-party repositories (see docs/release.md).
#
# Local test once a release DMG exists:
#   brew install --cask --no-quarantine packaging/homebrew-cask/limnium.rb
#   brew audit --cask packaging/homebrew-cask/limnium.rb

cask "limnium" do
  version "__VERSION__"
  sha256 "__SHA256__"

  # Signed + notarized DMG from the project's GitHub releases. Keep the
  # canonical upstream URL — brew audit rejects mirrors here.
  url "https://github.com/limnium/limnium/releases/download/v#{version}/Limnium-#{version}.dmg",
      verified: "github.com/limnium/limnium/"
  appcast "https://www.limnium.org/updates/appcast.xml"
  homepage "https://limnium.org/"

  name "Limnium"
  desc "Backup and multi-tier access — the place of the lake"
  long_description <<~DESC
    Limnium is a backup and multi-tier access system for macOS: sub-file
    deduplication, Merkle-verified integrity with parity repair, client-side
    encryption, and random-access restore of any file from any snapshot.

    The desktop app is a client of the resident limniumd daemon; the CLI
    helpers `limnium` and `limniumd` ship inside Limnium.app/Contents/Helpers.
    The GUI's CLI/daemon counterpart is available via the homebrew-formula
    template in packaging/homebrew-formula/limnium.rb.
  DESC

  # Sparkle owns post-install updates; tell brew not to manage them.
  auto_updates true
  depends_on macos: ">= :sonoma"

  app "Limnium.app"

  # IMPORTANT: never touch user data on uninstall. Limnium vaults, keys,
  # and daemon configuration live under ~/.limnium (default vault:
  # ~/.limnium/vault). Deleting them is irreversible data loss, so `zap`
  # only removes app preferences, caches, and saved state. Do NOT add
  # ~/.limnium, any vault path, key, or identity file here.
  zap trash: [
    "~/Library/Caches/com.limnium.Limnium",
    "~/Library/Preferences/com.limnium.Limnium.plist",
    "~/Library/Saved Application State/com.limnium.Limnium.savedState",
  ]
end
