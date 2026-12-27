# frozen_string_literal: true
#
# Homebrew formula template for the Limnium CLI (`limnium`) and daemon
# (`limniumd`). Builds from the release tag source. The GUI app is the
# cask in packaging/homebrew-cask/limnium.rb.
#
# On each release the GitHub workflow fills the version and tag commit
# revision and writes a release-ready copy to
# dist/homebrew-formula/limnium.rb:
#
#   scripts/update-homebrew-templates.py --version X.Y.Z \
#       --sha256 <dmg-sha256> --revision <tag-commit-sha> --output-dir dist
#
# SUBMISSION IS OWNER-GATED: copy the rendered file into a PR against
# Homebrew/homebrew-core yourself. Agent automation must never open pull
# requests against third-party repositories (see docs/release.md).
#
# Local test:
#   brew install --build-from-source packaging/homebrew-formula/limnium.rb
#   brew test limnium

class Limnium < Formula
  desc "Backup and multi-tier access CLI and daemon — the place of the lake"
  homepage "https://github.com/limnium/limnium"
  url "https://github.com/limnium/limnium.git",
      tag:      "v__VERSION__",
      revision: "__REVISION__"
  license "Apache-2.0"

  head "https://github.com/limnium/limnium.git", branch: "main"

  # Workspace MSRV is Rust 1.85 (rust-toolchain.toml pins stable).
  depends_on "rust" => :build
  depends_on :macos

  def install
    system "cargo", "build", "--release", "--locked", "-p", "limnium-cli", "--bins"
    bin.install "target/release/limnium"
    bin.install "target/release/limniumd"

    # Completions and man pages come from the binary's own clap tree (#213).
    generate_completions_from_executable(bin/"limnium", "completions", "--shell")
    (buildpath/"man1").mkpath
    system bin/"limnium", "man", "--out", buildpath/"man1"
    man1.install Dir[buildpath/"man1/*.1"]
  end

  test do
    assert_match "limnium", shell_output("#{bin}/limnium --version")
    assert_match "limniumd", shell_output("#{bin}/limniumd --version")
    assert_match "limnium", shell_output("#{bin}/limnium --help")
  end
end
