#!/usr/bin/env python3
"""Render release-ready Homebrew cask/formula templates.

Reads packaging/homebrew-cask/limnium.rb and packaging/homebrew-formula/limnium.rb,
substitutes the release version, DMG SHA-256, and tag commit revision, and
writes copies under <output-dir>/homebrew-cask/limnium.rb and
<output-dir>/homebrew-formula/limnium.rb (uploaded by the release workflow and
ready for the owner to submit to Homebrew — automation must not open
third-party PRs).

Example:

    scripts/update-homebrew-templates.py \
        --version 0.1.0 \
        --sha256 <64-hex> \
        --revision <tag-commit-sha> \
        --output-dir dist
"""

import argparse
import os
import re
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASK_TEMPLATE = os.path.join(
    REPO_ROOT, "packaging", "homebrew-cask", "limnium.rb"
)
FORMULA_TEMPLATE = os.path.join(
    REPO_ROOT, "packaging", "homebrew-formula", "limnium.rb"
)
PLACEHOLDER_RE = re.compile(r"__[A-Z0-9_]+__")


def render(template_path, version, sha256, revision):
    with open(template_path, encoding="utf-8") as fh:
        text = fh.read()
    text = text.replace("__VERSION__", version)
    text = text.replace("__SHA256__", sha256)
    text = text.replace("__REVISION__", revision)
    leftover = sorted(set(PLACEHOLDER_RE.findall(text)))
    if leftover:
        sys.exit(
            "error: %s still contains placeholder(s): %s"
            % (template_path, ", ".join(leftover))
        )
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="Release version, x.y.z")
    parser.add_argument("--sha256", required=True, help="SHA-256 of Limnium-<version>.dmg")
    parser.add_argument(
        "--revision", required=True, help="Git commit SHA of the release tag"
    )
    parser.add_argument(
        "--output-dir",
        default=os.path.join(REPO_ROOT, "dist"),
        help="Directory that receives homebrew-cask/ and homebrew-formula/",
    )
    args = parser.parse_args()

    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?", args.version):
        sys.exit("error: --version %r is not x.y.z SemVer" % args.version)
    if not re.fullmatch(r"[0-9a-f]{64}", args.sha256):
        sys.exit("error: --sha256 must be 64 lowercase hex characters")
    if not re.fullmatch(r"[0-9a-f]{7,40}", args.revision):
        sys.exit("error: --revision must be a git commit SHA (7-40 hex characters)")

    out_dir = os.path.abspath(args.output_dir)
    targets = [
        (CASK_TEMPLATE, os.path.join(out_dir, "homebrew-cask", "limnium.rb")),
        (FORMULA_TEMPLATE, os.path.join(out_dir, "homebrew-formula", "limnium.rb")),
    ]
    for template_path, output_path in targets:
        if not os.path.isfile(template_path):
            sys.exit("error: missing Homebrew template: %s" % template_path)
        rendered = render(template_path, args.version, args.sha256, args.revision)
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(rendered)
        print("wrote %s" % output_path)


if __name__ == "__main__":
    sys.exit(main())
