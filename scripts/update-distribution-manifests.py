#!/usr/bin/env python3
"""Render the Scoop, Chocolatey, and winget manifest templates for a
release (#213).

The templates under packaging/{scoop,chocolatey,winget} carry
``__VERSION__``, ``__SHA256__``, and (winget only) ``__PRODUCT_CODE__``
placeholders. This script fills them from the packaged artifacts and writes
the rendered copies to ``<output-dir>/{scoop,chocolatey,winget}`` plus a
README listing the owner-gated submission steps (every one of these is a
third-party repository; see docs/release.md).

Usage:
    scripts/update-distribution-manifests.py --version X.Y.Z \
        --zip dist/limnium-X.Y.Z-x86_64-windows.zip \
        [--msi dist/limnium-X.Y.Z-x86_64.msi] [--msi-product-code '{...}'] \
        --output-dir dist/distribution-manifests
"""

from __future__ import annotations

import argparse
import hashlib
import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PACKAGING = REPO_ROOT / "packaging"

SUBMISSIONS = """# Limnium {version} distribution manifests

Rendered from the release artifacts. Every destination below is a
third-party repository, so submission is an owner action
(docs/release.md, "Third-party package manifests").

| Directory | Target | Notes |
|---|---|---|
| `scoop/limnium.json` | `limnium/scoop-bucket` (our bucket) | commit the file as `bucket/limnium.json` |
| `chocolatey/` | community.chocolatey.org | `choco pack` then `choco push`; `--msi-product-code` not needed |
| `winget/` | `microsoft/winget-pkgs` | move the three files under `manifests/l/limnium/limnium/{version}/` |

Placeholders left in a file mean the release did not produce the artifact
it needs (for example no MSI when WiX was unavailable on the runner); fill
them by hand before submitting.
"""


def sha256_of(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def render_tree(source: pathlib.Path, dest: pathlib.Path, values: dict[str, str]) -> list[str]:
    rendered: list[str] = []
    for path in sorted(source.rglob("*")):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        for key, value in values.items():
            text = text.replace(key, value)
        out = dest / path.relative_to(source)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        rendered.append(str(out))
    return rendered


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", required=True, help="release version X.Y.Z")
    parser.add_argument("--zip", required=True, type=pathlib.Path, help="Windows zip artifact")
    parser.add_argument("--msi", type=pathlib.Path, default=None, help="Windows MSI artifact")
    parser.add_argument(
        "--msi-product-code",
        default=None,
        help="MSI ProductCode (GUID) for the winget installer manifest",
    )
    parser.add_argument("--output-dir", required=True, type=pathlib.Path)
    args = parser.parse_args()

    if not args.zip.is_file():
        print(f"error: zip not found: {args.zip}", file=sys.stderr)
        return 1
    msi_sha = sha256_of(args.msi) if args.msi and args.msi.is_file() else "__SHA256__"
    if msi_sha == "__SHA256__":
        print("warning: no MSI given; Chocolatey and winget manifests keep the __SHA256__ placeholder", file=sys.stderr)

    zip_values = {"__VERSION__": args.version, "__SHA256__": sha256_of(args.zip)}
    msi_values = {
        "__VERSION__": args.version,
        "__SHA256__": msi_sha,
        "__PRODUCT_CODE__": args.msi_product_code or "__PRODUCT_CODE__",
    }
    out = args.output_dir
    written = []
    written += render_tree(PACKAGING / "scoop", out / "scoop", zip_values)
    written += render_tree(PACKAGING / "chocolatey", out / "chocolatey", msi_values)
    written += render_tree(PACKAGING / "winget", out / "winget", msi_values)
    (out / "README.md").write_text(SUBMISSIONS.format(version=args.version), encoding="utf-8")
    for path in written:
        print(f"rendered {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
