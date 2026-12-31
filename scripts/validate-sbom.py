#!/usr/bin/env python3
"""Validate a CycloneDX JSON SBOM (release `syft` output or `scripts/sbom.py`).

Checks the structural invariants Limnium relies on for its supply-chain
evidence:

* `bomFormat` is `CycloneDX`, `specVersion` is 1.4/1.5/1.6, `version` >= 1;
* `components` is a non-empty list; every component has a valid `type`,
  non-empty `name` and `version`, and a unique `bom-ref`/`purl`;
* `purl` values start with `pkg:`; license entries are well-formed
  (`license.id`/`license.name` or `expression`);
* `dependencies` reference only components that exist and are unique.

Usage:
    scripts/validate-sbom.py sbom.cyclonedx.json
    scripts/validate-sbom.py --require-crate limnifs-core sbom.cyclonedx.json
    scripts/validate-sbom.py --self-test
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import sys

SPEC_VERSIONS = {"1.4", "1.5", "1.6"}
COMPONENT_TYPES = {
    "application",
    "framework",
    "library",
    "container",
    "operating-system",
    "device",
    "firmware",
    "file",
    "platform",
    "device-driver",
    "machine-learning-model",
    "data",
    "cryptographic-asset",
}


def validate_document(doc: object, require_crates: list[str] | None = None) -> list[str]:
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["document must be a JSON object"]
    if doc.get("bomFormat") != "CycloneDX":
        errors.append(f"bomFormat must be 'CycloneDX', got {doc.get('bomFormat')!r}")
    if doc.get("specVersion") not in SPEC_VERSIONS:
        errors.append(f"specVersion must be one of {sorted(SPEC_VERSIONS)}, got {doc.get('specVersion')!r}")
    version = doc.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        errors.append("version must be an integer >= 1")

    metadata = doc.get("metadata")
    if metadata is not None and not isinstance(metadata, dict):
        errors.append("metadata must be an object")
    if isinstance(metadata, dict):
        timestamp = metadata.get("timestamp")
        if timestamp is not None:
            if not isinstance(timestamp, str):
                errors.append("metadata.timestamp must be a string")
            else:
                try:
                    dt.datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
                except ValueError:
                    errors.append(f"metadata.timestamp is not ISO-8601: {timestamp!r}")
        root = metadata.get("component")
        if root is not None:
            if not isinstance(root, dict):
                errors.append("metadata.component must be an object")
            else:
                if root.get("type") not in COMPONENT_TYPES:
                    errors.append(f"metadata.component.type is invalid: {root.get('type')!r}")
                if not isinstance(root.get("name"), str) or not root.get("name"):
                    errors.append("metadata.component.name must be a non-empty string")

    components = doc.get("components")
    refs: set[str] = set()
    if isinstance(metadata, dict) and isinstance(metadata.get("component"), dict):
        root_ref = metadata["component"].get("bom-ref")
        if isinstance(root_ref, str) and root_ref:
            refs.add(root_ref)
    names: set[str] = set()
    if not isinstance(components, list) or not components:
        errors.append("components must be a non-empty list")
        components = []
    for index, component in enumerate(components):
        where = f"components[{index}]"
        if not isinstance(component, dict):
            errors.append(f"{where} must be an object")
            continue
        comp_type = component.get("type")
        if comp_type not in COMPONENT_TYPES:
            errors.append(f"{where}.type is invalid: {comp_type!r}")
        name = component.get("name")
        if not isinstance(name, str) or not name.strip():
            errors.append(f"{where}.name must be a non-empty string")
        else:
            names.add(name.lower())
        comp_version = component.get("version")
        if not isinstance(comp_version, str) or not comp_version.strip():
            errors.append(f"{where}.version must be a non-empty string")
        bom_ref = component.get("bom-ref")
        purl = component.get("purl")
        if bom_ref is not None and (not isinstance(bom_ref, str) or not bom_ref.strip()):
            errors.append(f"{where}.bom-ref must be a non-empty string")
        if purl is not None:
            if not isinstance(purl, str) or not purl.startswith("pkg:"):
                errors.append(f"{where}.purl must start with 'pkg:'")
        if not bom_ref and not purl:
            errors.append(f"{where} must have a bom-ref or purl")
        ref = bom_ref or purl
        if isinstance(ref, str) and ref:
            if ref in refs:
                errors.append(f"{where} duplicates bom-ref {ref!r}")
            refs.add(ref)
        licenses = component.get("licenses")
        if licenses is not None:
            if not isinstance(licenses, list):
                errors.append(f"{where}.licenses must be a list")
            else:
                for lic_index, entry in enumerate(licenses):
                    lic_where = f"{where}.licenses[{lic_index}]"
                    if not isinstance(entry, dict):
                        errors.append(f"{lic_where} must be an object")
                        continue
                    has_license = isinstance(entry.get("license"), dict)
                    has_expression = isinstance(entry.get("expression"), str) and bool(entry["expression"].strip())
                    if has_license == has_expression:
                        errors.append(f"{lic_where} must have exactly one of license or expression")
                    elif has_license:
                        lic = entry["license"]
                        if not (isinstance(lic.get("id"), str) and lic["id"].strip()) and not (
                            isinstance(lic.get("name"), str) and lic["name"].strip()
                        ):
                            errors.append(f"{lic_where}.license must have id or name")

    dependencies = doc.get("dependencies")
    if dependencies is not None:
        if not isinstance(dependencies, list):
            errors.append("dependencies must be a list")
        else:
            seen_refs: set[str] = set()
            for index, entry in enumerate(dependencies):
                where = f"dependencies[{index}]"
                if not isinstance(entry, dict):
                    errors.append(f"{where} must be an object")
                    continue
                ref = entry.get("ref")
                if not isinstance(ref, str) or not ref:
                    errors.append(f"{where}.ref must be a non-empty string")
                    continue
                if ref in seen_refs:
                    errors.append(f"{where} duplicates dependency ref {ref!r}")
                seen_refs.add(ref)
                if ref not in refs:
                    errors.append(f"{where}.ref {ref!r} is not a known component")
                depends_on = entry.get("dependsOn", [])
                if not isinstance(depends_on, list):
                    errors.append(f"{where}.dependsOn must be a list")
                    continue
                for dep in depends_on:
                    if not isinstance(dep, str) or dep not in refs:
                        errors.append(f"{where}.dependsOn references unknown component {dep!r}")

    for crate in require_crates or []:
        if crate.lower() not in names:
            errors.append(f"required crate {crate!r} is missing from components")
    return errors


def minimal_document() -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": "2026-01-01T00:00:00Z",
            "component": {"type": "application", "bom-ref": "app", "name": "limnium", "version": "0.1.0"},
        },
        "components": [
            {
                "type": "library",
                "bom-ref": "pkg:cargo/serde@1.0.0",
                "name": "serde",
                "version": "1.0.0",
                "purl": "pkg:cargo/serde@1.0.0",
                "licenses": [{"expression": "MIT OR Apache-2.0"}],
            }
        ],
        "dependencies": [{"ref": "pkg:cargo/serde@1.0.0"}],
    }


def self_test() -> int:
    import copy

    ok = validate_document(minimal_document(), ["serde"])
    if ok:
        print("self-test: valid document rejected: " + "; ".join(ok), file=sys.stderr)
        return 1

    cases = []
    bad = copy.deepcopy(minimal_document())
    bad["bomFormat"] = "SPDX"
    cases.append(("wrong bomFormat", bad))
    bad = copy.deepcopy(minimal_document())
    bad["components"] = []
    cases.append(("empty components", bad))
    bad = copy.deepcopy(minimal_document())
    bad["components"][0]["bom-ref"] = "app"
    cases.append(("duplicate bom-ref", bad))
    bad = copy.deepcopy(minimal_document())
    bad["components"][0]["purl"] = "serde"
    cases.append(("bad purl", bad))
    bad = copy.deepcopy(minimal_document())
    bad["dependencies"][0]["dependsOn"] = ["pkg:cargo/missing@1"]
    cases.append(("unknown dependency", bad))
    bad = copy.deepcopy(minimal_document())
    bad["components"][0]["licenses"] = [{"expression": "MIT", "license": {"id": "MIT"}}]
    cases.append(("ambiguous license", bad))

    for label, doc in cases:
        if not validate_document(doc):
            print(f"self-test: expected failure for {label}", file=sys.stderr)
            return 1
    if not validate_document(minimal_document(), ["missing-crate"]):
        print("self-test: missing required crate accepted", file=sys.stderr)
        return 1
    print("validate-sbom.py self-test: ok")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("path", nargs="?", type=pathlib.Path, help="CycloneDX JSON file")
    parser.add_argument("--require-crate", action="append", default=[], help="require a component name")
    parser.add_argument("--self-test", action="store_true", help="run built-in checks and exit")
    args = parser.parse_args()

    if args.self_test:
        return self_test()
    if not args.path:
        parser.error("a CycloneDX JSON path is required (or --self-test)")
    try:
        doc = json.loads(args.path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"error: cannot read {args.path}: {exc}", file=sys.stderr)
        return 1
    errors = validate_document(doc, args.require_crate)
    if errors:
        print(f"{args.path}: INVALID ({len(errors)} error(s))", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    components = doc.get("components", [])
    print(f"{args.path}: valid CycloneDX {doc.get('specVersion')} SBOM, {len(components)} component(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
