#!/usr/bin/env python3
"""Deterministic CycloneDX SBOM generator for the Limnium workspace.

Builds a CycloneDX 1.5 JSON document from `cargo metadata --locked`: every
workspace member and resolved dependency, with licenses, purls, and the
resolved dependency graph. The output is byte-deterministic for the same
lockfile and metadata (components, dependencies, and JSON keys are
sorted; no timestamps are emitted unless `--timestamp` or
`SOURCE_DATE_EPOCH` is set).

The release workflow uses `syft` for the full release SBOM and validates
it with `scripts/validate-sbom.py`; this generator gives PRs, dry-runs,
and offline verification a dependency-free, reproducible SBOM built from
Cargo's own metadata.

Usage:
    scripts/sbom.py --out sbom.cyclonedx.json
    scripts/sbom.py --metadata metadata.json --out sbom.cyclonedx.json
    scripts/sbom.py --self-test
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import subprocess
import sys
import urllib.parse

SCHEMA_VERSION = "1.5"
TOOL_NAME = "limnium-sbom"
TOOL_VERSION = "1"
ALLOWED_COMPONENT_TYPES = {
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


def purl_for(name: str, version: str) -> str:
    return "pkg:cargo/{}@{}".format(
        urllib.parse.quote(name, safe=""),
        urllib.parse.quote(version, safe=".-_"),
    )


def timestamp_from_env() -> str | None:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if not epoch:
        return None
    try:
        seconds = int(epoch)
    except ValueError:
        return None
    moment = dt.datetime.fromtimestamp(seconds, tz=dt.timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def license_entries(package: dict) -> list:
    expression = package.get("license")
    if expression:
        return [{"expression": expression}]
    license_file = package.get("license_file")
    if license_file:
        return [{"license": {"name": license_file}}]
    return []


def build_sbom(metadata: dict, timestamp: str | None = None) -> dict:
    packages = metadata.get("packages", [])
    by_id = {package["id"]: package for package in packages}
    members = set(metadata.get("workspace_members", []))
    resolve = metadata.get("resolve") or {}
    nodes = resolve.get("nodes") or []
    graph_ids = {node["id"] for node in nodes if node.get("id") in by_id} or set(by_id)

    components = []
    ref_for_id = {}
    for package in packages:
        if package["id"] not in graph_ids:
            continue
        name = package["name"]
        version = package["version"]
        bom_ref = purl_for(name, version)
        if package["id"] in members:
            comp_type = "application" if package.get("targets") and any(
                "bin" in target.get("kind", []) for target in package.get("targets", [])
            ) else "library"
        else:
            comp_type = "library"
        component = {
            "type": comp_type,
            "bom-ref": bom_ref,
            "name": name,
            "version": version,
            "purl": bom_ref,
            "properties": [
                {"name": "limnium:workspace-member", "value": "true" if package["id"] in members else "false"},
            ],
        }
        source = package.get("source")
        if source:
            component["properties"].append({"name": "limnium:source", "value": source})
        licenses = license_entries(package)
        if licenses:
            component["licenses"] = licenses
        components.append(component)
        ref_for_id[package["id"]] = bom_ref

    components.sort(key=lambda c: (c["name"].lower(), c["name"], c["version"], c["bom-ref"]))

    dependencies = []
    for node in nodes:
        node_id = node.get("id")
        if node_id not in ref_for_id:
            continue
        depends_on = sorted(
            {
                ref_for_id[dep]
                for dep in node.get("dependencies", [])
                if dep in ref_for_id
            }
        )
        entry = {"ref": ref_for_id[node_id]}
        if depends_on:
            entry["dependsOn"] = depends_on
        dependencies.append(entry)
    dependencies.sort(key=lambda d: d["ref"])

    root_version = "0.0.0"
    for member in metadata.get("workspace_members", []):
        package = by_id.get(member)
        if package and package.get("name") == "limnium-cli":
            root_version = package.get("version", root_version)
            break
    else:
        if packages:
            root_version = sorted(packages, key=lambda p: p["name"])[0].get("version", root_version)

    metadata_block = {
        "tools": {
            "components": [
                {
                    "type": "application",
                    "name": TOOL_NAME,
                    "version": TOOL_VERSION,
                }
            ]
        },
        "component": {
            "type": "application",
            "bom-ref": "limnium",
            "name": "limnium",
            "version": root_version,
        },
        "properties": [
            {"name": "limnium:generator", "value": "cargo-metadata"},
        ],
    }
    if timestamp:
        metadata_block["timestamp"] = timestamp

    known_refs = {c["bom-ref"] for c in components} | {"limnium"}
    for entry in dependencies:
        entry["dependsOn"] = [ref for ref in entry.get("dependsOn", []) if ref in known_refs]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": SCHEMA_VERSION,
        "version": 1,
        "metadata": metadata_block,
        "components": components,
        "dependencies": dependencies,
    }


def render(sbom: dict) -> str:
    return json.dumps(sbom, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def cargo_metadata() -> dict:
    command = [
        os.environ.get("CARGO", "cargo"),
        "metadata",
        "--locked",
        "--format-version",
        "1",
    ]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip().splitlines()
        raise SystemExit(
            f"error: `{' '.join(command)}` failed: {detail[-1] if detail else result.returncode}"
        )
    return json.loads(result.stdout)


def self_test() -> int:
    import importlib.util

    validator_path = pathlib.Path(__file__).resolve().parent / "validate-sbom.py"
    spec = importlib.util.spec_from_file_location("validate_sbom", validator_path)
    if spec is None or spec.loader is None:
        print("self-test: cannot load validate-sbom.py", file=sys.stderr)
        return 1
    validate_sbom = importlib.util.module_from_spec(spec)
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(validate_sbom)
    finally:
        sys.dont_write_bytecode = previous

    metadata = {
        "workspace_members": ["path+file:///repo/limnium-cli#0.1.0"],
        "packages": [
            {
                "id": "path+file:///repo/limnium-cli#0.1.0",
                "name": "limnium-cli",
                "version": "0.1.0",
                "source": None,
                "license": "Apache-2.0",
                "targets": [{"kind": ["bin"], "name": "limnium"}],
            },
            {
                "id": "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.230",
                "name": "serde",
                "version": "1.0.230",
                "source": "registry+https://github.com/rust-lang/crates.io-index",
                "license": "MIT OR Apache-2.0",
                "targets": [{"kind": ["lib"], "name": "serde"}],
            },
        ],
        "resolve": {
            "nodes": [
                {
                    "id": "path+file:///repo/limnium-cli#0.1.0",
                    "dependencies": [
                        "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.230"
                    ],
                },
                {
                    "id": "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.230",
                    "dependencies": [],
                },
            ]
        },
    }
    first = render(build_sbom(metadata))
    second = render(build_sbom(metadata))
    if first != second:
        print("self-test: output is not deterministic", file=sys.stderr)
        return 1
    document = json.loads(first)
    errors = validate_sbom.validate_document(document)
    if errors:
        print("self-test: generated SBOM failed validation: " + "; ".join(errors), file=sys.stderr)
        return 1
    names = [c["name"] for c in document["components"]]
    if names != ["limnium-cli", "serde"]:
        print(f"self-test: unexpected component order: {names}", file=sys.stderr)
        return 1
    print("sbom.py self-test: ok")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=pathlib.Path, help="output file (default: stdout)")
    parser.add_argument("--metadata", type=pathlib.Path, help="read cargo metadata JSON from this file")
    parser.add_argument("--timestamp", help="CycloneDX metadata timestamp (default: SOURCE_DATE_EPOCH or none)")
    parser.add_argument("--self-test", action="store_true", help="run built-in checks and exit")
    args = parser.parse_args()

    if args.self_test:
        return self_test()

    if args.metadata:
        metadata = json.loads(args.metadata.read_text(encoding="utf-8"))
    else:
        metadata = cargo_metadata()
    timestamp = args.timestamp or timestamp_from_env()
    text = render(build_sbom(metadata, timestamp))
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
