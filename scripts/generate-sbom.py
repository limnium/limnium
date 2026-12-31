#!/usr/bin/env python3
"""Generate a deterministic CycloneDX 1.5 SBOM from Cargo.lock (#305).

Every `[[package]]` entry becomes a `library` component with a Cargo
purl and its checksum when present. Components are sorted by
(name, version); the CycloneDX serial number is derived deterministically
from the component list; the metadata timestamp honors SOURCE_DATE_EPOCH
(falling back to 1970-01-01T00:00:00Z) so repeated runs are byte-identical.

Usage:
    python3 scripts/generate-sbom.py --output dist/sbom.cdx.json
"""
import argparse
import hashlib
import json
import os
import sys
import uuid

DEFAULT_EPOCH = "1970-01-01T00:00:00Z"


def parse_cargo_lock(text):
    packages = []
    current = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line == "[[package]]":
            if current is not None:
                packages.append(current)
            current = {}
        elif current is not None and "=" in line:
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip()
            if key in ("name", "version", "checksum", "source") and value.startswith('"'):
                current[key] = value.strip('"')
            elif key == "dependencies" or key == "version":
                if key == "version" and value.startswith('"'):
                    current[key] = value.strip('"')
        elif line.startswith("[") and line != "[[package]]":
            if current is not None:
                packages.append(current)
                current = None
    if current is not None:
        packages.append(current)
    return packages


def timestamp_from_epoch():
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if not epoch:
        return DEFAULT_EPOCH
    try:
        seconds = int(epoch)
    except ValueError:
        return DEFAULT_EPOCH
    import datetime

    stamp = datetime.datetime.fromtimestamp(seconds, tz=datetime.timezone.utc)
    return stamp.strftime("%Y-%m-%dT%H:%M:%SZ")


def build_sbom(lock_text):
    packages = parse_cargo_lock(lock_text)
    components = []
    for package in packages:
        name = package.get("name")
        version = package.get("version")
        if not name or not version:
            continue
        component = {
            "type": "library",
            "name": name,
            "version": version,
            "purl": "pkg:cargo/%s@%s" % (name, version),
            "bom-ref": "pkg:cargo/%s@%s" % (name, version),
        }
        checksum = package.get("checksum")
        if checksum and checksum.startswith("sha256:"):
            digest = checksum.split(":", 1)[1]
            component["hashes"] = [{"alg": "SHA-256", "content": digest}]
        source = package.get("source")
        if source:
            component["properties"] = [{"name": "cargo:source", "value": source}]
        components.append(component)
    components.sort(key=lambda item: (item["name"], item["version"]))
    body = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": timestamp_from_epoch(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "limnium-generate-sbom",
                        "version": "0.1.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": "limnium",
                "bom-ref": "limnium",
            },
        },
        "components": components,
    }
    digest = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    serial_uuid = uuid.UUID(
        "%s-%s-%s-%s-%s"
        % (digest[0:8], digest[8:12], digest[12:16], digest[16:20], digest[20:32])
    )
    body["serialNumber"] = "urn:uuid:%s" % serial_uuid
    return body


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", default="Cargo.lock", help="path to Cargo.lock")
    parser.add_argument("--output", default="-", help="output path or - for stdout")
    args = parser.parse_args()
    with open(args.lock, "r", encoding="utf-8") as handle:
        lock_text = handle.read()
    sbom = build_sbom(lock_text)
    text = json.dumps(sbom, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    if args.output == "-":
        sys.stdout.write(text)
    else:
        parent = os.path.dirname(os.path.abspath(args.output))
        os.makedirs(parent, exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
