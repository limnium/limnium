#!/usr/bin/env python3
"""Example: snapshot a directory and restore one file with the Python SDK.

    LIMNIUM_BIN=/path/to/limnium python3 sdk/python/example.py /path/to/vault /path/to/source
"""
import sys

from limnium import Limnium


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    vault, source = sys.argv[1], sys.argv[2]
    with Limnium(vault=vault) as client:
        client.init()
        backup = client.backup(source, tag="python-sdk-example")
        print("snapshot", backup["seq"], "with", backup["regular_files"], "files")
        for entry in client.ls(backup["seq"]).get("entries", []):
            print(" ", entry.get("kind"), entry.get("path"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
