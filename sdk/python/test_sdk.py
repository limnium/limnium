#!/usr/bin/env python3
"""End-to-end SDK test: runs the Limnium Python SDK against a real vault.

Run with:
    LIMNIUM_BIN=/path/to/limnium python3 sdk/python/test_sdk.py
"""
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from limnium import Limnium, LimniumError  # noqa: E402


def main():
    binary = os.environ.get("LIMNIUM_BIN", "limnium")
    root = tempfile.mkdtemp(prefix="limnium-python-sdk-")
    try:
        vault = os.path.join(root, "vault")
        source = os.path.join(root, "source")
        os.makedirs(os.path.join(source, "docs"))
        with open(os.path.join(source, "docs", "note.txt"), "wb") as handle:
            handle.write(b"hello from python sdk\n")
        with open(os.path.join(source, "blob.bin"), "wb") as handle:
            handle.write(bytes((i * 17) % 251 for i in range(8192)))

        client = Limnium(vault=vault, binary=binary)
        init = client.init()
        assert init["dir"].endswith("vault"), init
        backup = client.backup(source, tag="sdk")
        assert backup["seq"] == 1, backup
        snapshots = client.snapshots()
        assert len(snapshots) == 1, snapshots
        assert snapshots[0]["tag"] == "sdk", snapshots
        listing = client.ls(1)
        paths = [row["path"] for row in listing.get("entries", [])]
        assert "docs" in paths or "docs/note.txt" in paths, listing
        data = client.cat(1, "docs/note.txt")
        assert data == b"hello from python sdk\n", data
        found = client.find("note")
        assert found.get("hits"), found
        restored = os.path.join(root, "restored")
        report = client.restore(1, restored)
        assert report["files"] == 2, report
        with open(os.path.join(restored, "docs", "note.txt"), "rb") as handle:
            assert handle.read() == b"hello from python sdk\n"
        with open(os.path.join(restored, "blob.bin"), "rb") as handle:
            assert handle.read() == bytes((i * 17) % 251 for i in range(8192))
        verify = client.verify(1)
        assert verify.get("ok", verify.get("passed", True)), verify
        try:
            client.cat(99, "missing.txt")
            raise AssertionError("expected LimniumError for missing snapshot")
        except LimniumError:
            pass
        print("PYTHON_SDK_OK")
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
