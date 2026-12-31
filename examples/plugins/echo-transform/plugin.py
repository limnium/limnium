#!/usr/bin/env python3
"""Example Limnium plugin (#305) speaking limnium-plugin/1 JSON-RPC over stdio.

Reads one JSON-RPC request per line from stdin and writes one response
line per request to stdout. Pure Python standard library; no network,
no filesystem writes, no secrets.

Methods:
  limnium.hello      -> {name, version, kind, api_version, capabilities}
  limnium.invoke     -> per-operation result (see below)
  limnium.shutdown   -> {ok: true} then exits

Operations:
  transform       input {text} -> {output: {text (upper), length, context_keys}}
  source.list     input {items} -> {items}
  destination.put input object -> {stored_bytes, sha256} of canonical JSON
"""
import hashlib
import json
import os
import sys


def load_manifest():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "limnium-plugin.json")
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def invoke(params, manifest):
    operation = params.get("operation")
    context = params.get("context") or {}
    data = params.get("input")
    if operation not in (
        "transform",
        "source.list",
        "source.read",
        "destination.put",
    ):
        return None, (-32601, "unknown operation: %s" % operation)
    if operation == "transform":
        if not isinstance(data, dict) or not isinstance(data.get("text"), str):
            return None, (-32602, "transform needs input.text (string)")
        text = data["text"].upper()
        return {
            "output": {
                "text": text,
                "length": len(text),
                "context_keys": sorted(context.keys()),
            }
        }, None
    if operation == "source.list":
        items = data.get("items", []) if isinstance(data, dict) else []
        return {"items": list(items)}, None
    if operation == "source.read":
        name = data.get("name", "") if isinstance(data, dict) else ""
        return {"name": name, "text": str(name)}, None
    if operation == "destination.put":
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
        return {
            "stored_bytes": len(canonical.encode("utf-8")),
            "sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        }, None
    return None, (-32601, "unknown operation: %s" % operation)


def handle(request, manifest):
    method = request.get("method")
    request_id = request.get("id")
    if method == "limnium.hello":
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "name": manifest.get("name"),
                "version": manifest.get("version"),
                "kind": manifest.get("kind"),
                "api_version": manifest.get("api_version", 1),
                "capabilities": manifest.get("capabilities", []),
            },
        }
    if method == "limnium.invoke":
        result, error = invoke(request.get("params") or {}, manifest)
        if error is not None:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": error[0], "message": error[1]},
            }
        return {"jsonrpc": "2.0", "id": request_id, "result": result}
    if method == "limnium.shutdown":
        return {"jsonrpc": "2.0", "id": request_id, "result": {"ok": True}}
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": -32601, "message": "method not found: %s" % method},
    }


def main():
    manifest = load_manifest()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        shutdown = False
        try:
            request = json.loads(line)
        except ValueError as error:
            response = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "parse error: %s" % error},
            }
        else:
            response = handle(request, manifest)
            shutdown = request.get("method") == "limnium.shutdown"
        sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
        sys.stdout.flush()
        if shutdown:
            break


if __name__ == "__main__":
    main()
