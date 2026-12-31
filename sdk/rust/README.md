# Limnium SDKs and bindings

Three first-class ways to drive Limnium from code, all built on the
stable CLI JSON interface (or the Rust crate):

| SDK | Location | Notes |
|---|---|---|
| Python | `sdk/python/limnium/` | Standard library only (`subprocess` + `json`); context manager; `run`, `backup`, `snapshots`, `ls`, `cat`, `find`, `restore`, `verify`, `admin`, `authz_check`. |
| JavaScript / Node 18+ | `sdk/js/limnium.mjs` | ESM, zero dependencies (`node:child_process`); same methods as Python. |
| Rust | `limnium-core` crate | Direct library API (`Vault::open`, `snapshot`, `restore_with`, `search_vault`, `serve_ui`, `enterprise`, ...); see the acceptance test `limnium-core/tests/sdk_rust.rs`. |

All three honor `LIMNIUM_VAULT` / the `vault` option and the `LIMNIUM_BIN`
environment variable (default `limnium` on `PATH`). Errors raise a typed
exception (`LimniumError`) with exit code and stderr.

## Examples

```python
from limnium import Limnium

with Limnium(vault="/var/lib/limnium/vault") as client:
    backup = client.backup("/home/alice", tag="nightly")
    client.restore(backup["seq"], "/tmp/restored", overwrite=True)
```

```js
import { Limnium } from "@limnium/sdk";

const client = new Limnium({ vault: "/var/lib/limnium/vault" });
const backup = await client.backup("/home/alice", { tag: "nightly" });
await client.restore(backup.seq, "/tmp/restored", { overwrite: true });
```

```sh
LIMNIUM_BIN=target/debug/limnium python3 sdk/python/test_sdk.py
LIMNIUM_BIN=target/debug/limnium node sdk/js/test_sdk.mjs
cargo test -p limnium-core --test sdk_rust
```

The test suite exercises all three SDKs against a real vault (snapshot,
list, byte-exact `cat`, search, restore round-trip, verify, error path).

## Stable API surface

- `limnium --json <command>` emits one JSON document per invocation; the
  `ok: false` error shape is `{"ok": false, "error": "..."}`.
- `limnium cat` is the raw-bytes route (no JSON wrapper).
- Admin/control-plane REST API and OpenAPI spec (issue #303).
- Plugin/hook SDK: `docs/plugin-sdk.md` and `conformance/plugins/`.
