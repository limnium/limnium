# Plugin and hook SDK

Issue #305 adds an extensible developer ecosystem: plugins for sources,
destinations, and transforms, command hooks, webhook events, conformance
vectors, and SDKs.

## Plugin manifest

A plugin is a directory containing `limnium-plugin.json` (JSON Schema:
`conformance/plugins/manifest.schema.json`, also embedded via
`limnium_core::plugin::manifest_schema()`):

```json
{
  "name": "echo-transform",
  "version": "0.1.0",
  "api_version": 1,
  "kind": "transform",
  "description": "Example transform plugin",
  "entrypoint": ["python3", "plugin.py"],
  "capabilities": ["read"],
  "events": ["snapshot.completed"]
}
```

- `name`: 1–64 characters of `[a-z0-9._-]` starting with a letter/digit.
- `version`: non-empty `[0-9A-Za-z.+-]` string.
- `api_version`: must be `1`.
- `kind`: `source`, `destination`, or `transform`.
- `entrypoint`: argv array executed directly — never through a shell.
  Relative script paths are validated against the plugin directory.
- `capabilities`: informational `[a-z0-9._-]` names (unique).
- `events`: webhook-style subscriptions (exact names or trailing `*`
  prefixes), unique.
- Unknown manifest fields are rejected.

```sh
limnium plugin validate examples/plugins/echo-transform
limnium plugin list --dir examples/plugins
```

## JSON-RPC protocol (`limnium-plugin/1`)

One JSON object per line over the plugin's stdin/stdout; stderr is
ignored (diagnostics must be returned as JSON-RPC errors). The host
sends requests with `jsonrpc: "2.0"` and a monotonic `id`; the plugin
replies with exactly one response line carrying the same `id`.

| Method | Params | Result |
|---|---|---|
| `limnium.hello` | `{api_version: 1, protocol: "limnium-plugin/1"}` | `{name, version, kind, api_version, capabilities}` — the host checks kind + API version |
| `limnium.invoke` | `{operation, context, input}` | Operation-specific JSON object |
| `limnium.shutdown` | `{}` | `{ok: true}` then exit |

Operations by kind:

- `source`: `source.list` (enumerate items), `source.read` (read one
  item). The host streams bytes directly; no secret is passed unless the
  user puts it in the context.
- `destination`: `destination.put` (write an item).
- `transform`: `transform` (map input to output).

The host rejects operations that do not belong to the manifest kind,
non-object contexts, and non-object/string/array inputs before sending
anything. Plugin errors use JSON-RPC error codes (`-32601` unknown
method/operation, `-32602` invalid params, `-32700` parse error); the
host surfaces them as command errors.

Conformance vectors: `conformance/plugins/echo_transform.json` lists
request/expect pairs; the example plugin
`examples/plugins/echo-transform/` implements them in pure Python
standard library. Run with:

```sh
limnium plugin hello examples/plugins/echo-transform
limnium plugin invoke examples/plugins/echo-transform \
  --operation transform --input '{"text":"hello lake"}'
```

The CLI validates the manifest, spawns the entrypoint, negotiates
`limnium.hello`, invokes the operation, and shuts the plugin down with
a bounded timeout (`--timeout-ms`, default 30 s).

## Command hooks

The existing source hooks (`docs/command-hooks.md`, `limnium-cli`'s
`hooks.rs`) are the hook SDK for snapshot lifecycle events. Each source
in `daemon.json` may set `hooks.pre`, `hooks.post`,
`hooks.post_on_failure`, `hook_timeout_secs`, and `on_pre_failure`
(`abort` or `continue`). Hooks run through the user's shell with:

- `LIMNIUM_HOOK_PHASE` (`pre`, `post`, `post_on_failure`),
- `LIMNIUM_SOURCE`,
- `LIMNIUM_SNAPSHOT_SEQ`.

Example: `examples/plugins/pre-snapshot-hook.sh`. Output is captured,
redacted, truncated, and attached to diagnostics/alerts; exit non-zero
to signal failure.

## Webhook events

Audit and alert events are delivered to SIEM webhooks (see
the enterprise administration API, issue #303), with `X-Limnium-Event` identifying the
action and an optional `X-Limnium-Signature: sha256=<hmac>` header.
Plugin manifests may declare `events` subscriptions using the same
action names (`auth.*`, `snapshot.completed`, ...); event patterns are
validated at manifest load time.

## Safety

- Entrypoints are argv arrays (no shell interpolation).
- Manifest validation rejects duplicate/NUL/invalid fields before spawn.
- Plugin invocations are bounded by a timeout; a timed-out or crashed
  plugin is killed and reported as an error.
- No secrets are injected automatically; only the explicit `context`
  passed by the user reaches the plugin.
