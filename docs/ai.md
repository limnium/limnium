# AI assistance — opt-in, advisory, deterministic

Limnium can ask an `OpenAI`-compatible chat-completions endpoint to help
with three narrow jobs: **duplicate review**, **folder organization
plans**, and **read-only Q&A** over vault/space summaries. Everything is
**opt-in**, **advisory**, **deterministic given the same inputs**, and
**air-gapped by default**: no network call is made until you configure an
endpoint and run a command that sends a request. `--dry-run` prints a
redacted preview and sends nothing.

Core implementation: [`limnium-core/src/ai.rs`](../limnium-core/src/ai.rs)
(provider layer, duplicate review, Q&A) and
[`limnium-core/src/organize.rs`](../limnium-core/src/organize.rs)
(inventory, plan validation, journaled apply/undo). CLI: `limnium ai ...`.

> **Trust law still applies.** Only exact content-hash duplicates are
> auto-selectable, and only through the existing confirmed cleanup-plan
> workflow (`limnium duplicates cleanup` / `limnium reclaim execute`).
> AI duplicate suggestions and organize plans are advisory; this command
> family **never deletes files**. Organize `apply` requires the exact
> plan id, takes a pre-organize vault snapshot by default, moves only
> regular files by same-root rename, refuses overwrites, journals every
> move, and has a journaled undo.

## Configuration (`<vault>/ai.json`)

```sh
# Point at a local Ollama server (OpenAI-compatible chat completions)
limnium ai config \
  --endpoint http://127.0.0.1:11434/v1/chat/completions \
  --model llama3.1 --key-env LIMNIUM_AI_KEY

# Show the current (redacted) config; no setters means read-only
limnium ai config --json

# Optional cost table (USD per million tokens) for usage-based estimates
limnium ai config --input-cost-per-million 0.25 --output-cost-per-million 1.00

# Drop the key reference (e.g. for a local server with no auth)
limnium ai config --clear-key
```

`ai.json` fields (all serde-defaulted, saved atomically with
temp+fsync+rename):

| field | default | meaning |
|---|---|---|
| `endpoint` | `""` | Full `OpenAI`-compatible chat-completions URL |
| `model` | `""` | Model name sent in the request body |
| `api_key_ref` | `null` | Credential reference only: `env:VAR`, `file:PATH`, or `keychain:SERVICE/ACCOUNT` |
| `max_output_tokens` | `1024` | `max_tokens` sent per request (1..=32768) |
| `temperature` | `0.0` | Sampling temperature (0.0..=2.0) |
| `timeout_secs` | `60` | Connect/read/write timeout (1..=600) |
| `json_mode` | `true` | Send `response_format: {"type":"json_object"}` on structured calls (`test`, `duplicates`, `organize plan`); `ask` never requests JSON mode |
| `input_cost_per_million_usd` | `null` | Optional prompt-token price for cost estimates |
| `output_cost_per_million_usd` | `null` | Optional completion-token price |
| `max_requests_per_call` | `1` | Hard cap on model requests per command (1..=8) |
| `allow_insecure_http` | `false` | Explicit opt-in for plain `http://` to a non-loopback host |

### Endpoint rules

* `http://localhost`, `http://127.0.0.1`, `http://[::1]` — allowed by
  default (local model servers).
* `https://<any host>` — supported in-process via the pure-Rust TLS client (see below).
* Plain `http://` to any other host — **refused** unless
  `limnium ai config --allow-insecure-http` is set explicitly (trusted
  LAN model server). Turn it back off with `--no-allow-insecure-http`.
* URL userinfo (`user:pass@host`) is refused; credentials belong in
  `api_key_ref`.

### Credential references

`api_key_ref` stores only a reference; the secret value is resolved in
memory at call time and never persisted or printed.

```sh
limnium ai config --key-env OPENAI_API_KEY          # stored as env:OPENAI_API_KEY
limnium ai config --key-file ~/.config/limnium/key  # stored as file:/home/.../key
printf '%s' "$KEY" | limnium secret set keychain:limnium/ai-api-key --stdin
limnium ai config --key-ref keychain:limnium/ai-api-key  # stored as keychain:limnium/ai-api-key
```

Raw keys passed to `--key-env`/`--key-file`/`--key-ref` are rejected as
invalid names/paths/references. The OS keychain backends (macOS login
Keychain via `LimniumKeychain.dylib`, Linux Secret Service over the
session D-Bus, Windows Credential Manager; no plaintext fallback) are
described in [`docs/providers.md`](providers.md#credential-references-and-the-os-keychain).
Config JSON shows the reference (e.g. `env:OPENAI_API_KEY` or
`keychain:limnium/ai-api-key`), never the value; `Debug` output, request
previews, and every error message redact the resolved secret. When
`api_key_ref` is unset no `Authorization` header is sent (local model
servers usually need none). When set, requests carry
`Authorization: Bearer <secret>`.

### Local model examples

```sh
# Ollama (default port 11434; OpenAI compatibility at /v1)
limnium ai config --endpoint http://127.0.0.1:11434/v1/chat/completions \
  --model llama3.1 --clear-key

# LM Studio (default port 1234)
limnium ai config --endpoint http://127.0.0.1:1234/v1/chat/completions \
  --model local-model --clear-key

# llama.cpp server / vLLM / any OpenAI-compatible gateway
limnium ai config --endpoint http://127.0.0.1:8080/v1/chat/completions \
  --model my-model --key-env MY_GATEWAY_TOKEN
```

### HTTPS / TLS

`limnium-core` now ships an in-process pure-Rust TLS client (rustls 0.23
with the RustCrypto provider and the OS native trust store via
`rustls-native-certs`, no C or assembly; see [`docs/providers.md`](providers.md)). Remote OpenAI-
compatible endpoints (`https://api.openai.com/...`, gateways) work
directly: full certificate + hostname verification with no skip-verify
switch, and no plaintext fallback. Local model servers stay on loopback
`http://`; plain `http://` to a remote host is refused unless explicitly
opted in with `--allow-insecure-http`.

## Commands

### `limnium ai test [--dry-run] [--json]`

Sends a tiny deterministic connectivity JSON request
(`{"ok":true}`) and reports `model`, `usage`
(`prompt_tokens`/`completion_tokens`/`total_tokens`), and
`estimated_cost_usd` when prices are configured. `--dry-run` prints the
redacted request preview (`endpoint`, `model`, `authorization`,
`api_key_ref`, `json_mode`, prompt sizes and digest) and makes **zero**
network calls. A reply that is valid JSON but lacks `"ok": true`
reports `ok: false` and exits non-zero.

```sh
limnium ai test --dry-run --json
limnium ai test --json
```

### `limnium ai ask <question...> [--context] [--path DIR] [--history-file FILE] [--tools] [--stream] [--dry-run] [--json]`

Read-only Q&A. Context is deterministic metadata only — **never file
contents**:

* `--context` includes vault status (a `limnium status`-style
  summary: counts, bytes per class, pending reclaim/tombstones) and the latest up
  to 10 snapshot rows (`seq`, `tag`, `source`, `created_ms`,
  `logical_bytes`, `regular_files`). Requires an initialized vault.
* `--path DIR` includes a bounded space-scan summary of `DIR`
  (logical/unique/allocated bytes, file/dir/symlink counts, up to 5 top
  directories and 5 largest files; bounded scan of 5000 entries).
  Symlinks are never followed.
* The serialized context is trimmed deterministically (oldest snapshot
  rows first, then top directories / largest files) to at most 16 KiB;
  the question is capped at 8000 characters. The report carries
  `context_bytes`, `context_sources`, and a `context_digest` so runs are
  comparable.
* The prompt sends paths and metadata to the configured model endpoint;
  no file contents are read or transmitted.
* `--history-file FILE` loads scripted follow-up history from a JSON
  array of `{"question":"...","answer":"..."}` objects (bounded and
  validated — see **Conversation history** below). Malformed files fail
  with a clear validation error before any request.
* `--tools` enables the bounded read-only metadata tool loop (see
  **Bounded read-only tools** below); a live call needs
  `max_requests_per_call >= 2`, otherwise it fails with guidance naming
  `limnium ai config --max-requests-per-call`.
* `--stream` requests an SSE response and prints deltas as they arrive
  (see **Streaming** below). Works in direct mode and over daemon IPC,
  and combines with `--tools` (streamed tool-call loops).
* `--dry-run` prints the deterministic, secret-free request preview and
  sends nothing (with `--stream`/`--tools` the preview body still
  reflects `"stream": true` and the tool schema, including
  `request_bytes` and the history counts).

```sh
limnium ai ask "summarize my vault growth" --context --dry-run --json
limnium ai ask "what is unusually large?" --path ~/Downloads --dry-run
limnium ai ask "how many snapshots do I have?" --context --json
limnium ai ask "and which is newest?" --history-file history.json --json
limnium ai ask "what changed?" --context --tools --json
limnium ai ask "how many snapshots?" --stream
```

### `limnium ai chat [--include-vault] [--path DIR] [--tools] [--stream] [--dry-run] [--json]`

Interactive multi-turn read-only Q&A over stdin: each non-empty line is
one turn until EOF or `/exit`/`/quit`; `/clear` resets the accumulated
history. Piped stdin works the same as typed input. Each turn prints the
answer (and appends the completed live turn to the bounded history that
is sent with later turns). Flags:

* `--include-vault` (alias `--context`) and `--path DIR` build the same
  bounded metadata context as `ai ask`, once per session.
* `--tools` enables the read-only tool loop per turn; `--stream`
  streams each turn's deltas (human output: deltas to stdout, final
  report lines follow without repeating the answer; `--json`: deltas as
  progress on stderr so stdout stays NDJSON). `--stream` works in direct
  mode and over daemon IPC, and combines with `--tools` (streamed
  tool-call loops).
* `--dry-run` previews every turn, sends nothing, and appends no
  history. Failed turns print an error (or a `{"ok":false,"error":...}`
  JSON line under `--json`), continue reading, and make the final exit
  code non-zero.
* `--json` prints one JSON `AiAskReport` per line (NDJSON, in input
  order).
* With `--daemon`, each turn is one `ai-ask` IPC call carrying the
  accumulated history; with `--stream` the turn uses the daemon's
  newline-delimited delta-frame protocol (see **Streaming** below).

```sh
printf 'how many snapshots?\nwhat is newest?\n' | limnium ai chat --include-vault --json
limnium ai chat --path ~/Downloads --tools
```

### Streaming

`limnium ai ask --stream` and `limnium ai chat --stream` send
`Accept: text/event-stream` and decode the SSE body incrementally
(chunked transfer encoding, `Content-Length`, or EOF; CRLF/LF line
endings; multi-line `data:` fields joined with `\n`; comments/other
fields ignored; `data: [DONE]` terminates). Events are delivered to the
CLI as they arrive — the stream is not buffered whole first. The request
body carries `"stream": true` and no `response_format` for ask. Each
chunk's `choices[0].delta.content` (string or array of text parts) is
accumulated and forwarded.

* Human output: deltas go to stdout as they arrive; the final report
  lines (model, history count, tool trace, usage) follow without
  duplicating the full answer text.
* `--json` output: deltas go to **stderr** as progress; stdout stays one
  valid JSON report (or one NDJSON line per turn in `ai chat`).
* **Daemon IPC:** `--daemon ai ask --stream` and `--daemon ai chat
  --stream` use a newline-delimited frame protocol on the same IPC
  connection. Each delta is one frame
  `{"ok":true,"delta":"<text>"}\n`; the final frame is
  `{"ok":true,"result":<AiAskReport JSON>}\n`, or on error
  `{"ok":false,"error":"<message>"}\n`. The connection continues serving
  later requests after the final frame, and non-streaming `ai-ask`
  requests keep the single-reply behavior. `limnium_cli::ipc::call_streaming`
  reads the frames and forwards deltas to the same output sink (stderr
  under `--json`, stdout otherwise). The daemon builds config/context
  with all vault and shared locks released before streaming the model
  call. `Request::AiAsk` carries a serde-defaulted `stream: false` so
  older clients still parse.
* **Streamed tool-call loops:** `--stream` combines with `--tools`.
  Every tool-loop round is requested with `"stream": true`; content
  deltas are forwarded as they arrive, and streamed
  `choices[0].delta.tool_calls` chunks are accumulated per call
  `index` (`id` from the first non-empty value, `name` and `arguments`
  fragments concatenated in order). When the stream ends with tool
  calls, the assistant tool-call message and `role:"tool"` results are
  appended and the loop continues with the same validation, caps, error
  payloads, trace records, and request budget as the non-streaming
  loop. A streamed round that ends with both content and tool calls is
  treated as a tool round: its deltas were forwarded, but its content
  is not the answer. Malformed tool-call chunks (wrong types, missing
  `index`/`id`/`function.name`) fail with a clear error.
  `AiAskReport` carries `"streamed": true` when a live streamed reply
  was consumed.
* **Cost honesty when streaming:** OpenAI-compatible servers often omit
  `usage` on streaming responses. Usage is captured only when a chunk
  carries a `usage` object; otherwise the usage fields stay unset and
  `estimated_cost_usd` stays unset (never guessed). Multi-round
  streamed tool-loop usage is summed only when every round reports it.
* `--dry-run --stream` sends nothing and prints the preview.

### Conversation history

History turns are `AskHistoryTurn { question, answer }` pairs. They are
validated and bounded deterministically by `bound_ask_history`:

* At most **8** prior turns (`ASK_MAX_HISTORY_TURNS`) and at most
  **16 KiB** total question+answer text (`ASK_MAX_HISTORY_BYTES`); the
  oldest turns are dropped first (the newest contiguous suffix is kept).
* Answers longer than **4000** characters
  (`ASK_MAX_HISTORY_ANSWER_CHARS`) are truncated with a trailing `…`.
* Empty questions or questions over 8000 characters are rejected with a
  clear `InvalidInput` error; a single newest turn larger than the whole
  byte budget is rejected too.
* The message sequence becomes: system, then for each kept prior turn a
  user message `Question: <question>` and an assistant message (the
  answer), then the current user message (unchanged format, including
  context). `AskPrompt.history_turns` and
  `AiAskReport.history_turns` report the kept count (omitted from JSON
  when zero).
* `prompt_digest` covers the full deterministic message sequence. With
  empty history it is byte-identical to the previous
  `prompt_digest(system, user)` digest, so existing goldens are
  unchanged; `prompt_digest_with_history` exposes the general form.
* The dry-run preview stays deterministic and secret-free:
  `history_turns`, `history_chars`, `total_prompt_chars`, and
  `request_bytes` reflect the included history.
* IPC `ai-ask` carries `history: Vec<AskHistoryTurn>` (`#[serde(default)]`);
  old request JSON without the field still parses.
* `limnium ai ask --history-file FILE` reads a JSON array of
  `{question, answer}` objects with strict validation (must be an array
  of objects with string `question`/`answer` and no extra keys; the same
  bounds are applied; errors name the file and the problem).

### Bounded read-only tools

`--tools` (CLI `ai ask`/`ai chat`, IPC `ai-ask` `tools: true`, GUI Q&A
panel toggle) runs an OpenAI-compatible function-calling loop over four
strictly-local, **read-only** metadata tools that operate **only on the
already-bounded `AskContext` metadata** — never file contents, never
vault access, no new data sources, no mutation (Trust law unaffected).
CLI and daemon IPC calls additionally provide a read-only vault backend,
which advertises four version-aware vault tools (see **Version-aware
vault tools** below), for eight tools in total:

| Tool | Arguments (strict JSON schema, `additionalProperties: false`) | Result JSON |
|---|---|---|
| `find_snapshots` | optional `query` (case-insensitive substring of tag or source), exact `tag`, exact `source`, inclusive `from_seq`/`to_seq`, inclusive `min_bytes`/`max_bytes` (on `logical_bytes`), `limit` 1..=50 (default 20) | `{rows:[{seq,tag,source,created_ms,logical_bytes,regular_files}], total, truncated}` ordered by `seq` ascending |
| `list_space_directories` | optional `query` (substring of path), `min_bytes` (on `logical_bytes`), `limit` 1..=50 (default 20) | `{rows:[{path,logical_bytes,files}], total, truncated}` (context order preserved) |
| `list_largest_files` | optional `query` (substring of path), `min_bytes` (on `size`), `limit` 1..=50 (default 20) | `{rows:[{path,size}], total, truncated}` (context order preserved) |
| `context_overview` | no arguments (`{}`) | `{vault, space}` counts and byte totals from the context (`null` for a missing source) |

Loop mechanics:

* The first request includes the `tools` array (each
  `{"type":"function","function":{"name","description","parameters"}}`
  with the strict parameter schema). Responses are parsed for
  `choices[0].message.tool_calls` (`{id, type:"function",
  function:{name, arguments}}`). When tool calls are present the
  assistant message is appended with the protocol shape
  `{"role":"assistant","content":null,"tool_calls":[...]}`, followed by
  one tool result message `{"role":"tool","tool_call_id":...,"content":
  "<deterministic JSON>"}` per call, and the request is repeated with
  `tools`. The loop stops when a response carries final `content`.
* **Argument validation is strict:** unknown fields, wrong types, and
  out-of-range values are rejected. Unknown tool names or invalid
  arguments/JSON **do not execute anything**; the model receives a
  deterministic bounded error payload `{"error":"..."}` as the tool
  result message so it can recover (still bounded by budget), and the
  error is recorded in the trace. Structurally malformed tool calls
  (missing id/name, wrong types, non-`function` type) fail the call with
  a clear error.
* **Caps:** at most **4** tool calls per response
  (`ASK_MAX_TOOL_CALLS_PER_RESPONSE`) and **8** executed calls per Q&A
  call (`ASK_MAX_TOOL_CALLS_TOTAL`); extra calls get a deterministic
  error tool result (not executed) and are recorded. Every tool result
  is bounded (the underlying context rows are already bounded).
* **Budget:** a live `--tools` call requires `max_requests_per_call >= 2`
  (`limnium ai config --max-requests-per-call N`), since the loop needs
  at least one follow-up request; otherwise the call fails with guidance.
  `max_requests_per_call` stays the hard request limit: exhausting it
  mid-loop returns a clear error. Dry-run previews still work with a
  budget of 1.
* **Trace:** `AiAskReport.tool_calls` records `{name, arguments_digest
  (SHA-256 over canonical args), result_bytes, error?}` — bounded
  metadata only, no secrets, omitted from JSON when empty. CLI text
  output prints one compact deterministic line per call (e.g. `tool:
  find_snapshots -> 128 bytes` or `tool: <name> -> error: ...`). Usage
  across loop requests is summed only when every response reports it
  (otherwise unset — never guessed).
* **Dry run** includes the tool schema in the preview body and sends
  nothing.
* History and tools combine: the history messages precede the tool loop
  messages.
* **Streaming:** `--stream --tools` streams each round and accumulates
  `choices[0].delta.tool_calls` chunks per call `index` into the same
  loop (same validation, caps, error payloads, trace, and budget — see
  **Streaming** above).

#### Version-aware vault tools (#330)

When the assistant is invoked through the CLI (`limnium ai ask` /
`ai chat`) or daemon IPC (`limniumd`, including the streaming path and
the desktop Q&A panel), a read-only vault backend is attached and the
same `--tools` schema advertises four additional **read-only,
version-aware** tools modelled on the governed MCP server's `search`,
`versions`, and `restore_plan` tools. They answer "when did this file
last change?", "find versions of this document", "what changed between
those snapshots?", and "how would I restore that, without doing it?".

| Tool | Arguments (strict JSON schema, `additionalProperties: false`) | Result JSON |
|---|---|---|
| `search_files` | required `query`; optional `source`, `tag`, `path`, `extension`, inclusive `from_seq`/`to_seq`, `min_bytes`/`max_bytes`, `kind` (`file`/`dir`), `classification` (up to 8 category/rule filters), `limit` 1..=25 (default 10) | `{query, snapshots_scanned, total_hits, returned, truncated, rows:[{path,name,kind,size,source,first_seq,first_seen_ms,last_seq,last_seen_ms,snapshot_count,change,previous_size,delta_bytes,matched}]}` ordered by score then path |
| `file_versions` | required `path`; optional `source`, `tag`, `limit` 1..=25 (default 10) | `{path, snapshots_scanned, total_versions, returned, truncated, versions:[{source,kind,size,first_seq,first_seen_ms,last_seq,last_seen_ms,snapshot_count,change,previous_size,delta_bytes}]}` — the most recent `limit` version runs in report order; unknown paths return a deterministic tool error |
| `snapshot_diff` | required `from_seq`, `to_seq` (distinct, both >= 1); optional `path`, `limit` 1..=25 (default 10) | `{from_seq, to_seq, path?, added, removed, changed, delta_bytes, total_entries, returned, truncated, entries:[{path,change,kind,old_size,new_size,delta_bytes,content_changed,metadata_changed}]}` — at most `limit` entries in path order; summary counts cover the full diff |
| `restore_preview` | required `seq` (>= 1); optional `path` | `{executed:false, snapshot, path?, slabs, drops, estimate:{bytes,requests,total_usd,lines:[{tier,slabs,bytes,requests,usd}]}, planned_command, note}` |

Behavior and limits:

* **Strictly read-only:** `search_files` is a metadata-only `limnium
  find` (never reads payloads, never returns snippets or content),
  `file_versions` is `limnium versions` metadata, `snapshot_diff` is a
  manifest-only `limnium diff` (zero slab reads), and `restore_preview`
  is `limnium restore`'s projected cost estimate plus an informational
  `planned_command` with a `<DEST>` placeholder. **No tool ever executes
  a restore, writes to the vault, or changes a snapshot.** The Trust law
  still applies; the assistant stays advisory.
* **Policy-aware:** the daemon's global `exclusions` (patterns and size
  bounds) are merged into `search_files` exactly like the governed MCP
  server, and the vault's classification policy is enforced by the
  search layer (blocked hits are removed; no snippet is ever returned).
  Direct CLI merges the same global exclusions from `daemon.json` when
  present.
* **Deterministic and bounded:** every call has a row cap (`limit`
  default 10, max 25), strict string-length checks (query 256 chars,
  path 1024 chars, filters 256 chars), and a hard 32 KiB result cap
  (`ASK_VAULT_TOOL_MAX_RESULT_BYTES`); oversized results drop trailing
  rows deterministically and set `truncated: true`. Identical
  vault/arguments always produce identical JSON.
* **Deterministic errors:** unknown snapshot seqs, missing paths,
  `from_seq == to_seq`, empty/oversized strings, unknown fields, wrong
  types, and out-of-range limits return bounded JSON error payloads for
  the model (`{"error":"..."}`) and a bounded trace error. Invalid calls
  never execute anything.
* **Same loop mechanics:** the existing caps (4 calls per response, 8
  total), request budget (`max_requests_per_call >= 2`), trace records
  (`arguments_digest`, `result_bytes`, `error?`), dry-run preview, and
  `--stream --tools` streaming all apply unchanged. A dry run previews
  all eight tools and never invokes the vault backend.
* **Backend scope:** the core library API
  (`answer_question_with_options`) remains the four metadata tools;
  `answer_question_with_options_and_backend` adds the vault tools when a
  backend is supplied. Without a backend, vault tool names are treated
  as unknown tools. Vault tools are available whenever `--tools` is
  enabled; the vault must exist and be unlockable (or the call returns a
  deterministic tool error, letting the model continue with context).

Worked examples:

```sh
# Ask about a file's history using read-only vault tools (dry run first
# previews the eight-tool schema and sends nothing).
limnium ai ask "when did docs/plan.pdf last change?" --tools --dry-run --json
limnium ai config --max-requests-per-call 4   # tool loops need >= 2
limnium ai ask "when did docs/plan.pdf last change, and how much would restoring the previous version cost?" --tools --json

# Same tools over the daemon (streaming included), honoring daemon exclusions.
limnium --daemon ai ask "what changed between snapshot 3 and 4 under docs/?" --tools --stream
```

Example model tool calls and deterministic results:

```json
{"name":"snapshot_diff","arguments":{"from_seq":3,"to_seq":4,"path":"docs","limit":5}}
{"from_seq":3,"to_seq":4,"path":"docs","added":1,"removed":0,"changed":2,"delta_bytes":4096,
 "total_entries":3,"returned":3,"truncated":false,
 "entries":[{"path":"docs/new.txt","change":"added","kind":"file","old_size":null,"new_size":1024,
             "delta_bytes":1024,"content_changed":false,"metadata_changed":false}]}

{"name":"restore_preview","arguments":{"seq":3,"path":"docs/plan.pdf"}}
{"executed":false,"snapshot":3,"path":"docs/plan.pdf","slabs":1,"drops":12,
 "estimate":{"bytes":8192,"requests":1,"total_usd":0.0,"lines":[{"tier":"hot","slabs":1,"bytes":8192,"requests":1,"usd":0.0}]},
 "planned_command":"limnium --vault \"/path/to/vault\" restore 3 --path \"docs/plan.pdf\" --to <DEST>",
 "note":"Projected retrieval cost only; nothing was retrieved or restored. Run the planned command with a destination directory to execute."}
```

Honest limits: `search_files` matches metadata/filename/path only (no
content or semantic search); `file_versions` returns summary runs (no
diffs or contents); `snapshot_diff` is manifest-level (content change is
identity-based, not textual); `restore_preview` estimates projected
retrieval cost (zero for hot local slabs) and normalizes the path but
does not validate free disk space or destination conflicts. The backend
is synchronous and holds the daemon vault lock only for the duration of
one tool call, never across a model request.

### `limnium ai duplicates [--path DIR]... [--from-snapshots] [--include-snapshots] [--seq N]... [--min-size S] [--no-perceptual] [--max-clusters N] [--dry-run] [--json] [--review-out FILE]`

Runs the existing read-only `scan_duplicates` scanner (same chunker/perceptual
code and snapshot flags as `limnium duplicates scan`): live `--path` folders,
vault snapshots (`--from-snapshots`, all snapshots or the `--seq` set), or
live folders plus snapshots (`--include-snapshots`; a non-empty `--seq` also
enables snapshot scanning). Pass at least one `--path` or `--from-snapshots`;
`--from-snapshots` without `--include-snapshots` refuses live paths. Snapshot
members are immutable — they are never cleanup candidates — and suggestions
over snapshot clusters are advisory only. The review then sends a compact
per-cluster digest to the model. **What is sent:** cluster `id`,
`kind` (`exact`/`near`/`perceptual`), `evidence`, `suggested_policy`,
`policy_reason`, `suggested_keep`, `member_count`, `members_truncated`,
and per-member `path`, `size`, `modified_ms`, `origin` — up to 8 members
per cluster by default and 25 clusters (largest reclaimable first, then
kind exact → near → perceptual, then cluster id; tie-break stable). The
user prompt is capped at 64 KiB (clusters dropped deterministically from
the tail when they do not fit). **What is never sent:** file contents.
The prompt asks for strict JSON:

```json
{"clusters":[{"id":"...","keep":["path"],"delete":["path"],"confidence":0.9,"reason":"..."}]}
```

The reply is validated strictly: every sent cluster id appears exactly
once, no unknown ids, `keep`/`delete` entries are exact member path
strings sent for that cluster, `keep` is non-empty, `keep` and `delete`
are disjoint, no repeated entries, `confidence` is 0.0–1.0, `reason` is
non-empty, and no extra keys are accepted. Any violation is a clear
error — no partial result.

Each validated suggestion carries `trust`: `"exact"` for exact clusters
(advisory; feed the existing `limnium duplicates cleanup` → confirmed
`reclaim execute` flow) or `"review_required"` for near/perceptual
clusters (their `delete` lists are advisory only). `advisory` is always
`true`; this command **never deletes or moves files**. The report JSON
includes `model`, `usage`, `estimated_cost_usd`, `prompt_digest`,
`clusters_in_scan`, `clusters_sent`, truncation flags, `preview` (dry
run), and `suggestions`.

```sh
limnium ai duplicates --path ~/Pictures --dry-run --json
limnium ai duplicates --path ~/Pictures --max-clusters 10 \
  --review-out ~/ai-duplicates-review.json --json
limnium ai duplicates --from-snapshots --seq 3 --dry-run --json
limnium ai duplicates --path ~/Pictures --include-snapshots --json
```

### Folder organizer

```sh
# 1. Inventory (bounded, metadata only) + model proposal -> validated plan.
#    Never touches files.
limnium ai organize plan ~/Downloads --dry-run --json
limnium ai organize plan ~/Downloads --max-files 500 --plan-out ~/organize-plan.json --json

# 2. Review the plan (moves, plan_id), then apply with the EXACT plan id.
limnium ai organize apply --plan ~/organize-plan.json --confirm <plan_id> --json

# 3. Undo reverses the journaled moves and removes only empty dirs the
#    plan created.
limnium ai organize undo --plan ~/organize-plan.json --json
```

**Inventory.** Deterministic sorted relative paths of regular files
(metadata only: `path`, `size`, `extension`), capped at `--max-files`
(default 500, max 5000) with `truncated: true`. Symlinks are never
followed (counted and skipped), special files are skipped, unreadable
dirs are reported in `errors`, and non-UTF-8 names are skipped. The
inventory walk reads metadata only and no file contents are sent to the
model. The prompt (`ORGANIZE_SYSTEM_PROMPT`) asks
for strict JSON:

```json
{"moves":[{"from":"relative/path","to":"relative/path","reason":"..."}]}
```

**Validation and canonical plan.** `from`/`to` must be relative
forward-slash paths with no absolute/empty/`.`/`..` segments, NUL,
backslash, or colon (drive/stream). `from` must be an inventoried
regular file that still exists as a regular non-symlink file; `to` must
differ from `from`, must not equal any other source path, must not
already exist (inventory **and** on disk), must not duplicate another
`to`, and must not nest under another destination. Every existing
ancestor of a destination must be a real directory (a symlink ancestor
is refused). Moves are sorted by `from`. At plan time each proposed
move records the source file's SHA-256 content fingerprint as
`source_sha256` (streamed; the bytes are read locally and the
fingerprint is **never sent to the model**). Older plans without
`source_sha256` still load (serde default; the field is omitted when
absent). `plan_id` is the first 16 hex
characters of SHA-256 over the canonical serialized plan (schema +
canonical root path + sorted moves with reasons and recorded source
fingerprints); changing anything in the plan — including a fingerprint —
changes the id. Invalid model responses are rejected with
clear errors and never partially applied.

**Apply.** `--confirm <plan_id>` must match exactly; the core recomputes
the digest and rejects tampered plans. Filesystem state is revalidated
(root exists and is canonical, every source still a regular non-symlink
file, every recorded `source_sha256` still matches a fresh SHA-256 of
the source — a modified source is refused with a fingerprint mismatch —
and every destination absent, no symlink ancestors). Older plans without
a recorded fingerprint keep the existence/type/absence checks only. By
default a
**pre-organize vault snapshot** of the root is created first (recorded
as `backup_seq`); if no vault is available the apply refuses before
moving anything. `--no-backup` skips the snapshot with a warning note
and relies on the journal alone. A journal at
`<vault>/organize-<plan_id>.json` records planned moves, completed moves,
and created directories as moves proceed (atomic writes). Moves are
deterministic same-root `fs::rename` calls; parent directories are
created one level at a time only inside the root; destinations are
never overwritten (`symlink_metadata` checked immediately before each
rename). On a mid-flight failure the command stops, sets
`status: "failed"`, and still reports the moves applied so far, the
`journal_path`, and the `undo_command` (exit code non-zero). Success
reports `status: "applied"`, the applied count, `backup_seq`,
`journal_path`, and `undo_command`.

**Undo.** Verifies the plan digest and the journal (schema, `plan_id`,
root, planned moves, applied moves must be a subset of the plan, created
dirs safe unique relative paths), then reverses applied moves in reverse
order (`to` → `from`) only when `to` is present as a regular non-symlink
file and `from` is absent — it never overwrites or deletes user data and
checks every ancestor is a real directory. It then removes only
directories listed in the journal's `created_dirs`, in reverse creation
order, and only when `fs::remove_dir` succeeds (empty). A conflict
stops, reports `status: "conflict"` with `reversed` so far and
`remaining`, marks the journal `conflict`, and exits non-zero; resolve
the conflict and rerun. After a clean undo the journal is marked
`undone` (re-applying the same plan is allowed and takes a new backup).

Exit codes: `ai test` fails when `ok: false`; `ai organize apply` fails
when `status: "failed"`; `ai organize undo` fails when
`status: "conflict"`; validation/HTTP errors exit non-zero with
`{"ok": false, "error": "..."}` under `--json`.

## Daemon IPC and GUI

Every `ai` command is also drivable through `limniumd` with `--daemon`
(`limnium --daemon ai config|test|ask|duplicates|organize plan|apply|undo`).
The CLI maps each command onto a serde-defaulted IPC request; replies
are the same deterministic JSON the direct commands return (redacted
endpoint, credential references only, no secret values in errors).

| IPC `cmd` | Purpose |
|---|---|
| `ai-config-get` | Current `<vault>/ai.json` config with the endpoint redacted and `api_key_ref` shown as the reference only; `configured` / `valid` / `validation_error` fields mirror `limnium ai config` |
| `ai-config-set` | Partial config patch (endpoint, model, `api_key_ref`, `clear_api_key_ref`, max output tokens, timeout, prices, insecure-http flag, JSON mode, request budget, temperature). Only `env:NAME` / `file:PATH` references are accepted; raw secrets are refused before saving; validation uses the core `AiConfig` rules |
| `ai-test` | `AiTest { dry_run }` — connectivity check or redacted preview; dry run sends nothing and resolves no credential |
| `ai-ask` | `AiAsk { question, include_vault, path, dry_run, history, tools, stream }` — read-only Q&A over deterministic vault/space metadata (never file contents); `history` (`Vec<AskHistoryTurn>`), `tools`, and `stream` are serde-defaulted so older requests without them still parse; supports the bounded history (multi-turn `ai chat` sends each turn over IPC), the bounded read-only metadata tool loop, and streaming: with `stream: true` the daemon writes newline-delimited `{"ok":true,"delta":"<text>"}` frames then one final `{"ok":true,"result":<AiAskReport>}` (or `{"ok":false,"error":"..."}`) frame on the connection, which continues serving later requests |
| `ai-duplicates` | `AiDuplicates { paths, from_snapshots, include_snapshots, seqs, filters/options, max_clusters, max_members_per_cluster, max_prompt_bytes, dry_run }` — live and/or vault snapshot scan (same flags as `duplicates scan`) + advisory model review; returns the validated review report, never deletes or moves files; snapshot members stay immutable |
| `ai-organize-plan` | `AiOrganizePlan { root, max_files, dry_run }` — bounded metadata inventory + model call; returns the validated plan report (`plan` is nested and stateless JSON) and touches no files |
| `ai-organize-apply` | `AiOrganizeApply { plan, confirm, no_backup, tag, plan_file }` — core revalidates the plan digest and filesystem, requires `confirm == plan.plan_id`, takes a pre-organize vault snapshot by default, journals every move, and returns the apply report |
| `ai-organize-undo` | `AiOrganizeUndo { plan }` — reverses the journaled moves and removes only empty directories the plan created |

Plan JSON travels statelessly in the request/reply (like the cleanup
IPC flow). `--plan-out` and `--review-out` remain CLI-side file outputs
written from the daemon reply; `--plan-out` is not written for dry runs.

### Desktop app (GUI)

The GPUI app is a client of the same daemon IPC:

* **Settings → AI assistant** — endpoint, model, credential reference
  (`env:` / `file:` only; a raw secret is rejected locally and never
  shown), max output tokens, JSON mode toggle, Save, a dry-run test
  (sends nothing) and a live Test connection. Status shows
  configured/configured-but-invalid/not configured/offline/unavailable;
  the redacted endpoint, reference, token usage, and estimated cost are
  displayed. Below the config card is a **read-only Q&A panel**:
  question input, optional include-vault-context toggle (metadata
  only — never file contents), optional live path for a bounded
  space-scan summary, an **Allow read-only tools** toggle (sends
  `tools: true`; the bounded metadata-only tool loop with the same
  schema/caps/budget requirement as the CLI), **Clear conversation**
  (forgets the bounded in-memory transcript; the transcript is also
  cleared on vault switch), **Ask AI · dry run** (redacted preview,
  sends nothing) and **Ask AI** buttons, the prior Q/A turns (newest
  last, bounded by the same core history limits: 8 turns / 16 KiB,
  answers truncated at 4000 chars), a bounded answer rendering with its
  tool-call trace (`tool: <name> -> N bytes` / error), usage and
  estimated cost, preview/context digest lines, and an
  offline/unavailable message. Each `Request::AiAsk` carries the bounded
  history (completed live turns only — dry runs, errors, and offline
  replies never fabricate history). **Live asks stream:** they send
  `stream: true` over daemon IPC, run the blocking
  `ipc::call_streaming` on a background thread feeding an `mpsc`
  channel (`Delta(String)` / `Done(Result<AiAskReport, String>)`), and a
  UI task drains it while rendering a `Streaming…` status with the
  partial answer bounded to 4000 characters on screen; the final report
  replaces it with the same state (answer, usage/cost, trace, history
  append) as before. A new ask supersedes an in-flight stream (stale
  generations are ignored via a generation counter). Dry-run previews
  stay non-streaming, and the offline/sample client returns unavailable
  rather than fabricating streamed data. It never mutates anything and
  uses the same `Request::AiAsk` IPC as `limnium ai ask`.
* **Review → duplicates** — after a scan, **Ask AI for review
  (advisory)** (or dry run) sends `ai-duplicates` over the same scan
  form's filters — live folders and/or vault snapshot settings
  (`from snapshots`, `include snapshots`, snapshot ids), including
  snapshot-only scans — and renders each suggestion with a Trust-law
  badge (`EXACT · advisory` vs `REVIEW REQUIRED · advisory`), bounded
  keep/delete lists, confidence, usage/cost, and notes. Snapshot
  members are immutable and nothing is deleted or moved.
* **Explorer → Live disk → AI folder organizer** — uses the live scan
  folder as the root, offers a dry run and **Organize with AI** plan
  generation, shows the bounded plan summary (move count, `from → to`
  rows, journal/undo notes), and gates **Apply** on typing the exact
  plan id. A toggle keeps the pre-organize vault snapshot on by default;
  plans record per-move source SHA-256 fingerprints (re-checked at
  apply, with legacy fingerprint-less plans still accepted); **Undo
  journaled moves** runs `ai-organize-undo`. Offline/sample data
  is labelled unavailable and no sample plan is fabricated.

## Read-only MCP server (`limnium mcp`, #203)

`limnium mcp` runs a read-only Model Context Protocol server on stdio
(newline-delimited JSON-RPC 2.0) so any MCP client — Claude Desktop,
editors, automations — can query a vault without new UI and without any
write capability. It is a thin client of the same daemon IPC socket the
CLI uses: the socket permissions remain the trust boundary, and the
daemon must be running (`limniumd`) for any tool call to succeed.

```json
{
  "mcpServers": {
    "limnium": {
      "command": "limnium",
      "args": ["mcp"],
      "env": { "LIMNIUM_VAULT": "/Users/you/.limnium/vault" }
    }
  }
}
```

### Protocol

* Transport: stdio, one JSON-RPC 2.0 message per line; `initialize`
  negotiates `2024-11-05`, `2025-03-26` (default fallback), or
  `2025-06-18`, advertises the `tools` capability, and `ping`,
  `tools/list`, `tools/call` are answered. Notifications never receive
  a reply; blank lines are skipped; malformed lines get JSON-RPC
  `-32700` and the stream keeps working.
* Errors: unknown methods return `-32601`; unknown tools and malformed
  or missing arguments return `-32602`. Failures while running a tool
  (daemon unreachable, unknown snapshot, binary file, …) return a
  normal result with `isError: true` and a text explanation.
* Output is locale-independent: every successful tool returns one JSON
  text content block (the daemon's JSON result) and mirrors it in
  `structuredContent`.
* Tests: unit protocol tests in `limnium-cli/src/mcp.rs`; an in-process
  MCP client drives the real binary in `limnium-cli/tests/mcp_cli.rs`
  (handshake, tool list, protocol errors everywhere; every tool plus
  daemon-exclusion handling against a live `limniumd` on Unix).

### Tools (read-only by construction)

| Tool | Daemon IPC | Behavior |
|---|---|---|
| `search` | `Request::Search` | `limnium find` semantics: query, `source`, `tag`, seq/date/size ranges, `kind`, `extension`, `path`, `metadata`, `content`, `include_secrets`, `limit`, `exclude`. The daemon's exclusion rules always apply |
| `versions` | `Request::PathHistory` | Content-aware version runs of one path, optional `source`/`tag` filters, with change info and size deltas |
| `list` | `Request::Tree` / `Request::Ls` | Nested snapshot tree, or one level with `path`; `seq` defaults to the latest snapshot |
| `read_text` | `Request::Cat` | One text file; size-capped (default 64 KiB, hard cap 1 MiB, `truncated` set when cut on a character boundary); files with NUL bytes or invalid UTF-8 are refused as binary |
| `restore_plan` | `Request::RestoreEstimate` | Projected retrieval cost (`slabs`, `drops`, per-tier USD estimate) for a snapshot or `path` subtree; `executed: false` — never retrieves or restores bytes |
| `snapshots` | `Request::Snapshots` | Snapshot list oldest first, optional `tag` filter and newest-`limit` |
| `verify_status` | `Request::Status` | Recorded verify `health`, accumulated `coverage`, and `rpo_secs` (does not run a verify) |
| `anchor_status` | `Request::AnchorStatus` | Whether a catalog anchor exists and whether it verifies against the live catalog; never signs, records an alert, or writes |
| `health` | `Request::Status` | Compact daemon/vault summary: snapshot/slab counts, latest snapshot, pause and in-progress state, verify health, coverage, RPO |

No tool maps to restore, erase, prune, backup, schedule, or any other
write request. The two read-only IPC requests added for these tools
(`restore-estimate`, `anchor-status`) perform exactly the same reads as
their CLI counterparts minus side effects (`anchor-status` skips the
rollback alert that `limnium anchor verify` records).

### Daemon exclusions

`search` honors the daemon's configured exclusion rules: the global
`exclusions` patterns and size bounds are merged into the search query
itself (so excluded paths are never inspected, even for content search),
and per-source exclusion rules filter hits by their snapshot source. The
same `exclude` semantics as `limnium schedule --exclude` apply.

## Cost and token honesty

* Every command that can call a model has `--dry-run`, which prints the
  redacted request preview and sends zero network requests and resolves
  no credential.
* Live calls report `usage` (`prompt_tokens`, `completion_tokens`,
  `total_tokens`, derived total when only the parts are reported) and
  `estimated_cost_usd` when both usage parts and at least one
  per-million price are configured (unset side counts as 0). If the
  endpoint omits usage, cost stays unset rather than guessed.
* `max_output_tokens` bounds the requested completion length;
  `max_requests_per_call` (default 1) is a hard per-command request
  budget enforced by the client. The `--tools` loop requires
  `max_requests_per_call >= 2` for a live call (one follow-up request)
  and still cannot exceed the budget; tool calls are capped at 4 per
  response and 8 per call. Prompts have deterministic byte caps (64 KiB
  duplicate digest, 256 KiB organize inventory, 16 KiB ask context,
  8000-char question, 8 history turns / 16 KiB history, 4000-char
  history answers).
* `response_format: {"type":"json_object"}` is sent only for structured
  calls when `json_mode` is true; `ask` sends plain chat. Streamed asks
  send `"stream": true` and no `response_format`.
* Streaming usage/cost: streaming endpoints often omit usage; usage is
  captured only when a stream chunk carries a `usage` object, and
  `estimated_cost_usd` stays unset otherwise (never guessed).
  Multi-request tool-loop usage — streamed or not — is summed only when
  every response reports it; otherwise usage/cost stays unset.

## Residual gaps (honest)

* **Streaming works everywhere, with honest usage.** `--stream` works
  in direct mode, over daemon IPC (newline-delimited
  `{"ok":true,"delta":"..."}` frames then a final
  `{"ok":true,"result":...}` frame), and in the GUI Q&A panel (live
  asks stream the partial answer as it arrives). `--stream` combines
  with `--tools` (streamed tool-call loops with the same validation,
  caps, budget, error payloads, and trace). Usage and cost stay unset
  when a streaming endpoint omits usage — never guessed; multi-round
  streamed tool-loop usage is summed only when every round reports it.
* **Conversation history is bounded and in-memory.** At most 8 turns /
  16 KiB (oldest dropped first, answers truncated at 4000 chars with an
  ellipsis, over-long questions rejected). The CLI `ai chat` session and
  GUI transcript are not persisted; `ai ask --history-file` reads a
  caller-supplied JSON array. `ai chat` appends only completed live
  turns (dry runs and errors are not appended).
* **Tools are bounded read-only metadata queries only.** The four tools
  (`find_snapshots`, `list_space_directories`, `list_largest_files`,
  `context_overview`) operate strictly on the already-bounded
  `AskContext` metadata — never file contents, never vault access, no
  new data sources, no mutation, no arbitrary tool execution. Unknown
  tools, invalid arguments/JSON, and calls beyond the caps (4 per
  response, 8 per call) get deterministic bounded error tool results and
  are recorded in the metadata-only trace; nothing is executed for them.
  A live tools call needs `max_requests_per_call >= 2`; exhausting the
  request budget mid-loop is a clear error.
* The GUI Q&A panel shows the bounded transcript (prior turns) plus one
  bounded answer (4000 characters on screen) with its tool trace; live
  asks stream the partial answer (also bounded to 4000 characters on
  screen) under a `Streaming…` status, and a new ask supersedes an
  in-flight stream. It never fabricates sample history offline.
* Duplicate review is single-shot over at most `--max-clusters` and
  `max_members_per_cluster`; clusters dropped by budget/limits are
  flagged (`clusters_truncated`, `members_truncated`), and suggestions
  cover only the sent member universe. Snapshot reviews share these
  limits, and snapshot members are immutable (never cleanup candidates).
* Organize apply rehashes each source against the recorded `source_sha256`
  before the first move and again immediately before each rename, but the
  re-hash and `fs::rename` are separate syscalls: an external racing
  writer between them is not fully excluded (the destination-absent check
  also runs immediately before each rename). Legacy plans without a
  recorded fingerprint keep only the existence/type/absence checks —
  rebuild old plans to gain content integrity.
* Organize moves work within one root on one filesystem (`fs::rename`);
  cross-device moves, directory moves, and deletions are out of scope.
* The root path must be valid UTF-8 (plans record the canonical root as
  a string); paths in proposals use `/` separators only.
* Only the top-level `ai` command description is localized in the 11
  locale catalogs; subcommand text, output messages, and the new AI GUI
  panels are English.
* Model output is untrusted input: duplicate suggestions and organize
  moves are validated against the exact sent digest and filesystem, and
  rejected on any mismatch — but the model's judgment itself (which file
  to keep, where to move it, or the answer to a Q&A question) can be
  wrong. Review before confirming; Q&A answers are advisory only.

## Tests

Core: `limnium-core/tests/ai.rs` and
`limnium-core/tests/organize.rs` (config validation, redaction,
fenced-JSON parsing, usage/cost math, request budget,
duplicate-response rejection matrix, context bounds, inventory bounds,
streaming SSE deltas/model/usage-or-omitted honesty/budget/redaction,
streamed tool-call loops (split and interleaved calls, caps, budget,
malformed deltas, usage honesty),
history bounds/trim/truncation/digest compatibility/preview,
tool loop execution + strict argument validation + caps + budget +
history+tools combination, plan tamper/drift refusal, source content
fingerprints at plan time and modified-source refusal at apply, legacy
fingerprint-less plans, apply→undo roundtrip, conflict handling,
mid-flight failure via an injected rename in `organize.rs` unit tests,
backup snapshot). HTTP SSE framing/failure tests live in `http.rs` unit
tests (chunked split writes with incremental delivery, content-length,
`[DONE]`, non-2xx redacted snippet, premature EOF). CLI: `limnium-cli/tests/ai_cli.rs`
(config, test dry-run/live, ask context determinism, `--stream`
JSON/human output contract, `--history-file` validation, `--tools`
budget/trace/dry-run, `ai chat` NDJSON/history/`/clear`/dry-run/stream
and daemon history turns, `--daemon --stream` ask/chat/tools frame
streaming, duplicate review
over live and snapshot scans + `--review-out` + flag validation, organize
plan/apply/undo + modified-source refusal + conflict + `--no-backup`,
localized help, `--daemon` parity including snapshot review). Daemon IPC:
unit tests in `limnium-cli/src/daemon.rs` cover config get/set
(redaction, raw-secret refusal), test/ask against a local mock HTTP
server (including history and tools pass-through and old/new request JSON),
streaming `ai-ask` frames over a live connection (delta frames, final
result frame, error frame, connection continuation, streamed tool
loop), duplicate review (live and snapshot-only, advisory only), and
organize plan→apply→undo over the IPC handlers including wrong/missing
confirmation, tampered-plan refusal, and journal re-apply refusal. GUI:
`limnium-app/src/ai_ui.rs` pure helper tests (config form/secret
validation, status, Q&A form/report formatting and bounded answers,
stream buffer accumulation/4000-char cap/generation gating, trust
badges, live/snapshot review request pass-through, bounded plan
summary, exact plan-id confirmation gating, apply/undo/usage
formatting) plus offline `MockClient` unavailable tests for config,
ask, streaming ask, review, and organize.
All model traffic goes to an in-process local mock HTTP server
(`MockAi` in `limnium-core/tests/common/mod.rs`, inline mocks in the CLI
tests and daemon IPC tests); no test touches the real network.
