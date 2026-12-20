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

### `limnium ai ask <question...> [--context] [--path DIR] [--dry-run] [--json]`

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

```sh
limnium ai ask "summarize my vault growth" --context --dry-run --json
limnium ai ask "what is unusually large?" --path ~/Downloads --dry-run
limnium ai ask "how many snapshots do I have?" --context --json
```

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
| `ai-ask` | `AiAsk { question, include_vault, path, dry_run }` — read-only Q&A over deterministic vault/space metadata (never file contents) |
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
  space-scan summary, **Ask AI · dry run** (redacted preview, sends
  nothing) and **Ask AI** buttons, a bounded answer rendering, usage
  and estimated cost, preview/context digest lines, and an
  offline/unavailable message. It never mutates anything and uses the
  same `Request::AiAsk` IPC as `limnium ai ask`.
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
  budget enforced by the client. Prompts have deterministic byte caps
  (64 KiB duplicate digest, 256 KiB organize inventory, 16 KiB ask
  context, 8000-char question).
* `response_format: {"type":"json_object"}` is sent only for structured
  calls when `json_mode` is true; `ask` sends plain chat.

## Residual gaps (honest)

* No streaming, conversation history, or multi-request tool loops;
  one prompt in, one structured answer out. The GUI Q&A panel shows one
  bounded answer (4000 characters on screen) and keeps no history.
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
plan tamper/drift refusal, source content fingerprints at plan time and
modified-source refusal at apply, legacy fingerprint-less plans, apply→undo
roundtrip, conflict handling, mid-flight failure via an injected rename in
`organize.rs` unit tests, backup snapshot). CLI: `limnium-cli/tests/ai_cli.rs`
(config, test dry-run/live, ask context determinism, duplicate review
over live and snapshot scans + `--review-out` + flag validation, organize
plan/apply/undo + modified-source refusal + conflict + `--no-backup`,
localized help, `--daemon` parity including snapshot review). Daemon IPC:
unit tests in `limnium-cli/src/daemon.rs` cover config get/set
(redaction, raw-secret refusal), test/ask against a local mock HTTP
server, duplicate review (live and snapshot-only, advisory only), and
organize plan→apply→undo over the IPC handlers including wrong/missing
confirmation, tampered-plan refusal, and journal re-apply refusal. GUI:
`limnium-app/src/ai_ui.rs` pure helper tests (config form/secret
validation, status, Q&A form/report formatting and bounded answers, trust
badges, live/snapshot review request pass-through, bounded plan summary,
exact plan-id confirmation gating, apply/undo/usage formatting) plus
offline `MockClient` unavailable tests for config, ask, review, and
organize.
All model traffic goes to an in-process local mock HTTP server
(`MockAi` in `limnium-core/tests/common/mod.rs`, inline mocks in the CLI
tests and daemon IPC tests); no test touches the real network.
