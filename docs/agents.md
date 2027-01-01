# Governed agentic operations (#296)

Limnium treats AI agents as a first-class insider-risk surface: they can
read vault contents, change local workspaces, and call destructive
operations. The governance layer inventories local agent configs, scopes
MCP access with tokens, requires explicit approvals for destructive
tools, checkpoints workspaces before changes, detects destructive
changes, rolls them back byte-exactly (Agent Rewind) with a vault-backed
undo, and records every action in a hash-chained audit trail.

Everything is local and deterministic: no network unless `--http` is
explicitly bound to loopback (or `--allow-remote`), no telemetry, no
secret values in tokens/audit/alerts/reports.

## Quick examples

```sh
# Discover local AI agent configs (Claude Desktop/Cursor/VS Code/
# OpenAI-compatible/Continue/Codex/Aider/OpenCode, prompts, permissions)
limnium agent inventory --root ~ --json
limnium agent inventory --root . --register --json    # persist redacted inventory

# Shared pre-action checkpoints (Agent Guard)
limnium agent guard --workspace ~/work/project --agent claude --label pre-run --json
limnium agent guard --workspace ~/work/project --watch --cycles 4 --interval-secs 2

# Destructive-change detection and byte-exact rollback (Agent Rewind)
limnium agent diff chk_0123456789abcdef --json
limnium agent rewind chk_0123456789abcdef --json                 # dry-run plan/impact
limnium agent rewind chk_0123456789abcdef --confirm <plan_id>    # execute (+ undo checkpoint)
limnium agent rewind chk_undo_id --confirm <plan_id>             # undo the rollback
limnium agent status --json
limnium agent audit --verify --json

# Scoped MCP tokens and the governed MCP server
limnium mcp token add reader --read --path docs --json           # prints secret once
limnium mcp token add operator --destructive \
    --workspace ~/work/project --json
limnium mcp token list --json
limnium mcp token revoke reader

limnium mcp --token "$READER"                                    # stdio JSON-RPC
limnium mcp --http 127.0.0.1:8787                               # HTTP POST /mcp
limnium mcp audit --verify --json
```

## MCP server (`limnium mcp`)

The server speaks MCP JSON-RPC 2.0 over stdio (newline-delimited) and,
with `--http ADDR`, over HTTP (`POST /mcp`, `Authorization: Bearer
<token>`, `GET /health`; non-loopback binds are refused unless
`--allow-remote` is set, and plain HTTP has no transport encryption).

| Tool | Class | Purpose |
|---|---|---|
| `search` | read | `limnium find` semantics + `classification` filter; honors exclusions and classification policy |
| `versions`, `list`, `read_text` | read | snapshot browsing (read_text applies classification redaction/block) |
| `restore_plan`, `snapshots`, `verify_status`, `anchor_status`, `health` | read | planning and health status |
| `verify` | read | verification projection/check (`dry_run` defaults true; `repair` refused) |
| `audit_log` | read | list or verify the governance audit hash chain |
| `agent_inventory` | read (register needs write) | discover agent configs, or return the registered inventory |
| `checkpoint_list`, `checkpoint_show` | read | Agent Guard checkpoint summaries/manifests |
| `policy_status` | read | redacted guardrails/agent/classification policy and legal holds |
| `checkpoint` | write | non-destructive pre-action checkpoint of workspace(s) |
| `restore` | destructive | restore snapshot/subtree to `to`; approval + auto checkpoint |
| `rollback` | destructive | Agent Rewind to a checkpoint; approval + undo checkpoint |

`resources/list` / `resources/read` expose `limnium://snapshots`,
`limnium://snapshot/latest/summary`, `limnium://snapshot/{seq}/summary`,
`limnium://policy/status`, and `limnium://checkpoints`.
`prompts/list` / `prompts/get` expose the `snapshot_summary` prompt.

### Tokens and scopes

`limnium mcp token add LABEL` generates a 256-bit `lmt_…` secret,
prints it once, and stores only its SHA-256 hash in
`<vault>/mcp-tokens.json` (0600, atomic). `--expires-ms` or
`--expires-in-secs` bound its lifetime.

| Scope | Grants |
|---|---|
| `--read` (default when no capability flag is given) | read tools |
| `--write` | the non-destructive `checkpoint` tool (implies read) |
| `--destructive` | `restore` and `rollback` (implies write) |
| `--tool NAME` (repeatable) | tool allowlist (empty = every tool allowed by capability) |
| `--path PREFIX` | snapshot-relative path prefix restriction for search/list/read/versions/restore |
| `--snapshot SEQ` (repeatable) | allowed snapshot sequence numbers (empty = all) |
| `--workspace DIR` (repeatable) | allowed roots for `checkpoint`/`rollback`/`restore` (empty = any path outside the vault) |

Authentication behavior:

* No tokens configured and no `--token`: the server runs read-only as
  the local principal `local` (backward-compatible default).
* Tokens configured and no/invalid/expired token: the server refuses all
  tool calls (`authentication required` / `authentication failed`).
* Valid token: `tools/list` exposes only the tools the token may call;
  `tools/call` re-checks capability, tool allowlist, path/snapshot/
  workspace scope on every call.
* HTTP `/mcp` always requires a scoped bearer token (401 otherwise).
* Secrets are compared by SHA-256 in constant time across all records.

### Approvals for destructive tools

`restore` and `rollback` never act on the first call:

1. Call the tool without `confirm`. The server validates scope and
   policy, computes the plan (`restore_plan` projection, or the Agent
   Rewind diff/impact plan with a deterministic `plan_id`), stores a
   single-use approval in `<vault>/mcp-approvals.json` (0600) bound to
   `(principal, tool, canonical argument digest[, plan_id])` with a TTL
   (default 15 minutes, `--approval-ttl-secs`), and returns
   `{dry_run: true, executed: false, approval_required: true,
   approval_id, plan}`.
2. Repeat the exact same arguments with `confirm=<approval_id>`. The
   approval is consumed (single-use); principal/tool/arguments/plan
   mismatch, expiry, or reuse is rejected. For `rollback` the live
   workspace's `plan_id` must still match the approved plan.
3. Policy and legal-hold checks run (`agents.block_destructive`,
   `agents.allowed_workspaces`, `agents.blocked_paths`, paths inside the
   vault, snapshot sources under a legal hold).
4. `restore` creates an automatic pre-restore checkpoint of `to` (when
   `agents.auto_checkpoint`, default true) and executes the daemon
   restore. `rollback` creates a vault-backed undo checkpoint and
   executes the byte-exact rewind with verification.

## Agent inventory and governance

`limnium agent inventory` discovers known agent configuration,
prompt, tool, and permission files (bounded walk, depth 6, symlinks not
followed): Claude Desktop, Cursor (MCP + rules), VS Code settings/MCP,
`.claude/settings.json`, `CLAUDE.md`/`AGENTS.md`, `.continue`,
`.codex`, `.aider.conf.yml`, `opencode.json`, and `.mcp.json`/`mcp.json`.
For each it reports:

* `kind`, `config_path`, `mcp_servers` (names only), `workspace_paths`
  and `data_access` (referenced paths plus `--workspace`),
  `permission` (`write`, `shell`, `network`, declared `tools`),
  `secret_refs` (environment variable **names** containing
  `TOKEN`/`SECRET`/`KEY`/`PASSWORD`/`CREDENTIAL`/`AUTH`/`PRIVATE` —
  never values), `risk`, `risk_reasons`, `policy_allowed`.
* Risk: `low` (prompt/rules only), `medium` (MCP servers, tools, write,
  network, secret references), `high` (local command execution/shell
  capability, or write + network, or shell-granting prompts).
* `--register` persists the redacted inventory at
  `<vault>/agents/registry.json` (0600).

Policy (`policy.json` `agents`, see [policy.md](policy.md)):

* `enabled` turns on governance rules.
* `max_risk` (`low`/`medium`/`high`, default `high`): higher-risk
  entries are reported with `policy_allowed: false`.
* `block_destructive`: refuse destructive agent/MCP actions outright.
* `require_confirmation` (default true): destructive tools require an
  approval confirmation.
* `auto_checkpoint` (default true): checkpoints before write/destructive
  MCP tools.
* `allowed_workspaces` / `blocked_paths` (prefix or glob): restrict
  checkpoint/rewind/restore destinations.
* `alert_on_destructive` (default true): `agent_anomaly` alerts for
  destructive diffs and `agent_blocked` alerts for refused actions.

## Agent Guard checkpoints

`limnium agent guard --workspace DIR...` copies workspace bytes into
`<vault>/agents/checkpoints/<id>/data/ws-N/` and writes a manifest
(`manifest.json`) recording every file/dir/symlink with size, SHA-256,
mode, mtime, and symlink target plus a tree digest. The id is derived
from the tree digest and timestamp (`chk_<16 hex>`); state records the
latest checkpoint per workspace (`<vault>/agents/state.json`). `--watch`
polls `--interval-secs` (default 1) for up to `--cycles` (default 1, 0 =
until interrupted) and creates a new checkpoint whenever the live tree
digest changes. `--agent`/`--label` are recorded in the manifest and
audit trail.

## Agent Rewind (diff, impact, rollback, undo)

`limnium agent diff CHECKPOINT` compares the live workspace with the
manifest and reports `added`, `deleted`, and `modified` paths (files,
directories, symlinks), byte impact, and destructive-change reasons:

* mass deletion (≥ 3 files or ≥ half the manifest files),
* mass modification (≥ 2 files and ≥ half),
* ransomware-style extensions added (`.locked`, `.encrypted`, `.crypt`,
  `.ransom`, `.enc`, `.dark`, `.basta`, `.zepto`, `.lockbit`),
* sensitive credential paths modified/deleted (`.ssh`, `.aws`,
  `.gnupg`, `.env`, `*.pem`, `*.key`, credential/secret names, SSH keys).

`limnium agent rewind CHECKPOINT` is a dry run unless `--confirm
<plan_id>` matches the current deterministic plan id (which binds the
checkpoint digest, live workspace digests, and changed paths). On
execution:

1. Policy and legal-hold checks (paths inside the vault, held snapshot
   sources, `block_destructive`, `allowed_workspaces`, `blocked_paths`).
2. A vault-backed **undo checkpoint** of the current workspace is created
   first (`kind: undo`, `parent: <checkpoint>`); rewinding that undo
   checkpoint undoes the rollback.
3. Added entries are removed (deepest first); deleted/modified entries
   are restored from the checkpoint bytes with their modes and mtimes;
   symlinks are recreated.
4. The resulting tree digest is verified against the checkpoint manifest
   (`verified: true`); a mismatch fails the command and is recorded in
   the audit trail.

## Governance audit trail

Every MCP tool call (allowed, approval-required, executed, denied,
blocked, failed), HTTP authentication, and agent guard/rewind action is
appended to `<vault>/agent-audit.jsonl`:

```json
{"seq":1,"ts_ms":1700000000000,"principal":"reader","tool":"search","action":"mcp.tools/call","args_digest":"<sha256>","decision":"allowed","outcome":"ok","prev_hash":"000…","hash":"<sha256>"}
```

`hash = SHA-256(prev_hash + "\n" + canonical JSON record without hash)`;
`prev_hash` chains from 64 zeroes. Records carry only digests, counts
and short sanitized details — never argument values, file contents,
tokens, or secrets. Appends are serialized with an advisory file lock
and fsynced. `limnium mcp audit --verify --json` (or `limnium agent
audit --verify`, or MCP `audit_log {"verify": true}`) recomputes the
chain and reports `{ok, entries, head_hash, error}`; tampering is
detected. `limnium agent audit --json` / `limnium mcp audit --json`
list the newest entries (`--limit`).

Alerts raised by governance are recorded in the vault alert center
(`alerts.json`) and flow through `limnium notify` webhooks: `agent_blocked`
(token/policy refusal) and `agent_anomaly` (destructive change).

## Classification policy integration

When `classification.enabled` is true, the `classification.mcp` action
applies to MCP `read_text` and `search`: `redact` replaces sensitive
spans with `[REDACTED:<rule>]` in returned text/snippets; `block`
refuses `read_text` and drops classified search hits (`mcp_blocked`)
with a `data_exfiltration` alert when `alert_on_exfiltration` is set.
See [classification.md](classification.md).

## Threat model summary

See [`docs/security/threat-model.md`](security/threat-model.md) §8.2.
Key properties: tokens are hash-only; approvals are single-use and bound
to exact arguments/plan; audit is hash-chained and carries no values;
checkpoints/undo live inside the vault directory and are copied
byte-exactly; destructive targets inside the vault or under legal holds
are refused; MCP HTTP refuses non-loopback without `--allow-remote`;
no network or telemetry by default.
