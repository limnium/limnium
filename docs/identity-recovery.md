# Identity and configuration recovery (#298)

Identity infrastructure (Active Directory/LDAP, Entra ID/Microsoft
Graph, Okta, Google Workspace Directory) and configuration (Git repos,
IaC/CI/Kubernetes/Helm/DNS/runbooks, secrets/PKI/KMS metadata) are
Tier-0 recovery targets. Limnium backs them up **read-only**, with
credential references only, redacts every credential-bearing field,
stores open importable formats, computes change deltas and tombstones,
and restores through deterministic, dependency-ordered plans behind an
explicit confirmation token.

| Command | What it does |
|---|---|
| `limnium identity add\|list\|remove` | configure read-only identity sources (`identity.json`) |
| `limnium identity backup` | export users/groups/roles/apps/policies, redact, diff, snapshot (`identity:<id>`) |
| `limnium identity inventory` | objects, deltas, tombstones, AD recovery metadata |
| `limnium identity plan` | deterministic restore plan + preflight + dry-run impact |
| `limnium identity restore` | confirmed byte-identical export, or guarded live Graph apply |
| `limnium identity verify-audit` | verify the hash-chained audit log |
| `limnium config add\|list\|remove` | configure Git, secrets, certificates, KMS, IaC, files sources (`config-sources.json`) |
| `limnium config backup` | snapshot config sources (`config:<id>`), sealing secret payloads |
| `limnium config inventory` | files, certificate expiry, SSH fingerprints, KMS rotation metadata, references |
| `limnium config graph` | service → identity / secret / certificate / config dependency graph |
| `limnium config plan` | dependency-ordered restore plan (identity → secrets → certificates → config → data) |
| `limnium config restore` | confirmed, ordered restore (full or partial) |
| `limnium config verify-audit` | verify the config restore audit chain |

All clients are pure Rust: the LDAPv3 client implements BER over TCP, and
the Graph/Okta/Google Directory clients run over the existing pure-Rust
HTTP/TLS stack. No subprocesses, no C dependencies, no telemetry.

## Identity sources

Configuration lives in `<vault>/identity.json`. Sources store
**credential references only** — `env:VAR`, `file:PATH`, or
`keychain:SERVICE/ACCOUNT` — and raw secret values are rejected at
configuration time.

```sh
# Active Directory / LDAP (ldap://host[:port], simple bind, subtree search).
limnium identity add --id corp-ad --kind ad --base-url ldap://dc01.example.test:389 \
  --bind-dn "CN=backup,DC=example,DC=test" --password-ref env:AD_BIND_PASSWORD \
  --base-dn "DC=example,DC=test"

# Entra ID / Microsoft Graph.
limnium identity add --id entra --kind entra \
  --base-url https://graph.microsoft.com \
  --token-ref file:/secure/graph.token
# or OAuth client credentials:
limnium identity add --id entra --kind entra \
  --client-id <app-id> --client-secret-ref env:GRAPH_CLIENT_SECRET \
  --token-url https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token

# Okta (API token → `Authorization: SSWS`).
limnium identity add --id okta --kind okta --base-url https://example.okta.com \
  --token-ref keychain:limnium/okta

# Google Workspace Directory.
limnium identity add --id google --kind google --tenant my_customer \
  --token-ref file:/secure/google.token
```

### Read-only export

`limnium identity backup [--id ID]` fetches the directory read-only:

* **Active Directory/LDAP**: subtree search for `(objectClass=*)`;
  incremental pulls use `(&(objectClass=*)(uSNChanged>=N))`, with
  `isDeleted=TRUE` entries recorded as tombstones. Objects carry
  object-level recovery metadata (`objectGUID`, `objectSID`,
  `uSNChanged`, `uSNCreated`, `whenCreated`, `whenChanged`,
  `distinguishedName`). Export formats: `directory.ldif` (RFC 2849
  `version: 1`, sorted entries/attributes, base64 for binary values),
  `users.json`, `groups.json`, and canonical `objects/<kind>/<id>.json`.
  Binary attribute values are stored as `base64:<b64>`. `ldaps://` is
  rejected explicitly (use `ldap://` on an isolated network or a local
  TLS-terminating tunnel).
* **Entra ID / Graph**: `$delta` queries for users and groups (following
  `@odata.nextLink`; `@odata.deltaLink` persisted as the cursor;
  `@removed` entries become tombstones) and full collections for
  applications, service principals, directory roles, role assignments,
  app role assignments, and policies. `@odata.*` metadata is stripped.
* **Okta**: users, groups, applications, policies, and IAM roles
  (`/api/v1/iam/roles`). `_links` is stripped; deletions are detected by
  the local diff.
* **Google Workspace Directory**: users, groups, group members,
  organizational units, roles, role assignments, and domains with
  `nextPageToken` pagination.

Each backup writes `<vault>/identity/<id>/mirror/` (objects, aggregates,
`directory.ldif` for AD, `manifest.json`, and `deltas/<seq>.json`),
verifies that no resolved secret value appears in the mirror, snapshots
the mirror into the vault tagged `identity:<id>`, and appends a
hash-chained audit entry.

### Redaction

Every provider object passes through recursive redaction before export.
Keys naming passwords, secrets, tokens, private keys, credentials, API
keys, authorization/cookies, connection strings, shared keys, key
material, or SAS values are replaced with `"[REDACTED]"`; LDAP
attributes (`userPassword`, `unicodePwd`, `dBCSPwd`, `ms-Mcs-AdmPwd`,
`msLAPS-*`, `krbPrincipalKey`, …) are redacted the same way. After
writing the mirror, the export layer scans every file for the resolved
bind password/client secret/access token; any hit aborts the backup with
a redaction-verification error. Logs and reports never print contents.

### Change deltas and tombstones

Every backup increments `delta_seq` and writes
`mirror/deltas/<seq>.json` with sorted `added`, `updated`, and `removed`
object refs, `unchanged` count, cursor, and before/after digests.
Removed objects are tombstones (local diff plus provider tombstones from
Graph `@removed` / AD `isDeleted`). Identical inputs produce identical
object files; restoring a snapshot reproduces the mirror tree
byte-for-byte.

### Restore plans and guarded apply

```sh
limnium identity plan --id entra --snapshot 2 --to /restore/identity \
  --out plan.json --markdown plan.md

limnium identity restore --id entra --plan plan.json --dry-run
limnium identity restore --id entra --plan plan.json --confirm <plan_id>
limnium identity restore --id entra-live --plan plan.json --confirm <plan_id> --apply
```

The plan is deterministic: `plan_id` is BLAKE3 over the plan with
`plan_id` empty; stages are ordered roles → policies → groups → users →
computers → organizational units → domains → applications → service
principals → role assignments → app role assignments → group members.
It includes preflight checks (`source`, `redaction`, `target`, `format`),
a dry-run impact report (creates / updates / deletes / unchanged /
overwrite files / existing target), and refuses to plan when unredacted
sensitive fields are found.

`identity restore`:

* verifies `plan_id` (tamper detection) and requires `--confirm
  <plan_id>`;
* refuses to apply if the source mirror/snapshot changed since planning;
* **export mode** (default): restores the snapshot (or copies the
  mirror) into the plan's target directory and verifies the tree digest
  matches the planned tree — `directory.ldif`, `users.json`, canonical
  objects, and deltas are identical to the snapshot;
* **live Graph apply** (`--apply`): Entra ID sources only, and only when
  the source was added with `--apply-enabled`. It issues POST/PATCH/DELETE
  actions for users, groups, applications, service principals, policies,
  and directory roles in plan order. Redacted credential fields are
  stripped from request bodies and reported as requiring operator input.
* appends a hash-chained entry to `<vault>/identity/<id>/audit.json`
  (`backup`, `export`/`apply`, plan id, snapshot, target, counts, ok).
  `limnium identity verify-audit --id <id>` verifies the chain.

## Configuration, secrets, PKI, Git/IaC

Configuration sources are declared in `<vault>/config-sources.json`:

```sh
limnium config add --id repo --kind git --path ~/src/payments \
  --service payments --identity-source corp-ad
limnium config add --id app-secrets --kind secrets --path /secure/secrets
limnium config add --id pki --kind certificates --path /etc/pki
limnium config add --id kms --kind kms --path /etc/kms
limnium config add --id iac --kind iac --path ~/src/infra \
  --service payments --identity-source corp-ad --depends-on repo
```

Kinds: `git`, `secrets`, `certificates`, `kms`, `iac` (aliases: `ci`,
`kubernetes`, `helm`, `dns`, `runbook`), and `files`. Sources of kind
`secrets`, `certificates`, and `kms` are sealed by default; `--sealed`
or `--unsealed` overrides the policy.

### Git repositories

`git` sources are copied verbatim (working tree including `.git`, or a
bare repository), with no `git` subprocess. `mirror/git-manifest.json`
records:

* `bare`, `head_ref` and `head_sha` (resolved from loose refs or
  `packed-refs`),
* every loose and packed ref (`refs/heads/*`, `refs/remotes/*`,
  `refs/tags/*`) and a `tags` map,
* loose object count and pack file count,
* Git LFS pointer files (`oid sha256:…`, `size …`) and local
  `.git/lfs/objects` count/bytes (remote LFS stores are never contacted),
* file count, bytes, and a deterministic tree digest.

Restore copies `mirror/files/` back byte-for-byte and verifies the tree
digest against the manifest — `.git/objects`, refs, and LFS objects
included.

### Secrets, PKI, and KMS metadata

Secret-bearing sources are **never stored in plaintext** in the mirror:
every payload is sealed with XChaCha20-Poly1305 under a key derived from
the vault metadata key (encrypted vaults, via the recipient identity) or
an owner-only `config/seal.key` (plain vaults). The nonce is derived
deterministically from `(key, relative path, plaintext)`, so repeated
backups of unchanged bytes produce byte-identical sealed files. The
mirror holds `sealed/<rel>.sealed` and a metadata-only
`inventory.json`; a post-write scan verifies no source bytes appear
verbatim in the mirror.

`inventory.json` includes:

* classification: `certificate`, `acme-config`, `ssh-private-key`,
  `ssh-public-key`, `gpg-key`, `kms-metadata`, `secret-file`;
* X.509 metadata parsed in pure Rust: subject and issuer DNs, serial,
  not-before/not-after, SHA-256 fingerprint, `days_until_expiry`,
  `expired`, `expiring_soon` (30-day window; fixtures valid through 2040);
* SSH public-key fingerprints (`SHA256:<base64-no-pad>`);
* KMS key metadata only (`keyId`, provider, algorithm, rotation period,
  next rotation time, enabled) — never key material;
* `external_key_custody`: the vault's hardware custody provider when
  bound (`enclave`/`cng`/`tpm`, `exportable: false`) or a software
  custody note reminding operators to keep KMS/HSM root keys external;
* `rotation_runbook` lines for expiring certificates and KMS rotation.

Restore unseals each payload, verifies size/SHA-256/BLAKE3 against the
inventory, writes owner-only (`0600`) files, and verifies the restored
tree digest against the manifest (`tree_digest`). Tampered sealed blobs
fail authentication and the restore report records `ok: false` with the
error.

### IaC, CI/CD, Kubernetes/Helm, DNS, runbooks

Non-sealed sources are copied verbatim to `mirror/files/` and classified
per file: `ci-workflow` (`.github/workflows`, `.gitlab-ci.yml`,
`Jenkinsfile`, …), `kubernetes-manifest`, `helm-chart`, `helm-values`,
`dns-zone`, `runbook`, `config-file`. Reference extraction (no regex, no
YAML schema dependency) records:

* Kubernetes `secretKeyRef`, `secretName`, `existingSecret`,
  `passwordSecret`, `tlsSecretName`, `serviceAccountName`,
  `serviceAccount`;
* CI `secrets.<name>` expressions and service-account fields;
* explicit URI references: `identity://`, `secret://`, `cert://`,
  `data://`.

### Dependency graph

`limnium config graph [--service NAME]` builds a deterministic graph
whose nodes are `identity:<id>`, `secrets:<config-id>`,
`certificates:<config-id>`, `config:<config-id>`, with edges from
dependencies to dependants and a per-service `needs` summary
(`identity`, `secrets`, `certificates`, `configs`). Unmatched references
are reported under `unknown_references`.

### Dependency-ordered restore

```sh
limnium config plan --to /restore --snapshot 42 \
  --out plan.json --markdown plan.md
limnium config restore --plan plan.json --dry-run
limnium config restore --plan plan.json --confirm <plan_id>
```

Stages are always ordered **identity → secrets → certificates → config →
data**:

* `identity` — needed identity mirrors exported to `<to>/identity/<id>/`;
* `secrets` / `certificates` — sealed sources unsealed and verified to
  `<to>/<stage>/<source-id>/`;
* `config` — Git/IaC/file mirrors copied byte-identically to
  `<to>/config/<source-id>/` (topologically ordered by
  `depends-on`, services and references);
* `data` — the optional vault snapshot restore to `<to>/data/`.

The plan includes preflight checks (source mirror ready, identity mirror
ready, `sealed-key` availability, target directory, selection), a
dry-run impact report (items, files, bytes, overwrite count, stages,
partial flag), and a `plan_id` (BLAKE3 over the unsigned plan). Planning
is deterministic for the same inputs and `now_ms`.

Partial restore is supported by selecting stages (`--stage
secrets,certificates`), config sources (`--source repo,iac`), or a
service (`--service payments`); dependencies outside the selection are
filtered from `depends_on`, and only selected items are applied.

`limnium config restore --plan plan.json --confirm <plan_id>` verifies
the plan id, requires `--confirm`, refuses if preflight failed, applies
items in stage order, verifies every restored tree/secret digest, and
appends a hash-chained entry to `<vault>/config/audit.json` (`backup`
and `restore` actions with plan id, stages, items, files, bytes, ok).
`limnium config verify-audit` verifies the chain; tampering fails.

## Security properties

* **Credential references only**: `identity.json`/`config-sources.json`
  never contain raw secrets; references are validated at add time.
* **Redaction by construction**: sensitive JSON keys/LDAP attributes
  become `"[REDACTED]"`; resolved secrets are scanned out of every
  export/mirror before snapshotting.
* **Sealed secrets**: SSH/GPG private keys, certificate stores, ACME
  configs, and other secret files are only present as deterministic
  XChaCha20-Poly1305 envelopes in the mirror and snapshots; plaintext
  appears only in the confirmed restore target.
* **Confirmation tokens**: restores require the exact `plan_id`;
  editing a plan invalidates it; a source that changed since planning is
  refused.
* **Guardrails on live apply**: only Entra ID/Graph sources added with
  `--apply-enabled` can issue live restore actions, and only behind
  `--confirm`; redacted secrets are never sent.
* **Audit**: identity and config audit logs are BLAKE3 hash chains
  (genesis `000…0`), verifiable without the vault key.
* **No telemetry**: providers are contacted only when you run `identity
  backup` or `config backup`/`config restore --apply`.

## Limitations

* `ldaps://` is not supported (explicit error); use `ldap://` on an
  isolated network or a local TLS-terminating tunnel.
* Live apply covers Graph users/groups/applications/service principals/
  policies/roles; other kinds export to files. Passwords and other
  redacted credentials must be supplied by an operator (reported per
  object).
* Git LFS: pointer files are recorded and local `.git/lfs/objects` are
  copied verbatim; remote LFS servers are never contacted.
* Plain-vault seal keys live in `<vault>/config/seal.key` (owner-only);
  keep it with the recovery key material. Encrypted vaults derive the
  sealing key from the vault metadata key instead.
* The local `config/seal.key` is not included in air-gap exports by
  design (credential-bearing files are skipped); use an encrypted vault
  with the recipient identity, or carry the key with the recovery kit.

## Related

* [`docs/resilience.md`](resilience.md) — clean rooms, canaries, 3-2-1-1-0,
  attested drills.
* [`docs/providers.md`](providers.md) — cloud provider transports.
* [`docs/security/threat-model.md`](security/threat-model.md) — threat model.
