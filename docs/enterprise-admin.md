# Enterprise administration and MSP multi-tenant control plane

Issue #303 adds enterprise administration and an MSP (managed service
provider) control plane to Limnium: OIDC/SAML single sign-on, SCIM 2.0
provisioning, fine-grained RBAC, MFA enforcement, dual-control
approvals and break-glass access, hash-chained audit logs, SIEM and
ITSM/chat integrations, and a multi-tenant API with quotas, metering,
billing reports, and white-label portals.

Everything is pure Rust in `limnium-core` (`enterprise` module) and
driven from the `limnium admin` and `limnium authz` CLI commands. The
REST API server is a dependency-free HTTP/1.1 server started by
`limnium admin serve`.

## State layout

All admin state lives under `<vault>/admin/`; vault bytes are never
modified by the control plane:

| File | Contents |
|---|---|
| `config.json` | MSP name, IdPs, roles, role bindings, security settings (MFA, dual control, rate limit, metrics) |
| `api_keys.json` | API key records — `sha256:<hex>` hashes only, never secrets |
| `sessions.json` | SSO sessions — token hashes only |
| `pending_auth.json` | Single-use, 10-minute OIDC state/nonce and SAML request/RelayState records |
| `scim.json` | Per-tenant SCIM users and groups |
| `audit.jsonl` | Append-only hash-chained audit log (`prev_hash` + `hash` per record) |
| `approvals.json` | Dual-control approval requests and break-glass grants |
| `siem.json` | SIEM / log-forwarding targets |
| `integrations.json` | ITSM / chat targets |
| `tenants.json` | Tenant registry, quotas, billing config, branding, legal hold |
| `metering.jsonl` | Metering events (`storage_bytes`, `egress_bytes`, `requests`) |
| `delivery_queue.json` / `delivery_dead.json` | Retrying/dead-lettered SIEM and ITSM deliveries |

Files are written atomically (`0600` on Unix). Secrets are never
stored in configuration: credentials reference `env:NAME`, `file:PATH`,
or `keychain:SERVICE/ACCOUNT` and are resolved only at send time.

## Quick start

```sh
export LIMNIUM_VAULT=/var/lib/limnium/vault
limnium admin init --name "Acme MSP"
limnium admin serve --bind 127.0.0.1:7879
```

Create an API key (the secret is shown once):

```sh
limnium admin api-key create --label "automation" --role admin
export LIMNIUM_ADMIN_TOKEN=lmk_...
curl -H "Authorization: Bearer $LIMNIUM_ADMIN_TOKEN" \
     http://127.0.0.1:7879/api/v1/me
```

The OpenAPI 3.1 specification is available at `GET /api/v1/openapi.json`
and via `limnium admin openapi --out openapi.json`. The canonical
document lives at `docs/openapi/limnium-admin-api.json` and is embedded
in the binary at compile time.

### Deployment notes

- Bind loopback (`127.0.0.1:7879`, the default) and place the server
  behind a TLS-terminating reverse proxy (nginx, Envoy, Traefik) for
  remote access. The admin listener speaks plain HTTP/1.1; TLS and mTLS
  for vault traffic are provided separately by `limnium serve`.
- The Prometheus `/metrics` endpoint is **off by default**. Enable it
  via `settings.metrics.enabled = true` (and optional
  `settings.metrics.token_ref`); the server refuses to start with
  metrics enabled on a non-loopback bind address.
- Per-credential API rate limiting is controlled by
  `settings.request_rate_limit_per_minute` (default 600; `null` =
  unlimited). Exceeding it returns `429 rate_limited` with `Retry-After`.
- Back up `<vault>/admin/` together with the vault. Audit log entries
  are hash-chained; verify with `limnium admin audit verify` or
  `GET /api/v1/audit/verify` (MSP root only).

## Identity: OIDC, SAML, MFA

### OIDC

```sh
limnium admin idp add-oidc corp \
  --issuer https://idp.example.com/realms/acme \
  --client-id limnium \
  --client-secret-ref env:OIDC_CLIENT_SECRET \
  --scope openid --scope email --scope profile \
  --role-map engineers=operator \
  --default-role auditor \
  --tenant acme
```

- Discovery is fetched from `<issuer>/.well-known/openid-configuration`
  and the discovered issuer must match the configured issuer. Endpoint
  overrides (`--authorization-endpoint`, `--token-endpoint`,
  `--jwks-uri`) skip discovery.
- The authorization-code flow generates a random `state` and `nonce`;
  both are single-use and expire after 10 minutes.
- `id_token` validation: exact issuer match, `aud` contains the client
  id, `exp`, `nbf` (with clock skew), `nonce` constant-time comparison,
  non-empty `sub`. Supported `alg` values are `HS256` (client secret)
  and `RS256` (JWKS `kid`-selected RSA key); `none` and other algorithms
  are rejected.
- Claims configurable via `--email-claim`, `--name-claim`,
  `--groups-claim`; group values map to roles through `--role-map` and
  `--default-role`.
- Successful logins provision/refresh a SCIM user (`externalId = sub`,
  `userName = email`). Deactivated SCIM users cannot sign in.

### SAML 2.0

```sh
limnium admin idp add-saml corp-saml \
  --entity-id https://idp.example.com/metadata \
  --sso-url https://idp.example.com/sso \
  --cert-file idp-signing-cert.pem \
  --role-map engineers=operator \
  --tenant acme
```

- `GET /api/v1/auth/saml/{idp}/metadata` returns the service provider
  metadata (entityID defaults to `urn:limnium:sp`, HTTP-POST ACS).
- `GET /api/v1/auth/saml/{idp}/login` emits a DEFLATE+base64 HTTP-Redirect
  `AuthnRequest` (`?format=json` returns the URL and request id).
- `POST /api/v1/auth/saml/{idp}/acs` accepts form-urlencoded or JSON
  `SAMLResponse` + `RelayState`. Validation: `InResponseTo` matches the
  pending request, `Destination` matches the ACS URL, `StatusCode` is
  `Success`, exactly one `Assertion`, exactly one enveloped XML
  signature (`rsa-sha256` over exclusive-C14N `SignedInfo`, SHA-256
  reference digest with enveloped-signature transform), IdP `Issuer`
  matches `entity_id`, `Conditions` `NotBefore`/`NotOnOrAfter` with
  clock skew, `Audience` contains the SP entityID, and
  `SubjectConfirmationData` `Recipient`/`NotOnOrAfter` are valid.
  `DOCTYPE`/`ENTITY` declarations, duplicate attributes, unsigned
  responses, and replayed `RelayState` values are rejected.

### MFA enforcement hooks

- Set `mfa_required = true` on an IdP, or create a role with
  `--mfa-required`, or list actions in
  `settings.mfa.required_actions` in `admin/config.json`.
- Sessions created by SSO start unverified. Configure a TOTP secret
  reference per principal under `settings.mfa.totp_secret_refs`
  (`{"alice@example.com": "env:ALICE_TOTP_SECRET"}`) and call
  `POST /api/v1/auth/mfa/verify` with `{"code":"123456"}` using the
  session token. TOTP is RFC 6238 HMAC-SHA1, 6 digits, 30-second steps
  with a configurable window (`settings.mfa.totp_window`, default ±1).
- Denied actions return `403` with `error: "mfa_required"` and
  `mfa_required: true`; `authz check` reports the same fields plus
  `would_allow_with_mfa`.

## SCIM 2.0

SCIM endpoints live at `/scim/v2/Users` and `/scim/v2/Groups` (and under
`/api/v1/tenants/{tenant}/scim/v2/...` for MSP root credentials).
Tenant-scoped API keys and sessions act on their own tenant; root
credentials must use the tenant-addressed path or `?tenant=`.

Supported:

- `GET` collection with `filter`, `startIndex`, `count` — filters
  support `eq`, `ne`, `co`, `sw`, `ew`, `pr` over `userName`,
  `displayName`, `externalId`, `active`, `id`, `emails.value`,
  `name.givenName`, `name.familyName` (groups: `displayName`, `id`,
  `members.value`). Compound `and`/`or` filters return
  `400 invalidFilter`.
- `POST` create (`201` + `Location`, `application/scim+json`),
  `GET`/`PUT`/`PATCH`/`DELETE` by id (`204` on delete).
- PATCH supports `add`/`replace`/`remove` with a `path` (e.g. `active`,
  `displayName`, `externalId`, `userName`, `name.givenName`,
  `name.familyName`, `emails`, `members`) or an object value without a
  path. Group members must be existing users in the same tenant.
- `userName` is unique case-insensitively per tenant (`409` with
  `scimType: "uniqueness"`); `meta.version` is `W/"<hash>"`; users list
  their groups, groups display member names.
- Deleting a user removes it from all groups.

CLI equivalents: `limnium admin scim user create|list|get|patch|delete`
and `limnium admin scim group create|list|get|patch|delete` (all accept
`--tenant`).

## RBAC

Actions: `read`, `restore`, `backup`, `write`, `delete`, `export`,
`audit-read`, `tenant-manage`, `quota-manage`, `billing-read`,
`usage-read`, `api-key-manage`, `session-revoke`, `approval-approve`,
`break-glass`, `siem-manage`, `itsm-manage`, `scim-manage`,
`authz-check`, `portal-read`, `meter-write`.

Built-in roles (immutable):

| Role | Grants |
|---|---|
| `admin` | all actions |
| `operator` | `read`, `restore`, `backup`, `write`, `export`, `authz-check`, `portal-read` |
| `auditor` | `read`, `audit-read`, `usage-read`, `billing-read`, `authz-check`, `portal-read` |
| `restore-only` | `restore` only |

Authorization is deny-by-default. Custom roles are defined with
permission rules:

```sh
limnium admin role define docs-reader \
  --permission "read;path=docs;snapshot=2;source=nas;tier=warm;vault=acme" \
  --permission "export;deny" \
  --description "Read docs from snapshot 2 on the warm tier"
```

Rule syntax: `ACTION[,ACTION...][;path=PREFIX][;snapshot=N][;source=S][;tier=T][;vault=V][;deny]`.
Constraints are conjunctive: a rule with a path prefix, snapshot list,
source, vault, or tier ceiling only matches requests satisfying all of
them. `tier` is an upper bound (`hot` < `warm` < `cold` < `deep`).
Explicit deny rules take precedence over any allow rule in any of the
principal's roles.

Bindings map a principal (user id, email, or group display name) to a
role within an optional tenant:

```sh
limnium admin binding add --principal alice@example.com --role docs-reader --tenant acme
limnium authz check --principal alice@example.com --action read \
  --tenant acme --path docs/note.txt --snapshot 2
limnium authz simulate --principal alice@example.com --tenant acme
```

Tenant isolation is enforced before role evaluation: a tenant-scoped
credential can never act on another tenant (`403 cross_tenant`),
regardless of roles. The REST endpoint `POST /api/v1/authz/check`
accepts the same fields plus an optional `principal` to simulate a SCIM
user.

## Dual control, approvals, and break-glass

Protected actions (`settings.dual_control.protected_actions`, default
`tenant.delete` and `break-glass`) require an approved request:

- `POST /api/v1/approvals` (CLI `admin approval request`) creates a
  pending request; `required_approvals` defaults to 2 and requests
  expire after `approval_ttl_ms` (24 h).
- `POST /api/v1/approvals/{id}/approve` (CLI `admin approval approve`)
  records one approver. The requester cannot approve or deny their own
  request when `forbid_self_approval` is true; the same approver cannot
  act twice. When enough distinct approvals are collected the request
  becomes `approved`.
- `POST /api/v1/approvals/{id}/deny` marks it `denied`.
- `tenant.delete` via API or CLI checks for an approved request
  matching action, resource, and tenant before deleting.

Break-glass:

1. `POST /api/v1/break-glass` (`admin break-glass request`) creates a
   `break-glass` approval request with a short TTL
   (`break_glass_ttl_ms`, default 15 minutes).
2. Two other approvers approve it; the response carries `grant_id`.
3. The requester calls `POST /api/v1/break-glass/redeem` with
   `{"approval_id": ...}` and receives an elevated `lms_` session token
   with the `admin` role, `break_glass: true`, and the grant's expiry.
   Only the requester's credential can redeem its grant.
4. Revoke early with `POST /api/v1/break-glass/{grant_id}/revoke`;
   expired or revoked grants cannot be redeemed. Every step is audited.

## Audit log

Every authentication success/failure, authorization denial, rate-limit
hit, quota refusal, and administrative mutation appends a record to
`admin/audit.jsonl`:

```json
{"seq":42,"ts_ms":1800000000000,"tenant":"acme","actor":"alice@example.com",
 "action":"tenant.create","resource":"tenant:acme","outcome":"success",
 "details":{"name":"Acme"},"prev_hash":"...","hash":"..."}
```

`hash` is SHA-256 over the canonical JSON of every field except `hash`;
`prev_hash` links to the previous record (genesis = 64 zeros). Detail
values are redacted: sensitive keys (`secret`, `token`, `password`,
`authorization`, `cookie`, `api_key`, `credential`, ...) become
`[REDACTED]` and free text passes through the workspace diagnostics
redactor (bearer tokens, PEM blocks, `password=...`).

```sh
limnium admin audit list --limit 20 --action tenant.create
limnium admin audit verify
```

`GET /api/v1/audit` supports `limit`, `action`, `tenant`, `actor`,
`outcome`, `since_ms`. Tenant-scoped callers only see their own
tenant's records. `GET /api/v1/audit/verify` is MSP-root only and
reports `{valid, records, head_hash, errors}`; tampered, reordered, or
missing records set `valid: false` with specific errors.

## SIEM and observability

Targets (`siem.json`) accept events from the audit pipeline (every
`audit::record` forwards automatically) with these kinds:

| Kind | Endpoint | Format |
|---|---|---|
| `syslog` | `udp://host:port` or `tcp://host:port` | RFC 5424 (`<PRI>1 ts host app - MSGID [limnium@32473 ...] JSON`) |
| `cef` | `udp://` or `tcp://` | CEF 0 wrapped in an RFC 5424 header |
| `webhook` | `http(s)://...` | JSON event POST; optional bearer token + `X-Limnium-Signature: sha256=<hmac>` |
| `otel` | `http(s)://collector:4318` | OTLP/HTTP JSON logs POSTed to `/v1/logs` |
| `file` | local path | JSON Lines append |

Each target has `min_severity` (`informational`, `warning`, `error`,
`critical`), an optional `events` filter list (exact actions or trailing
`*` prefixes), optional `token_ref` with `token_header` (default
`Authorization`) and `token_prefix` (default `Bearer `), and an optional
`hmac_ref` for webhook signatures. Events are redacted before leaving
the process; secrets never appear in payloads or queue files.

Failed deliveries enter `delivery_queue.json` and are retried with
exponential backoff (`1s, 2s, 4s, ...`, capped at 60 s, 5 attempts)
before moving to `delivery_dead.json`. Flush due items with
`limnium admin siem flush`, or automatically on each new event/audit
write.

```sh
limnium admin siem add splunk-hec --kind webhook \
  --endpoint https://splunk.example.com:8088/services/collector/event \
  --token-ref env:SPLUNK_HEC_TOKEN --token-header Authorization --token-prefix "Splunk " \
  --event "auth.*" --event "tenant.*"
limnium admin siem test splunk-hec
limnium admin siem flush
```

Vendor example configs (loadable as `admin/siem.json`):

- [docs/integrations/siem/splunk.json](integrations/siem/splunk.json) — Splunk HEC webhook (`Splunk` auth scheme)
- [docs/integrations/siem/sentinel.json](integrations/siem/sentinel.json) — Microsoft Sentinel via CEF syslog + DCR webhook
- [docs/integrations/siem/datadog.json](integrations/siem/datadog.json) — Datadog Logs intake (`DD-API-KEY` header, no prefix)
- [docs/integrations/siem/elastic.json](integrations/siem/elastic.json) — Elastic via OTLP/HTTP + Logstash syslog

### Prometheus metrics

Enable the opt-in local endpoint:

```json
{ "settings": { "metrics": { "enabled": true, "token_ref": "env:LIMNIUM_METRICS_TOKEN" } } }
```

Then scrape `http://127.0.0.1:7879/metrics` with `Authorization: Bearer
$LIMNIUM_METRICS_TOKEN`. The exposition includes
`limnium_admin_up`, `limnium_admin_requests_total`,
`limnium_admin_auth_failures_total`, `limnium_admin_audit_records`,
`limnium_admin_audit_chain_valid`, `limnium_admin_tenants{status}`,
`limnium_admin_api_keys{state}`, `limnium_admin_sessions{state}`,
`limnium_admin_delivery_items{state}`, and per-tenant
`limnium_admin_tenant_{storage_bytes,egress_bytes_month,requests_month}`.
The server refuses a non-loopback bind while metrics are enabled.

## ITSM and chat integrations

Targets (`integrations.json`) support ServiceNow, Jira, Slack, Teams,
and PagerDuty. Secrets are credential references only
(`credential_ref` = `user:password` for ServiceNow/Jira basic auth,
`routing_key_ref` for PagerDuty, `endpoint_ref` for webhook URLs that
are themselves secrets).

Templates use `{{placeholder}}` substitution (no code execution, no
environment access) with `title`, `body`, `severity`, `tenant`,
`actor`, `resource`, `action`, `outcome`, `event_id`, `dedup_key`,
`ticket_kind`, and `details`; unknown placeholders expand to empty and
the result is redacted.

```sh
limnium admin integration add snow --kind servicenow \
  --endpoint https://acme.service-now.com \
  --credential-ref env:SERVICENOW_CREDENTIALS \
  --title-template "[{{severity}}] {{action}} on {{resource}}"
limnium admin integration add jira --kind jira \
  --endpoint https://acme.atlassian.net --project OPS \
  --credential-ref env:JIRA_CREDENTIALS
limnium admin ticket create --integration snow \
  --title "Restore failed" --body "tenant acme" --kind incident --severity error
```

- ServiceNow: `POST {endpoint}/api/now/table/{table}` (default
  `incident`) with `short_description`, `description`, urgency/impact
  mapped from severity, `category = ticket_kind`, `correlation_id`; the
  ticket id is `result.number` (fallback `result.sys_id`).
- Jira: `POST {endpoint}/rest/api/3/issue` with project/issue type and
  ADF description; ticket id is `key`.
- Slack: incoming webhook JSON with `text`, Block Kit section, optional
  channel. Teams: `MessageCard`. PagerDuty: Events API v2 `trigger`
  with `dedup_key` and mapped severity.
- Failed creations are queued and retried exactly like SIEM deliveries
  (`admin integration flush`); `admin integration list` masks Slack and
  Teams webhook paths/queries.

Vendor examples: [servicenow.json](integrations/itsm/servicenow.json),
[jira.json](integrations/itsm/jira.json),
[slack.json](integrations/itsm/slack.json),
[teams.json](integrations/itsm/teams.json),
[pagerduty.json](integrations/itsm/pagerduty.json).

## MSP multi-tenant control plane

### Tenants and isolation

```sh
limnium admin tenant add acme --name "Acme Corp" \
  --quota-storage 1000000000 --quota-egress 10000000000 --quota-requests 10000 \
  --brand-name "Acme Cloud" --brand-accent "#00aa88" \
  --brand-support support@acme.example --brand-logo https://cdn.example/acme.png
```

Onboarding creates the tenant record and a real vault at
`<vault>/tenants/<id>/vault`. Tenant-scoped API keys and SSO sessions
are bound to one tenant: every request resolves the tenant from the
credential, path/query tenant overrides naming another tenant are
refused with `403 cross_tenant`, SCIM stores are separate per tenant,
and tenant vault snapshots/files are only readable through that
tenant's scope. Suspended and offboarded tenants are refused
(`403 tenant_inactive`); offboarding also revokes the tenant's
sessions.

### Quotas and metering

Quotas: `max_storage_bytes` (latest storage gauge), `max_egress_bytes_month`
(calendar-month egress sum), `max_requests_day` (UTC-day request sum).
`None` means unlimited. Exceeding a request or egress quota returns
`429 quota_exceeded` with `metric`, `used`, and `limit`; the request is
not counted and the refusal is audited.

Metering:

- `POST /api/v1/tenants/{tenant}/meter` (CLI `admin tenant meter`)
  records `storage_bytes` (gauge), `egress_bytes`, or `requests`.
- `admin tenant usage-refresh` (or `POST .../usage/refresh`) records a
  storage gauge from the actual size of the tenant vault directory.
- Every tenant-scoped API request records one `requests` event; every
  vault file download records an `egress_bytes` event equal to the
  bytes returned.
- `GET /api/v1/tenants/{tenant}/usage?period=YYYY-MM&format=json|csv`
  reports storage (latest gauge carried forward), egress, requests, and
  quota status. CSV exports are also available via
  `admin tenant usage --format csv --out usage.csv`.

### Billing

Billing rates and allowances live on the tenant (`billing`):
`currency`, `storage_cents_per_gb_month` (default 10),
`egress_cents_per_gb` (default 2), `requests_cents_per_1000` (default
1), and included allowances (`included_storage_bytes`,
`included_egress_bytes`, `included_requests`). All arithmetic is
integer cents with ceiling division:

- storage: `ceil(max(0, storage_bytes - included_storage) * rate / 1 GiB)`
- egress: `ceil(max(0, egress_bytes - included_egress) * rate / 1 GiB)`
- requests: `ceil(max(0, requests - included_requests) * rate / 1000)`

`GET /api/v1/tenants/{tenant}/billing` (CLI `admin tenant billing`)
returns line items and `total_cents`; `--format csv` writes the same
lines as CSV.

### Lifecycle, legal hold, export

```sh
limnium admin tenant suspend acme
limnium admin tenant resume acme
limnium admin tenant hold acme --reason "litigation"
limnium admin tenant hold acme --off
limnium admin tenant offboard acme
limnium admin tenant export acme --out acme-export.tar
limnium admin tenant delete acme --confirm acme
```

- `export` writes a deterministic USTAR TAR (metadata, usage, billing
  JSON/CSV, `vault/` files) with a SHA-256 digest.
- `delete` requires `--confirm <id>`, the tenant to be offboarded, no
  active legal hold, and a dual-control approval
  (`tenant.delete` for the tenant). Active tenants and held tenants are
  refused.

### White-label portal and delegated admins

`GET /portal/{tenant}` renders a branded login page (display name,
accent colour `#RRGGBB`, optional logo, support email, custom domain,
footer) with only the IdPs scoped to that tenant; all user-controlled
values are HTML-escaped. `GET /api/v1/portal/{tenant}/branding` returns
the branding JSON. Tenant admins hold `admin` (or custom) roles bound
to their tenant and can manage their own SCIM users, API keys, quotas,
and usage without seeing other tenants; MSP-root operations (tenant
list/create/suspend/resume/offboard/hold/delete/export, SIEM/ITSM
configuration, audit chain verification) require a credential with no
tenant scope.

## REST API reference

The full endpoint list, request/response schemas, and error codes are in
`docs/openapi/limnium-admin-api.json` (also served at
`GET /api/v1/openapi.json`).

- Authentication: `Authorization: Bearer <lmk_ API key | lms_ session
  token>`. API keys and session tokens are generated from the OS CSPRNG
  and stored only as SHA-256 hashes; secrets are shown once at creation.
- Public endpoints: `/health`, `/api/v1/openapi.json`,
  `/api/v1/auth/idps`, `/api/v1/auth/oidc/{idp}/*`,
  `/api/v1/auth/saml/{idp}/*`, `/portal/{tenant}`,
  `/api/v1/portal/{tenant}/branding`, and (when enabled) `/metrics`.
- Tenant-scoped endpoints: `/api/v1/me`, API keys/sessions,
  `/scim/v2/*`, `/api/v1/authz/check`, approvals/break-glass,
  `/api/v1/audit`, `/api/v1/tenants/{tenant}/*` (usage, billing, quota,
  meter, branding, vault snapshots/files).
- Error shape: `{"ok":false,"error":"<code>","message":"...",...}`.
  Common codes: `unauthorized` (401), `forbidden` / `mfa_required` /
  `cross_tenant` / `tenant_inactive` / `root_required` /
  `dual_control_required` (403), `policy_refused` (409), `not_found`
  (404), `rate_limited` / `quota_exceeded` (429). SCIM errors use
  RFC 7644 `application/scim+json` payloads.
- Permission failures are audited as `authz.denied`; unauthenticated
  attempts as `auth.unauthorized`; rate-limit refusals as
  `auth.rate_limited`.

## Operator runbook

- Rotate API keys per-label: create the replacement key, update the
  client, then `admin api-key revoke <id>`.
- Offboard a person: deactivate their SCIM user (blocks SSO login),
  revoke their sessions (`admin session list` / `session revoke <id>`),
  revoke their API keys, and rotate any shared credential they held.
- Break-glass: require two approvers distinct from the requester;
  redeem the grant only for the incident window; revoke early when
  done; review `admin audit list --action break_glass.*`.
- Audit integrity: run `limnium admin audit verify` on a schedule and
  alert when `valid` is false. Records are also forwarded to the SIEM
  configured in `siem.json`.
- SIEM delivery health: `limnium admin siem flush` retries due items;
  dead-lettered deliveries are in `admin/delivery_dead.json`.
- Metrics: keep `/metrics` loopback-only; scrape locally or through the
  TLS reverse proxy with the configured bearer token.

## Tests

- `limnium-core/tests/enterprise_admin.rs`: RBAC matrix, SCIM lifecycle,
  OIDC HS256/RS256 mock IdP, SAML signed-response validation, SIEM
  syslog/CEF/webhook/OTel/file payload assertions and queue retry,
  ITSM ticket formats/templates/redaction, tenant lifecycle/quota/
  metering/billing/portal, and the REST API server (auth, isolation,
  rate limits, approvals, break-glass, audit tamper detection, metrics,
  MFA).
- `limnium-cli/tests/enterprise_admin_cli.rs`: CLI coverage for every
  `admin` / `authz` command and a live `admin serve` smoke test.
