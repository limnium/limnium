# External-key custody (HSM / KMS) guide

Limnium can keep the vault master key protected by an external key
service instead of a software identity file or the local device key
store. The private key never enters the Limnium process: the engine
external-key interface (`limnifs_core::external_key`) asks the backend
for an ECDH shared secret over a P-256 key it holds, and the product
derives the X25519 recipient scalar (`HKDF-SHA256`, salt
`limnium-hardware-custody-v1`) used to wrap the vault master key in a
version-3 `vault.key` envelope carrying the backend key reference.

## Supported backends

| Provider (`--to`) | API model (operations) | Key reference |
|---|---|---|
| `pkcs11` | `C_CreateObject` (CKO_PRIVATE_KEY / CKK_EC P-256), `C_GetAttributeValue(CKA_EC_POINT)`, `C_DeriveKey(CKM_ECDH1_DERIVE)`, `C_GenerateKeyPair`, `C_DestroyObject` | `pkcs11:<token>/<label>` |
| `kmip` | KMIP 2.x `CreateKey`, `GetAttributes(PublicKey)`, `DeriveKey`, `ReKey`, `Destroy` | `kmip:<namespace>/<label>` |
| `aws-kms` | `CreateKey` (`ECC_NIST_P256`, `KEY_AGREEMENT`), `GetPublicKey`, `DeriveSharedSecret`, `RotateKeyOnDemand`, `ScheduleKeyDeletion` | `aws-kms:<prefix>/<label>` |
| `azure-kv` | `createKey` (`kty: EC`, `crv: P-256`), `getKey`, derive, `rotateKey`, `deleteKey` | `azure-kv:<prefix>/<label>` |
| `azure-hsm` | `createKey` (`kty: EC-HSM`, `crv: P-256`), `getKey`, derive, `rotateKey`, `deleteKey` | `azure-hsm:<prefix>/<label>` |
| `gcp-kms` | `CreateCryptoKey` (EC P-256 ECDH template), `GetPublicKey`, `AsymmetricDerive`, `CreateCryptoKeyVersion`, `DestroyCryptoKeyVersion` | `gcp-kms:projects/<prefix>/locations/global/keyRings/limnium/cryptoKeys/<label>` |
| `vault-transit` | `transit/keys` (`ecdsa-p256`, derived), `transit/keys`, `transit/derive`, `transit/keys/rotate`, `transit/keys/delete` | `vault-transit:<prefix>/<label>` |

The provider API model (`KmsApiSpec`) is exposed by
`limnium_core::externalkeys::api_spec`. The in-process mock KMS
(`MockKmsBackend`, `LIMNIUM_KMS_MOCK_DIR`) implements the full operation
set for every provider — create, public key, ECDH, rotate-by-version,
delete, and failure injection — and is used for deterministic tests and
local evaluation. Live deployments configure the provider endpoint and a
credential reference (see below); the mock and live transports sit behind
the same `HardwareKeyBackend` seam.

## Configuration (no raw secrets)

| Environment variable | Purpose |
|---|---|
| `LIMNIUM_KMS_MOCK_DIR` | Directory for the persistent mock KMS store (mock mode). |
| `LIMNIUM_KMS_CREDENTIAL_REF` | Credential **reference**: `env:NAME`, `file:PATH`, or `keychain:SERVICE/ACCOUNT` (OS keychain). Raw secrets are refused and never echoed in errors. |
| `LIMNIUM_KMS_KEY_PREFIX` | Per-tenant / per-key namespace recorded in key references (default `default`). |
| `LIMNIUM_KMS_ENDPOINT` | Live provider API endpoint (when not using the mock). |
| `LIMNIUM_KMS_FAIL` | Failure injection for the mock (`unavailable`, `denied`, `timeout`). |

Credential values are resolved through the existing credential
abstraction (`limnium_core::credentials`), used only to authenticate the
backend call, and never written to `keys/state.json`, `vault.key`, error
messages, or JSON output.

## Binding, unlock, rotation, unbind

```sh
export LIMNIUM_KMS_MOCK_DIR=/var/lib/limnium/kms-mock   # mock / test mode
export LIMNIUM_KMS_CREDENTIAL_REF=env:LIMNIUM_KMS_TOKEN # reference, not the secret
export LIMNIUM_KMS_KEY_PREFIX=tenant-a

# Bind the vault master key to an external KMS P-256 key (identity
# unwraps the current master key once; the master key is re-wrapped to
# the KMS-derived recipient and software recipients are removed).
limnium keys bind --to aws-kms --identity alice.id

# Report custody (provider, non-secret key reference, exportable: false,
# availability).
limnium keys status

# Snapshot / restore / unwrap need no software identity while the KMS
# backend is available.
limnium backup ~/src --tag kms
limnium restore 1 --to /tmp/restore

# Rotate the KMS key to a new backend version (new private key material,
# same logical reference, fresh vault recipient; master key preserved).
limnium keys rotate-custody

# Release external custody back to a software identity (KMS key is
# deleted; the vault opens with the software recipient again).
limnium keys unbind --identity bob.id
```

### Mixed software + KMS recipients

`limnium key add --recipient <software-pub>` on a KMS-bound vault writes a
version-3 `vault.key` containing both the external-key recipient record
(with its key reference) and the software X25519 recipient. Both paths
unwrap the same master key and restore the same data. If the external
backend is unavailable, the product falls back to a supplied software
identity unless a custody policy forbids it.

## Custody policy

```sh
# Require external custody for vault unlock/rotation (software
# identities are refused, including mixed-vault fallback; unbind is
# refused until the policy is cleared).
limnium keys policy set --require-external

# Require the bound external KMS signing key for manifests (file-based
# signing keys and unsigned snapshots are refused).
limnium keys policy set --require-external-signing

limnium keys policy show
limnium keys policy clear
```

Policy is stored in `keys/state.json`. With `--require-external`, an
unavailable or unbound backend fails closed with the backend error class
(`unavailable`, `denied`, `timed out`) and never falls back to software
custody.

## External manifest signing (no key in process memory)

```sh
limnium keys signer bind --to aws-kms    # creates/uses an ML-DSA-87 key in the KMS
limnium keys signer show
limnium keys policy set --require-external-signing
limnium backup ~/src --tag signed --identity alice.id
limnium verify --identity alice.id       # works offline, without the KMS
limnium keys signer unbind
```

`keys signer bind` stores only the provider, non-secret key reference and
ML-DSA-87 public key in `keys/state.json`, and pins the public key in
`keys/signers.json`. Manifests are signed through
`ExternalKeyHandle` (`sign_manifest_to_limsig_with_external_key`),
producing a version-3 `.limsig` sidecar carrying the key reference. The
private key never enters Limnium; verification uses only the pinned
public key and works with the KMS offline/unreachable.

## Key ceremony, escrow and recovery

1. **Ceremony.** Create the external key in the organisation's KMS/HSM
   under the tenant namespace (`LIMNIUM_KMS_KEY_PREFIX`), with the
   provider's own key policy (non-exportable, HSM-backed, audit logging,
   delete protection). Store the credential in the OS keychain (or a
   root-only file referenced via `file:PATH`) — never in flags, config,
   or shell history. Bind the vault with `limnium keys bind --to
   <provider>` using a current recipient identity.
2. **Escrow.** The vault master key is never escrowed to the KMS in
   plaintext. Keep the pre-bind threshold recovery shares (`limnium key
   split --threshold t --shares n --out-dir ...`) and the recovery kit
   (`limnium recovery kit`) in separate custody from the KMS: the
   shares reconstruct the master key without the HSM, and
   `limnium keys unbind --identity <software>` or `limnium key recover`
   re-establishes software custody on a replacement host.
3. **Recovery kit compatibility without the HSM.** The recovery kit and
   threshold shares are independent of custody: a lost KMS key or
   unavailable backend is recovered by reconstructing the master key from
   shares, wrapping it to a new software identity via `key recover`, and
   re-binding (`keys bind --to <provider>`) once a new KMS key exists.
   The kit's `restore.sh`/`restore.ps1` work offline; they do not need
   the KMS.
4. **Break-glass.** If the KMS is permanently lost and threshold shares
   are unavailable, the vault is unrecoverable by design (no plaintext
   master key escrow). Keep the recovery shares offsite and tested; run
   `limnium recovery verify` and periodic `limnium drill` runs.

## Rotation runbook

1. Confirm the KMS backend is healthy: `limnium keys status` reports
   `hardware_available: true`.
2. Run `limnium keys rotate-custody`. The vault master key is unwrapped
   through the current handle, the KMS creates a new key version, a
   fresh ephemeral P-256 binding derives the new X25519 recipient, and
   `vault.key` is rewritten with the same non-secret key reference and a
   bumped generation. The previous KMS key version is destroyed/disabled
   by the backend.
3. Verify: `limnium key unwrap --json` (or `restore` of a test snapshot)
   succeeds with the new version. Old key versions no longer unwrap
   (`key version N is no longer active`).
4. For scheduled rotation, repeat the same command; snapshots never need
   rewriting because the master key is unchanged (byte-exact restore).

## Failure classes

| Failure | Behavior |
|---|---|
| Backend unavailable (`unavailable`) | Bind/unlock/rotate/sign fail closed; no partial state written. Mixed vaults fall back to a software identity unless policy requires external custody. |
| Access denied (`denied`) | Backend error class surfaced; no secret material in the error. |
| Timeout (`timeout`) | Backend error class surfaced. |
| Missing/invalid credential reference | Refused with guidance to use `env:`/`file:`/`keychain:`; raw secrets refused and never echoed. |
| Stale rotated key version | `ecdh` rejects with `key version N is no longer active`. |
| Unknown/unsupported provider | Refused for local providers on external signing; clear guidance on `keys bind --to`. |

## Limitations

- The product custody derivation uses P-256 ECDH (`DeriveSharedSecret`
  / `C_DeriveKey` / `DeriveKey`); providers are mapped to their
  ECDH/derive operation in the API model. PKCS#11 live custody needs a
  PKCS#11 token/provider module (e.g. SoftHSM) deployed by the operator;
  tests use the in-process mock API.
- External custody protects the wrapped master key; it does not protect
  data accessed by a process already authenticated to the backend on an
  unlocked host. Use policy (`--require-external`), separate tenant
  namespaces, and provider audit logs.
