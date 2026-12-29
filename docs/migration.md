# Migrating from existing backup repositories (#205)

Switching backup tools should not mean abandoning years of history.
Limnium can attach existing repositories **read-only** (browse, search,
read, restore) and optionally **import** a snapshot's content into a vault
as a normal Limnium snapshot, deduplicating against data already in the
vault.

## Phase 1: restic repositories

Restic repositories (format version 1 and 2) are read by a pure-Rust
reader in `limnium-core/src/restic.rs`; no `restic` binary is invoked.

```sh
# Show the snapshots in a restic repository (validates the password).
limnium import restic --repo /backups/restic \
  --password-ref env:RESTIC_PASSWORD

# Attach it read-only (the password reference is stored; the secret is not).
limnium import restic --repo /backups/restic \
  --password-ref env:RESTIC_PASSWORD --attach [--name old-restic]

limnium import list
limnium import detach old-restic

# Browse, read and search attached snapshots (short hex prefixes work).
limnium ls restic:c8d71d41
limnium ls restic:c8d71d41 --path private/tmp/project/docs
limnium cat restic:c8d71d41 private/tmp/project/hello.txt
limnium find notes --snapshot restic:08171dca
limnium find '*.md' --snapshot restic:08171dca --path project

# Restore a whole snapshot or a subtree (bytes identical to the originals).
limnium restore restic:08171dca --to ./restore
limnium restore restic:08171dca --path private/tmp/project/docs --to ./docs

# Optional: copy a snapshot (default: latest) into the vault as a real
# Limnium snapshot; existing vault content is reused (dedup).
limnium import restic --repo /backups/restic \
  --password-ref env:RESTIC_PASSWORD --into-vault \
  [--snapshot 08171dca] [--tag restic]
```

Selector syntax: `restic:<snapshot-id-or-prefix>` (or a bare 4–64 hex
prefix when it is not a decimal vault sequence number). Attached
snapshot IDs are global content IDs, so commands search every attached
restic repository and fail with a clear message if none or several match.

`--password-ref` accepts the standard Limnium credential forms
`env:VAR`, `file:PATH`, and `keychain:SERVICE/ACCOUNT` (raw passwords are
refused). Attachments live in `<vault>/attachments.json` with mode `0600`;
only the reference is stored, never the secret.

### Format coverage

- Repository versions 1 and 2; `keys/` key files with the `scrypt` KDF
  (AES-256-CTR + Poly1305-AES), encrypted `config`, index files (raw JSON
  or version-2 zstd-compressed JSON), snapshot files, pack headers and
  blobs, tree JSON (including Go-quoted node names and `linktarget_raw`).
- AES-256-CTR and Poly1305-AES are implemented with the existing
  RustCrypto crates; scrypt uses the pure-Rust `scrypt` crate; zstd uses
  the pure-Rust `omnizip-zstd` crate already in the tree. No C/FFI.
- Restore materializes directories, regular files, symlinks, and Unix
  permission bits. Timestamps, ownership, and xattrs from a restic
  snapshot are not applied on attached restores yet; `--into-vault`
  captures the materialized tree with Limnium's own metadata fidelity and
  content-addressed dedup.
- Local repository paths are supported in phase 1; remote restic
  backends (`rest:`, `s3:`, `sftp:`, …) are a follow-up. Borg (phase 2)
  and Time Machine (phase 3) attach through the same `import` model.

### Security notes

- Every pack blob is authenticated with Poly1305-AES over the ciphertext
  and its decrypted/uncompressed plaintext is checked against the SHA-256
  blob ID; unpacked files are checked against the SHA-256 of their file
  name; key files are authenticated before the master key is accepted.
- Untrusted repository bytes are bounded (key/index/snapshot/tree/data
  size caps, tree depth, total node count, content-search budgets) and
  node names are rejected if they contain path separators, NUL, `.` or
  `..` — a malicious repository cannot write outside the restore target.
- The restic parsers are exposed through
  `limnium_core::untrusted::restic_untrusted_parsers` and driven by the
  `restic_repo` fuzz target (`fuzz/fuzz_targets/restic_repo.rs`).

### Fixture

`limnium-core/tests/fixtures/restic-repo` is a tiny two-snapshot
repository generated with restic 0.20.0 (password
`limnium-fixture-pass`, host `fixture-host`, tags `fixture-v1` and
`fixture-v2`) from `hello.txt`, `docs/notes.md`, and `docs/data.bin`.
