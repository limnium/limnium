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
  backends (`rest:`, `s3:`, `sftp:`, …) are a follow-up. Borg 1.x
  (phase 2) and Time Machine (phase 3) attach through the same `import`
  model.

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

## Phase 2: Borg 1.x repositories

Borg 1.x (1.0–1.4) repositories are read by a pure-Rust reader in
`limnium-core/src/borg.rs`; no `borg` binary is invoked.

```sh
# Show the archives in a Borg repository (validates the password).
limnium import borg --repo /backups/borg --password-ref env:BORG_PASSPHRASE

# Attach it read-only (the password reference is stored; the secret is not).
limnium import borg --repo /backups/borg \
  --password-ref env:BORG_PASSPHRASE --attach [--name old-borg]

# keyfile / keyfile-blake2 repositories: pass the key file explicitly (or
# let it be discovered through BORG_KEYS_DIR / ~/.config/borg/keys).
limnium import borg --repo /backups/borg --password-ref env:BORG_PASSPHRASE \
  --key-file /home/me/.config/borg/keys/backups_borg --attach

# Unencrypted (`none`) repositories omit --password-ref.
limnium import borg --repo /backups/borg-plain --attach

# Browse, read, search and restore attached archives (short hex prefixes
# or archive names work).
limnium ls borg:cd6851b5
limnium ls borg:cd6851b5 --path docs
limnium cat borg:cd6851b5 docs/notes.md
limnium find notes --snapshot borg:cd6851b5
limnium find '*.md' --snapshot borg:cd6851b5 --path docs

# Restore a whole archive or a subtree (bytes identical to the originals).
limnium restore borg:cd6851b5 --to ./restore
limnium restore borg:cd6851b5 --path docs --to ./docs

# Optional: copy an archive (default: latest) into the vault as a real
# Limnium snapshot; existing vault content is reused (dedup).
limnium import borg --repo /backups/borg --password-ref env:BORG_PASSPHRASE \
  --into-vault [--snapshot cd6851b5] [--tag borg]
```

Selector syntax: `borg:<archive-id-or-prefix>` or `borg:<archive-name>`
(Borg archive names are not hex, so bare names are accepted only with the
`borg:` prefix). Bare 4–64 hex prefixes (that are not decimal vault
sequence numbers) search every attached repository of either kind (restic
and Borg) and fail clearly if none or several match. `--key-file` is stored in the attachment as a
path only; passwords are referenced via `--password-ref` (`env:`, `file:`,
`keychain:`) and never persisted.

`limnium find --snapshot borg:…` maps the vault find filters as follows:
`--tag` matches the Borg archive name exactly; `--source` matches the
archive name prefix/glob (Borg archives do not store restic-style source
tags); all path/extension/size/metadata/content filters behave like the
vault `find`.

### Format coverage

- Repository format version 1: `config` INI, append-only segments
  (`data/<n/segments_per_dir>/<n>`, `BORG_SEG` magic, CRC32-checked
  PUT/DELETE/COMMIT log replay, uncommitted tails discarded), manifest
  object (zero key), archive metadata objects, item streams, and chunk
  objects. The `index.*`/`hints.*`/`integrity.*` files are not needed —
  the log is replayed directly, so stale or missing indexes do not
  matter.
- Encryption modes: `none` (plaintext, SHA-256 IDs), `keyfile`,
  `repokey`, `keyfile-blake2`, `repokey-blake2`, `authenticated`,
  `authenticated-blake2`, and the legacy `passphrase` mode. AES-256-CTR
  with HMAC-SHA256 or BLAKE2b-256 MACs (prefixed 128-byte key) and
  HMAC-SHA256/BLAKE2b-256 object IDs; PBKDF2-HMAC-SHA256 key-file KDF;
  key files (`BORG_KEY <repo-id>` header) and config repokeys embedded
  as base64 msgpack.
- Metadata authentication (TAM, `HKDF_HMAC_SHA512`) is verified for the
  manifest and archive metadata whenever present, and is required when
  the key says `tam_required` (plaintext repositories opt out).
- Compression: `none`, `lz4` (raw block), `zlib`, `lzma` (XZ), `zstd`,
  and `obfuscate` wrappers. Pure-Rust crates only: `lz4_flex`, `flate2`,
  `lzma-rs`, `omnizip-zstd`; no C/FFI.
- Restore materializes directories, regular files, symlinks, hardlinks,
  empty directories, Unix permission bits (including setuid/setgid/
  sticky), and modification/access times (symbolic-link times on Unix).
  Borg `part` (partial-file) items are skipped like Borg's own default
  listing/extraction; files with `chunks_healthy` (damaged-chunk)
  metadata are refused rather than silently restored. On Windows hosts
  without symlink privilege, symlink items are recorded in `skipped`
  instead of failing the restore. Ownership, ACLs, and xattrs are not
  applied on attached restores yet; `--into-vault`
  captures the materialized tree with Limnium's own metadata fidelity and
  content-addressed dedup.
- Borg 2 repositories use a different repository format and are rejected
  with an unsupported-version error; a Borg 2 reader is a follow-up.

### Security notes

- Each object's envelope MAC (HMAC-SHA256 or BLAKE2b-256 over the IV and
  ciphertext) is verified before AES-256-CTR decryption, and every
  decrypted/uncompressed object is checked against its keyed ID hash.
  Manifest and archive metadata TAMs are verified as described above.
- Untrusted repository bytes are bounded: segment count and entry sizes
  (20 MiB object cap), msgpack depth/node/container counts, archive and
  item stream sizes, item counts, per-file chunk counts, decompressed
  chunk output (20 MiB, including lz4/zlib/xz/zstd/obfuscate nesting),
  PBKDF2 iteration counts, and key-file sizes. Item paths are rejected if
  empty, absolute, or containing `.`/`..` components, backslashes, or NUL
  — a malicious repository cannot write outside the restore target.
- The Borg parsers are exposed through
  `limnium_core::untrusted::borg_untrusted_parsers` and driven by the
  `borg_repo` fuzz target (`fuzz/fuzz_targets/borg_repo.rs`), which
  exercises the manifest/archive/item msgpack parsers, the encrypted key
  blob parser, and chunk decompression.

### Fixtures

- `limnium-core/tests/fixtures/borg-repo` — repokey repository generated
  with Borg 1.4.1 (password `limnium-fixture-pass`), two archives
  (`fixture-v1`, `fixture-v2`) containing `hello.txt`, `docs/notes.md`
  (modified in v2), `docs/data.bin` (lz4-compressed chunk), a hardlink
  pair `dir/a-link.txt` + `dir/a.txt`, a symlink `dir/sym`, and an empty
  directory, with the full segment/index/hints/integrity files.
- `limnium-core/tests/fixtures/borg-keyfile-repo` (+
  `borg-keyfile.key`), `borg-blake2-repo`, `borg-auth-repo`, and
  `borg-none-repo` — small single-archive repositories covering the
  keyfile, repokey-blake2, authenticated, and unencrypted modes.
