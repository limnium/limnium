# Portable vault-on-stick kit

Journalists, researchers, family disaster kits, and field technicians
sometimes need a vault that travels on a USB stick and works on whatever
machine is at hand — including one with no Limnium installed.
`limnium portable` builds a self-contained kit with verified binaries for
the target platforms, a credential-safe vault copy or a reference to an
air-gap export set, restore scripts, a static HTML guide, a deterministic
manifest, and `SHA256SUMS`; `limnium portable verify` re-checks it.

Everything is pure Rust, spawns **no subprocesses**, never auto-executes
anything, never mounts or ejects media, and **never embeds encryption
keys, identity files, or secrets**.

## Quick start

```sh
# 1. Build a kit for the current platform from your vault (default
#    --vault is ~/.limnium/vault, or pass --vault explicitly).
limnium --vault ~/.limnium/vault portable create --out /Volumes/STICK

# 2. Carry extra platforms by pointing at directories that hold each
#    platform's limnium + limniumd (or limnium.exe + limniumd.exe).
limnium --vault ~/.limnium/vault portable create \
  --out /Volumes/STICK \
  --platform macos-aarch64=./dist/macos-aarch64 \
  --platform linux-x86_64=./dist/linux-x86_64 \
  --platform windows-x86_64=./dist/windows-x86_64

# 3. Or reference an air-gap export set instead of copying the vault.
limnium portable create --out /Volumes/STICK \
  --airgap-ref /Volumes/AIRGAP/Limnium-Export-20270115-080000

# 4. Verify a kit at any time (checksums, layout, scripts, binaries,
#    vault/export consistency). Exits non-zero on any failure.
limnium portable verify --dir /Volumes/STICK --json
```

With the kit on an unknown machine and no Limnium installed:

```sh
# Verify with system tools only (macOS/Linux):
cd /Volumes/STICK && shasum -a 256 -c SHA256SUMS   # or: sha256sum -c SHA256SUMS

# Restore snapshot 3 into /tmp/restored (whole snapshot or one path):
scripts/restore.sh 3 /tmp/restored
scripts/restore.sh 3 /tmp/restored docs/report.txt

# Optional: loopback-only read-only WebDAV view (no daemon, no token):
scripts/serve-readonly.sh 7878
# prints http://127.0.0.1:7878/dav/ ; Ctrl+C stops it
```

Windows PowerShell:

```powershell
.\scripts\restore.ps1 -Snapshot 3 -Dest C:\Restore -Path docs\report.txt
.\scripts\serve-readonly.ps1 -Port 7878
```

Or open `index.html` from the stick in any browser: it is a static guide
(no scripts, no external resources, CSP `default-src 'none'`).

## Kit layout

```text
<out>/
  PORTABLE.md                 plain-language runbook
  index.html                  static HTML guide (no JS, no external resources)
  portable.json               deterministic manifest (relocatable; no absolute paths)
  SHA256SUMS                  sha256sum-compatible digests of every file except itself
  bin/
    <platform-label>/
      limnium                 (or limnium.exe for Windows targets)
      limniumd                (or limniumd.exe)
  vault/                      credential-safe vault copy (absent for air-gap reference kits)
    catalog.json
    ...                       vault state minus locks/caches/logs/credentials/keys
  scripts/
    restore.sh                POSIX sh restore helper
    restore.ps1               PowerShell restore helper
    serve-readonly.sh         loopback-only read-only WebDAV launcher
    serve-readonly.ps1
  airgap-reference.json       embedded export.json projection (air-gap reference kits only)
```

Platform labels are sorted; binaries are packaged for every requested
`--platform LABEL=DIR` (or the current platform by default, e.g.
`macos-aarch64`, using the running executable's directory unless
`--bin-dir` is given). A directory must contain both `limnium` and
`limniumd`, or both `limnium.exe` and `limniumd.exe`. Labels may contain
ASCII letters, digits, `-`, `_`, and `.` (1–64 characters).

The restore and server scripts auto-select a matching `bin/<label>` from
the platform's OS/architecture names, fall back to the only packaged
platform when there is exactly one, and honour `LIMNIUM_PLATFORM` to pick
a label explicitly. They use `$KIT_DIR/vault` unless `LIMNIUM_VAULT`
points at an external vault copy (for example the `vault/` folder inside
the air-gap export set named by `airgap-reference.json`).

## What gets packaged

- **Binaries.** `limnium` and `limniumd` are copied and marked executable
  (on Unix). `limniumd` is included for completeness; a kit does not
  require a running daemon to verify or restore.
- **Vault copy.** With no `--airgap-ref`, the selected vault directory is
  copied into `vault/` while holding the vault's exclusive single-writer
  lock (so `limniumd` must be stopped; a running daemon yields `vault is
  locked`). The copy uses the same credential-safety rules as the
  air-gap export: locks (`limnium.lock`, `catalog.lock`, `vault.lock`),
  journals/logs, caches (`hydration`), and configuration/credential
  files (`ai.json`, `serve.json`, `providers.json`, `daemon.json`, …)
  are skipped, and `keys/` contributes only the public
  `keys/signers.json`; private key material (`.pem`, `.key`, …) never
  travels. `portable.json` records the copied file count, bytes, and
  SHA-256 of `vault/catalog.json`, plus plaintext catalog snapshot count
  and max sequence when readable without keys (omitted for sealed
  catalogs).
- **Air-gap export reference.** With `--airgap-ref <EXPORT_SET_DIR>`, the
  set's `export.json` is validated (format version, non-empty set name,
  `verify_ok != false`, `SHA256SUMS` present) and embedded verbatim as
  `airgap-reference.json`; `portable.json` records its SHA-256 and a
  deterministic projection (`set`, media id, catalog digest, snapshots,
  max seq, encrypted flag, files, bytes, verify outcome). No vault bytes
  are copied; the air-gap set stays the data carrier. Passing both a
  vault copy and an air-gap reference is rejected.
- **Scripts.** Generated deterministically; they contain no tokens or
  secrets and are not executable on their own. `serve-readonly.*` runs
  the kit's `limnium serve --bind 127.0.0.1:<port> --webdav` (anonymous
  read-only WebDAV is allowed only on loopback; no token is embedded, no
  daemon is required, and nothing starts automatically).
- **Documentation.** `PORTABLE.md` and `index.html` explain verification,
  restore, the optional local server, and the limits below. `index.html`
  has no scripts and no external resources.

## Determinism

Given the same binaries, vault state (or air-gap export manifest), and
options, `portable create` produces byte-identical kit files: sorted
platforms, binaries, and checksum lines; deterministic scripts, README,
index, and manifest; no wall-clock timestamps (the only time values are
those inherited verbatim from an air-gap export manifest). Copied
binaries are hashed as-is, so different builds produce different
`SHA256SUMS`/manifest hashes — as expected.

## Refreshing and non-empty destinations

- A non-empty `--out` directory is refused without `--force`.
- With `--force`, if the directory is a previous portable kit (has a
  `SHA256SUMS`), only the files listed there and the known top-level kit
  files are removed before writing; empty directories are pruned.
  Unrelated files are **never deleted**.
- In a non-kit directory with `--force`, nothing is deleted; kit files
  are written over only their own paths (a directory occupying a kit
  path is an error). Unrelated files survive.
- Unlisted extra files are reported by `verify` as `extra` +
  `warnings` (`unlisted file: …`) and do not by themselves fail
  verification.

The kit destination must not overlap the vault directory or the
air-gap export set in either direction, and options/binaries/air-gap
manifest are validated before the destination is touched.

## Manifest and verification

`portable.json` schema (`version: 1`):

```json
{
  "version": 1,
  "platforms": [
    {
      "label": "linux-x86_64",
      "binaries": [
        {"path": "bin/linux-x86_64/limnium", "sha256": "…", "bytes": 123456},
        {"path": "bin/linux-x86_64/limniumd", "sha256": "…", "bytes": 234567}
      ]
    }
  ],
  "vault": {
    "root": "vault",
    "files": 42,
    "bytes": 1048576,
    "catalog_sha256": "…",
    "catalog_snapshots": 3,
    "catalog_max_seq": 3
  },
  "scripts": [
    {"path": "scripts/restore.sh", "sha256": "…", "bytes": 2048}
  ],
  "files": 50,
  "bytes": 2097152,
  "checksums": "SHA256SUMS",
  "readme": "PORTABLE.md",
  "index": "index.html"
}
```

`airgap_reference` replaces `vault` for air-gap reference kits:
`{file, set, version, limnium_version, media_id, created_ms,
catalog_digest?, snapshots, max_seq, encrypted, files, bytes,
verify_ok?, sha256}`. `files`/`bytes` count the payload files listed in
`SHA256SUMS` excluding `portable.json` and `SHA256SUMS` itself.

`limnium portable verify --dir <KIT>` reports:

```json
{
  "ok": true,
  "dir": "/Volumes/STICK",
  "version": 1,
  "files_checked": 51,
  "bytes_checked": 2097274,
  "manifest_ok": true,
  "platforms": 1,
  "scripts_ok": true,
  "vault_ok": true,
  "airgap_ok": true,
  "binaries_ok": true,
  "missing": [],
  "mismatched": [],
  "extra": [],
  "warnings": [],
  "errors": []
}
```

Verification is read-only: it never executes a script or binary, never
opens the vault copy, and never writes into the kit. It re-checks:

1. **Checksums:** every `SHA256SUMS` line is parsed strictly (64-hex
   digest + safe relative path); missing files go to `missing`, changed
   files to `mismatched`, and both are errors. Unlisted regular files
   (except OS metadata and `SHA256SUMS` itself) go to `extra` and
   `warnings`.
2. **Manifest:** `portable.json` parses, has version 1, canonical file
   names, required files listed, payload file/byte counts match the
   checksum set and on-disk sizes, and `index.html` is a static guide
   (contains no `<script`).
3. **Binaries:** every platform has binaries inside its own
   `bin/<label>/` directory, listed in checksums, and matching the
   manifest's SHA-256 and size.
4. **Scripts:** the four required scripts exist, are listed, match the
   manifest hashes, contain the expected markers (`#!/bin/sh`,
   `restore`, `limnium`, `--vault`, `serve`, `--webdav`,
   `127.0.0.1`, …), and embed no `token=`.
5. **Vault consistency:** every listed non-transient vault file exists
   and hashes; file count/bytes match `vault.files`/`vault.bytes`;
   `vault/catalog.json` SHA-256 matches `vault.catalog_sha256` (and
   snapshot count/max seq match when recorded). Transient lock/log/cache
   files created by opening the copy are ignored, and unrelated files
   are only warnings.
6. **Air-gap reference consistency:** `airgap-reference.json` exists,
   is listed, matches its recorded SHA-256, parses as an export manifest,
   records `verify_ok != false`, and matches every projected field in
   `portable.json`.

CLI exit status is non-zero whenever `ok` is false (`portable verify`
uses the standard JSON error/verify convention). Missing kit directories
or a non-directory path return an explicit error.

## Honest limits

- **No keys or secrets.** The kit never contains encryption keys,
  identity files, tokens, or passwords. An encrypted vault copy still
  needs your recipient identity file (kept separately offline) to unlock
  metadata or decrypt; restore that from your own backup first. Private
  keys in the vault directory (`.pem`, `.key`, `keys/` except public
  `keys/signers.json`) are deliberately excluded.
- **Signing and Gatekeeper/SmartScreen.** `portable create` does not sign
  or notarize binaries. On macOS Gatekeeper may quarantine a copied
  binary; verify `SHA256SUMS` and approve consciously (or build/notarize
  signed binaries yourself). Windows SmartScreen may warn about unsigned
  executables.
- **Executable permissions on mounted media.** FAT/exFAT USB sticks do
  not store Unix executable bits. Run `chmod +x bin/<platform>/limnium
  bin/<platform>/limniumd scripts/*.sh` after copying, or invoke
  `sh scripts/restore.sh …`. The PowerShell scripts do not need +x.
- **Point-in-time copy.** The vault copy is taken under the vault's
  exclusive lock; stop `limniumd` before refreshing. Writes made to the
  kit's vault (for example running `limniumd` directly against it) are
  not reflected in the original vault; the kit is a separate copy.
- **Air-gap reference kits are not self-contained data.** They carry
  binaries, scripts, and the export manifest projection; the vault bytes
  remain on the referenced air-gap export set. Keep that set with its
  `SHA256SUMS` and `vault/` folder; verification checks the embedded
  reference, not the detached set.
- **Verification is checksum/consistency, not a restore drill.**
  `verify_portable` never executes binaries or opens the vault copy. For
  a full cryptographic check, copy the kit vault to a writable location
  and run `limnium verify` (and a restore drill) there.
- **No daemon auto-start and no auto-run.** Nothing in the kit starts
  `limniumd`, mounts the media, or executes a script automatically. The
  read-only server launcher is opt-in, loopback-only (`127.0.0.1`), and
  uses anonymous read-only WebDAV because no tokens are embedded; it is
  not an authenticated network service.
- **Platform binaries are not guaranteed to run everywhere.** Packaging
  matches binaries to the platform label you provide; the kit does not
  verify the binaries' architecture against the label beyond their file
  names. `limniumd` is copied but verification/tests exercise restore
  scripts on their host platform only.
- **Large kits take time and space.** Copying and verifying hashes every
  binary and vault file; size is dominated by the vault copy and the
  platform binaries (debug builds are especially large).
