# Fresh-machine migration: no cruft, explicit secrets

`limnium migrate plan` turns vault snapshots into a reviewable manifest
for building a clean new Mac without inheriting the old home's cruft,
while keeping file-based secrets visible as a separate manual checklist
([#342](https://github.com/limnium/limnium/issues/342)).

```sh
limnium --vault /Volumes/VAULT/vault migrate plan \
  --snapshot 1 --out migration-plan.json --json

limnium --vault /Volumes/VAULT/vault migrate verify \
  --plan migration-plan.json --target /Users/<new> --hash-sample 16 --json
```

## What the plan contains

- **`restore`** — user data entries (files, directories, symlinks) to
  restore selectively from the selected snapshots. Later snapshot
  sequences override earlier ones for the same path; warnings note
  overrides and any `Users/...` path prefix from Time Machine imports.
- **`secrets`** — credential files classified out of the bulk restore:
  `.ssh/`, `.gnupg/`, cloud CLI directories (`.aws`, `.kube`, `.docker`),
  `.config/`, keychains, `.env*`, `.netrc`/`.npmrc`/`.pypirc`,
  `.git-credentials`, `id_rsa`/`id_ed25519`/`id_ecdsa` keys, and
  `.pem`/`.key`/`.p12`/`.pfx`/`.mobileprovision`/`.ovpn` files. They are
  listed with categories; handle them manually and never put plaintext
  secrets in iCloud.
- **`exclusions`** — default no-cruft exclusions with counts and samples:
  `Library/` app state, `Caches`, `DerivedData`, `node_modules`,
  `__pycache__`, virtualenvs, `target`, `build`, `dist`, `coverage`,
  `.Trash`, OS metadata, `.icloud` placeholders and special files.
  App-managed native data (`Library/Mail`, `Library/Messages`,
  `Library/Mobile Documents`, `*.photoslibrary`) is flagged in
  `native_data` for native exports or a narrow Migration Assistant
  salvage account. Use repeatable `--include <PREFIX>` to override a
  default exclusion (for example a project directory named `build`) and
  `--exclude <PREFIX>` for explicit denies.
- **`checklists`** — guidance for data restore, secrets/hardware-bound
  items, Apple Account/iCloud sign-in order, fresh app installation, and
  verification. Limnium does **not** migrate macOS Keychain, passkeys,
  apps, TCC permissions, or Apple Account state; iCloud Keychain handles
  synced passwords/passkeys and login-keychain-only items may require
  re-authentication or a narrow MA salvage account.
- **`warnings`** — recovered snapshots, path overrides, truncated scans,
  Time Machine root prefixes, native data and secret lists.

The planner is read-only and deterministic over the selected manifests.
On very large homes, plan per top-level snapshot batch or use `--snapshot`.

## Verification

`migrate verify` checks every `restore` entry against `--target`:

- path exists with the expected kind (file/directory/symlink), file
  size, and symlink target;
- SHA-256 of evenly spaced regular files (`--hash-sample N`, default 8),
  or every regular file with `--full-hash` (slow for large trees);
- `missing` and `mismatches` lists (same-size corruption is caught by
  hashing);
- `secrets_present` reports secret paths already present in the target
  for manual review.

The command exits non-zero when any restore entry is missing or
mismatched. Treat `secrets_present` as an audit hint, not a failure.

## Recommended fresh-Mac order

1. Fresh-install macOS and create a local admin account; keep iCloud
   Desktop & Documents, Optimize Mac Storage and iCloud Photos off.
2. Restore selected trusted snapshots to a staging folder with
   `limnium restore --fidelity report`; review the fidelity report.
3. Copy the curated tree into the new home; bring recovered 2023 files
   in separately from a reviewed reconstruction/merge staging tree.
4. Run `limnium migrate verify` and resolve every missing/mismatch.
5. Sign into the Apple Account/iCloud Keychain later; restore file-based
   secrets manually; reinstall apps fresh; re-grant TCC permissions.
6. Keep old machines, the vault, and an independent offsite copy until
   the new Mac has been verified for 2–4 weeks.
