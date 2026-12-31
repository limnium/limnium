# Distribution, packaging, and updates

Issue #305 completes the distribution story: signed artifacts ready for
every OS, container/Helm/Ansible recipes, a headless appliance image,
mobile companion, restore targets, and developer SDKs.

**Owner-gated steps.** Signing identities, notarization, store
submissions, cloud marketplace listings, and version bumps are the
owner's decisions. This repository prepares and documents them but
never performs them. See `docs/marketplace.md` and the signing sections
of `docs/release.md`.

## Platform packages

| Platform | Artifact(s) | Location | Signing |
|---|---|---|---|
| macOS | `Limnium.app` (universal), DMG + `SHA256SUMS`, Homebrew cask/formula, Sparkle appcast | `scripts/package-macos-app.sh`, `packaging/macos/`, `packaging/homebrew-*`, `packaging/appcast/` | Developer ID + notarization owner-gated (#198); appcast is signed for Sparkle |
| Windows | Zip, optional MSI (`limnium.wxs`), winget, Scoop, Chocolatey, **MSIX** | `scripts/package-windows.ps1`, `packaging/windows/`, `packaging/winget/`, `packaging/scoop/`, `packaging/chocolatey/`, `packaging/msix/` | Authenticode certificate owner-gated; MSIX `Publisher` must match the signing cert subject |
| Linux | `.deb` / `.rpm`, tarball, systemd unit, AppImage, Flatpak manifest | `scripts/package-linux.sh`, `scripts/package-linux-appimage.sh`, `packaging/linux/`, `packaging/flatpak/` | Packages can be signed with the owner's GPG key; Flathub submission is owner-gated |
| Container | `packaging/docker/Dockerfile` (multi-stage, pure-Rust builder, slim runtime, non-root UID 10001) | `packaging/docker/` | Image signing/publishing to `ghcr.io/limnium` is owner-gated |
| Kubernetes | Helm chart with PVC, Recreate strategy, hardened pod security | `packaging/helm/limnium/` | Chart publishing (OCI) owner-gated |
| Linux fleet | Ansible playbook + systemd drop-in template | `packaging/ansible/` | None |
| Appliance | Headless server image recipe/docs | `docs/appliance.md` | Owner supplies rootfs signing/secure boot keys |

### Windows MSIX

`packaging/msix/AppxManifest.xml` declares the full-trust desktop
package, `limnium://` protocol, and x64 target. To build (Windows host):

1. Stage `Limnium.exe`, `limnium.exe`, `limniumd.exe`, and the PNG
   tile assets under `staging/`.
2. Replace `Publisher="CN=Limnium"` in `AppxManifest.xml` with the
   owner's code-signing certificate subject.
3. `makeappx pack /d staging /p Limnium.msix`
4. `signtool sign /fd SHA256 /f <cert>.pfx /p <password> Limnium.msix`
5. Store submission (Microsoft Store) is owner-gated.

winget, Scoop, and Chocolatey manifests already live in `packaging/`;
update their checksums with `scripts/update-distribution-manifests.py`
when the owner publishes a release. `packaging/msix/` carries no
signing keys.

### macOS and Sparkle

`docs/release.md` documents the ad-hoc pipeline, Developer ID secrets
(`MACOS_CERTIFICATE`, notarization credentials), and Sparkle 2 feed.
Notarization and appcast publication remain owner-gated (#198). Local
verification: `scripts/release-preflight.sh`, `scripts/reproduce-release.sh`.

### Linux packages

`scripts/package-linux.sh` builds `.deb`/`.rpm` with the systemd unit
from `packaging/linux/limniumd.service`; `scripts/package-linux-appimage.sh`
stages the AppImage; `packaging/flatpak/org.limnium.Limnium.yml` is a
Flathub-ready draft. Shell completions and man pages are generated from
the binary's clap tree (`limnium completions`, `limnium man`).

## Headless Docker, Helm, and Ansible

```sh
# container
docker build -f packaging/docker/Dockerfile -t limnium/limnium:local .
docker run -v limnium-vault:/vault limnium/limnium:local
# helm
helm template my-vault packaging/helm/limnium
helm install my-vault packaging/helm/limnium --set persistence.size=100Gi
# ansible
ansible-playbook -i inventory.ini packaging/ansible/limnium.yml \
  -e limnium_bin_dir=/srv/limnium/bin
```

The container initializes `/vault` on first start (entrypoint) and runs
`limniumd run`. Credentials and `serve.json` tokens are never baked into
images or charts; mount a Secret and reference it via
`serve.existingSecret`.

## Headless appliance image

See `docs/appliance.md` for the build recipe and hardening checklist
(read-only root filesystem, dedicated user, systemd unit, no telemetry,
explicit network listeners, SSH key-only access, recovery kit pairing).

## Mobile companion

See `docs/mobile-companion.md`. The companion is an installable PWA
served by `limnium serve --companion`, using scoped expiring tokens and
an optional `approve` capability for action approvals.

## Restore and export targets

| Target | Command | Notes |
|---|---|---|
| Docker/Podman volume | `limnium restore N --export docker-volume --to DIR\|FILE.tar` | `.limnium-volume.json` manifest |
| OCI container image | `limnium restore N --export oci-image --to FILE.tar` | OCI image layout; snapshot under `/data`; `podman load`/`skopeo`/`docker load` |
| Kubernetes PVC | `limnium restore N --export k8s-pvc --to DIR\|FILE.tar` | Package with `data.tar.gz`, `pvc.yaml`, `restore-pod.yaml`, `restore.sh`, `manifest.json` |
| VM disk images | `limnium restore N --export qcow2\|vhdx\|vmdk\|vhd --to FILE` | Bootable GPT + EROFS partition; `--initramfs-to`/`--busybox` optional |
| NBD client scripts | `limnium export nbd-scripts --snapshot N --listen ADDR --out DIR` | Linux NBD, auth proxy (no embedded tokens), iSCSI gateway/client scripts |
| NBD server | `limnium export nbd --snapshot N --listen ADDR` | Read-only block export; pair with the scripts above |
| Sparsebundle / raw / EROFS | `limnium export`, `limnium restore --export` | Existing formats |

VMDK and VHD join QCOW2/VHDX; all four self-verify the EROFS image and
are deterministic. VMDK legally embeds the target file basename in its
descriptor, so byte identity across exports holds when the basename is
the same (e.g. `first/disk.vmdk` and `second/disk.vmdk`). The OCI image
layout is a deterministic tar (`oci-layout`, `index.json`,
`blobs/sha256/...`) with an amd64/linux config, `WorkingDir /data`, and
one gzip layer.

## SBOM and checksums

Generate a deterministic CycloneDX 1.5 SBOM from `Cargo.lock`:

```sh
python3 scripts/generate-sbom.py --output dist/sbom.cdx.json
```

The script sorts components by name/version, derives a deterministic
`serialNumber` from the content, and honors `SOURCE_DATE_EPOCH` for the
metadata timestamp. Release checksums (`SHA256SUMS`) are produced by the
existing packaging scripts; container images and artifacts should be
attested (provenance/SBOM) by the owner's release workflow.

## Developer ecosystem

- SDKs: `sdk/python/`, `sdk/js/`, Rust via `limnium-core` — see
  `sdk/rust/README.md`.
- Plugin/hook SDK: `docs/plugin-sdk.md`, example plugins in
  `examples/plugins/`, conformance vectors in `conformance/plugins/`.
- REST API + OpenAPI: the enterprise control-plane REST API and OpenAPI specification (issue #303).
- CLI JSON schemas: every command supports `--json`; raw bytes use
  `limnium cat`. Completions/man pages: `limnium completions --shell <sh>`
  and `limnium man --out DIR`.

## Tests

- `limnium-core/tests/restore_targets.rs` — VMDK/VHD byte round-trips
  (with `qemu-img` cross-check when available), OCI layout parsing,
  deterministic PVC packages, NBD/iSCSI scripts + auth proxy relay.
- `limnium-cli/tests/restore_targets_cli.rs` — CLI restore exports,
  `export nbd-scripts`, companion pairing/approvals, plugin commands,
  packaging/recipe smoke checks, Python/JS SDK tests, and documentation
  verification.
