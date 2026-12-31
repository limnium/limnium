# Appliance image (headless server)

Issue #305 defines a headless Limnium appliance: a minimal Linux image
that runs `limniumd` and optionally `limnium serve` on a dedicated
machine or VM (bare metal, Proxmox, ESXi/VHD/VMDK, cloud VM).

## Shape

- Debian 12 (bookworm) minimal root filesystem, systemd PID 1.
- Unprivileged `limnium` user (UID 10001, no login shell) and
  `/var/lib/limnium/vault` owned by that user (`0750`).
- `/usr/local/bin/limnium` and `/usr/local/bin/limniumd` from a release
  build or the `packaging/docker/Dockerfile` builder stage.
- `limniumd.service` from `packaging/ansible/limniumd.service.j2`
  rendered with `limnium_vault=/var/lib/limnium/vault`, plus hardening:
  `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`,
  `PrivateTmp=true`, `ReadWritePaths=/var/lib/limnium/vault`.
- Optional `limnium-serve.service` on `127.0.0.1:7878` behind a TLS
  reverse proxy or with `--tls-cert`/`--tls-key` mounted `0600`.
- SSH: key-only (`PasswordAuthentication no`, `PermitRootLogin no`).
- No telemetry, no default outbound network, syslog/journald only.

## Build recipe

1. Build the static-ish binaries:
   `cargo build --release --locked -p limnium-cli --bins`
2. Assemble a rootfs with `debootstrap --variant=minbase bookworm rootfs`
   (or start from `debian:bookworm-slim` in a container and export the
   filesystem), then copy the binaries, systemd unit, and an initial
   `serve.json` containing only hashed scoped tokens.
3. Pre-create `/var/lib/limnium/vault` and run
   `limnium --vault /var/lib/limnium/vault init` as the `limnium` user
   (or let the first start do it).
4. Install the rootfs:
   - raw disk: `mkfs.ext4 -d rootfs appliance.ext4 4G` (or
     `virt-make-fs --format=raw`), then `qemu-img convert -O vmdk|vhdx|vhd`
   - cloud: wrap as an AMI/GCE/Azure managed image (owner-gated).
5. Sign the image/hash with the owner's release key and publish
   `SHA256SUMS` next to it.

## First boot checklist

- [ ] `systemctl status limniumd` active; `limnium status` reports the vault.
- [ ] `limnium recovery bundle` saved **offline** with the identity file
      kept separate (the bundle never contains key material).
- [ ] `limnium serve token add` with scoped, expiring tokens; `serve.json`
      has no plaintext secrets at rest (only hashes + credential refs).
- [ ] `serve --tls-cert`/`--tls-key` or a TLS reverse proxy configured;
      `serve --bind` never exposed unauthenticated.
- [ ] Firewall default-deny; only the proxy port and SSH reachable.
- [ ] `limnium verify --seq <latest>` and `limnium drill` scheduled.
- [ ] SIEM/audit forwarding configured if required (see the enterprise
      administration API, issue #303).
- [ ] `limnium admin serve` bound loopback with metrics opt-in
      (`settings.metrics.enabled`) if Prometheus scraping is wanted.

## Updates

Replace the two binaries atomically (install to `.new` then rename),
reload `limniumd`, and run `limnium verify --seq <latest>`. Version
bumps and release artifacts remain owner-gated; see
`docs/distribution.md` and `docs/release.md`.
