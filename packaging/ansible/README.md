# Ansible recipe

`limnium.yml` installs the headless `limnium`/`limniumd` daemon on a
Linux host, initializes the vault, and enables the systemd unit.

```sh
ansible-playbook -i inventory.ini packaging/ansible/limnium.yml \
  -e limnium_bin_dir=/path/to/release/binaries
# or from a release tarball
ansible-playbook -i inventory.ini packaging/ansible/limnium.yml \
  -e limnium_tarball_url=https://github.com/limnium/limnium/releases/download/vX.Y.Z/limnium-linux-x86_64.tar.gz \
  -e limnium_tarball_sha256=<SHA256SUMS entry>
```

The playbook never templates secrets: create `serve.json` tokens (hashed)
and credentials on the host or via the OS keychain. Review the systemd
unit's `ReadWritePaths` if you move the vault away from
`/var/lib/limnium/vault`.
