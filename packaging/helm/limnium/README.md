# Limnium Helm chart

Deploys the headless `limniumd` daemon with a persistent vault volume
(and optionally a read-only `limnium serve` endpoint).

```sh
helm install my-vault packaging/helm/limnium \
  --set persistence.size=100Gi
```

- One writer per vault: the Deployment uses the `Recreate` strategy with
  a ReadWriteOnce volume.
- Credentials and `serve.json` tokens are never put in `values.yaml`:
  create a Secret containing `serve.json` and reference it via
  `serve.existingSecret`.
- The container runs as UID/GID 10001 with a read-only root filesystem
  and no Linux capabilities.

Validate templates locally:

```sh
helm lint packaging/helm/limnium
helm template my-vault packaging/helm/limnium
```
