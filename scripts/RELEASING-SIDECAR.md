# Releasing the Sidecar

For the maintainer. Nodes install only what the signed manifest describes.

## Once: create the release key

On a trusted machine, outside the repository. Keep an offline backup: without the
key no node accepts another release until its administrator replaces the public key.

```bash
openssl genpkey -algorithm ed25519 -out /secure/release-key.pem
openssl pkey -in /secure/release-key.pem -pubout -out scripts/sidecar-update-public.pem
```

Commit only `scripts/sidecar-update-public.pem`. CI rejects a private key in `scripts/`.

## Every release

1. Raise `SIDECAR_VERSION` in `scripts/pve-sensors-api.py`, also if only another
   package file changed, because Home Assistant compares versions. Merge to `main`.
2. In a full, up-to-date clone:

   ```bash
   git fetch origin && python3 scripts/sidecar-manifest.py build origin/main
   node scripts/sign-sidecar-release.mjs /secure/release-key.pem \
     scripts/sidecar-update-manifest.json scripts/sidecar-update-manifest.json.sig
   python3 scripts/sidecar-manifest.py check
   ```

3. Commit `sidecar-update-manifest.json`, `sidecar-update-manifest.json.sig` and
   `sidecar-versions.json` together and merge them to `main`. This publishes the release.

The package is every file in `scripts/` named like `pve-sensors-*.py`, `.service`,
`.timer` or `.path`; new files need no other change. Two limits:

- Files removed from the package stay on the nodes.
- A new unit is installed, but only enabled when the installer runs again.

To withdraw a release, publish a new one with a higher version. Nodes never downgrade.
