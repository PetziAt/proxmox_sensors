#!/usr/bin/env node
// Run only on a trusted signing host. The private key path must be outside git.
// Signs the exact bytes of the manifest written by `sidecar-manifest.py build`.
import { readFileSync, writeFileSync } from 'node:fs';
import { createPrivateKey, sign } from 'node:crypto';

const args = process.argv.slice(2);
if (args.length !== 3) {
  throw new Error('Usage: sign-sidecar-release.mjs PRIVATE_KEY MANIFEST OUTPUT_SIGNATURE');
}
const key = createPrivateKey(readFileSync(args[0]));
if (key.asymmetricKeyType !== 'ed25519') {
  throw new Error('Expected an Ed25519 private key');
}
const manifest = readFileSync(args[1]);
// Same limit as MANIFEST_MAX_BYTES in pve-sensors-update.py.
if (!manifest.length || manifest.length > 8192) {
  throw new Error('Invalid manifest size');
}
writeFileSync(args[2], sign(null, manifest, key), { flag: 'wx', mode: 0o644 });
