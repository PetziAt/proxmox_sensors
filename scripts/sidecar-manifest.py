#!/usr/bin/env python3
"""Build and validate the signed Sidecar release manifest.

  build <commit>  Describe the Sidecar package of <commit> in
                  sidecar-update-manifest.json and set latest_stable in
                  sidecar-versions.json. The result still has to be signed.
  check           Validate both files against each other, the signature and the
                  git history (used by CI).

sidecar-update-manifest.json is what pve-sensors-update installs. It is only
accepted with a valid Ed25519 signature (sidecar-update-manifest.json.sig) of
the key in sidecar-update-public.pem. sidecar-versions.json stays as it is for
released versions of the integration, which read latest_stable from it.

Release flow: merge the Sidecar change first, then describe its main commit in
a separate commit or PR. The private key stays outside the repository:

  git fetch origin && python3 scripts/sidecar-manifest.py build origin/main
  node scripts/sign-sidecar-release.mjs /secure/release-key.pem \\
      scripts/sidecar-update-manifest.json scripts/sidecar-update-manifest.json.sig
  python3 scripts/sidecar-manifest.py check

Commit all three files together. Works offline on the local git history; run
from a full clone.

"origin/main" is whatever the clone calls origin: in a fork it is the fork's
main. The authoritative check is the CI run on the upstream repository
(pull requests into it and pushes to its main).
"""

import argparse
import ast
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

SCRIPTS = "scripts"
VERSION_RE = re.compile(r"\d+\.\d+\.\d+")
ROOT = Path(__file__).resolve().parent.parent
UPDATER_PATH = Path(__file__).resolve().parent / "pve-sensors-update.py"
VERSIONS_NAME = "sidecar-versions.json"
MANIFEST_NAME = "sidecar-update-manifest.json"
SIGNATURE_NAME = MANIFEST_NAME + ".sig"
PUBLIC_KEY_NAME = "sidecar-update-public.pem"


def load_updater():
    """The checks here are the ones a node applies, so use the node's code."""
    spec = importlib.util.spec_from_file_location("pve_sensors_update", UPDATER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ManifestError(Exception):
    pass


def scripts_path(name):
    return ROOT / SCRIPTS / name


def git(*args):
    result = subprocess.run(
        ["git", "-C", str(ROOT), *args], capture_output=True, check=False
    )
    if result.returncode != 0:
        raise ManifestError(
            f"git {' '.join(args)} failed: {result.stderr.decode(errors='replace').strip()}"
        )
    return result.stdout


def require_on_main(commit, main_ref):
    # A commit that is only reachable from a PR or fork may disappear or never be
    # served under the official repository's raw URL.
    git("rev-parse", "--verify", f"{main_ref}^{{commit}}")
    result = subprocess.run(
        ["git", "-C", str(ROOT), "merge-base", "--is-ancestor", commit, main_ref],
        capture_output=True, check=False,
    )
    if result.returncode != 0:
        raise ManifestError(
            f"commit {commit} is not on {main_ref}; merge the Sidecar change first, "
            "then pin a commit from main"
        )


def package_at(commit, updater):
    """{name: content} of every package file in scripts/ of COMMIT."""
    listing = git("ls-tree", "--name-only", f"{commit}:{SCRIPTS}").decode().splitlines()
    names = sorted(name for name in listing if updater.PACKAGE_NAME_RE.fullmatch(name))
    return {name: git("show", f"{commit}:{SCRIPTS}/{name}") for name in names}


def check_package(package, updater, label):
    """Apply the checks a node applies before installing. Returns the version."""
    missing = [name for name in updater.REQUIRED_FILES if name not in package]
    if missing:
        raise ManifestError(f"{label} lacks {', '.join(missing)}")
    for name, data in package.items():
        if name.endswith(".py"):
            try:
                ast.parse(data.decode("utf-8"))
            except (SyntaxError, ValueError) as err:
                raise ManifestError(f"{name} of {label} is not valid Python: {err}") from err
    version, has_loopback = updater.inspect_source(package[updater.API_FILE].decode("utf-8"))
    if version is None:
        raise ManifestError(f"{label} has no SIDECAR_VERSION")
    # A Sidecar without it answers 403, so every update to it would roll back.
    if not has_loopback:
        raise ManifestError(f"{label} has no loopback {updater.LOOPBACK_HEALTH_PATH} access")
    return version


def load_versions():
    path = scripts_path(VERSIONS_NAME)
    try:
        versions = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as err:
        raise ManifestError(f"Cannot read {path}: {err}") from err
    if not isinstance(versions, dict):
        raise ManifestError(f"{path} must contain a JSON object")
    version = versions.get("schema_version")
    # bool is a subclass of int: reject `true` explicitly
    if type(version) is not int or version != 1:
        raise ManifestError(f"{VERSIONS_NAME}: schema_version must be the integer 1")
    return versions


def build(commit, main_ref, updater):
    full = git("rev-parse", "--verify", f"{commit}^{{commit}}").decode().strip()
    require_on_main(full, main_ref)
    package = package_at(full, updater)
    version = check_package(package, updater, f"the Sidecar package at {full}")
    versions = load_versions()
    manifest = {
        "schema_version": updater.MANIFEST_SCHEMA,
        "version": version,
        "revision": full,
        "files": {name: hashlib.sha256(data).hexdigest() for name, data in package.items()},
    }
    raw = (json.dumps(manifest, indent=2) + "\n").encode()
    updater.parse_manifest(raw)
    if len(raw) > updater.MANIFEST_MAX_BYTES:
        raise ManifestError(f"{MANIFEST_NAME} would exceed {updater.MANIFEST_MAX_BYTES} bytes")
    versions["latest_stable"] = version
    scripts_path(MANIFEST_NAME).write_bytes(raw)
    # The old signature can never match the new manifest.
    scripts_path(SIGNATURE_NAME).unlink(missing_ok=True)
    scripts_path(VERSIONS_NAME).write_text(json.dumps(versions, indent=2) + "\n", encoding="utf-8")
    print(f"Described Sidecar {version} at {full} ({len(package)} files). Sign it with:\n"
          f"  node scripts/sign-sidecar-release.mjs PRIVATE_KEY "
          f"{SCRIPTS}/{MANIFEST_NAME} {SCRIPTS}/{SIGNATURE_NAME}")


def check_no_private_key():
    for path in sorted((ROOT / SCRIPTS).glob("**/*")):
        if path.suffix in (".pem", ".key") and b"PRIVATE KEY" in path.read_bytes():
            raise ManifestError(f"{path} is a private key and must never be committed")


def check_signed_release(latest, main_ref, updater):
    raw = scripts_path(MANIFEST_NAME).read_bytes()
    if len(raw) > updater.MANIFEST_MAX_BYTES:
        raise ManifestError(f"{MANIFEST_NAME} exceeds {updater.MANIFEST_MAX_BYTES} bytes")
    key = scripts_path(PUBLIC_KEY_NAME)
    signature = scripts_path(SIGNATURE_NAME)
    for path in (key, signature):
        if not path.is_file():
            raise ManifestError(f"{MANIFEST_NAME} needs {path.name}")
    updater.verify_signature(raw, signature.read_bytes(), str(key))
    release = updater.parse_manifest(raw)
    if release["version"] != latest:
        raise ManifestError(
            f"{MANIFEST_NAME} describes {release['version']}, latest_stable is {latest}")
    require_on_main(release["revision"], main_ref)
    package = package_at(release["revision"], updater)
    if set(package) != set(release["files"]):
        difference = sorted(set(package) ^ set(release["files"]))
        raise ManifestError(f"{MANIFEST_NAME} and its revision differ in {', '.join(difference)}")
    for name, data in package.items():
        digest = hashlib.sha256(data).hexdigest()
        if digest != release["files"][name]:
            raise ManifestError(f"{name}: manifest says {release['files'][name]}, file is {digest}")
    version = check_package(package, updater, "the released Sidecar package")
    if version != latest:
        raise ManifestError(f"the released Sidecar reports {version}, latest_stable is {latest}")
    print(f"Signed Sidecar release {latest} at {release['revision']} OK")


def check(main_ref, updater):
    check_no_private_key()
    latest = load_versions().get("latest_stable")
    if not isinstance(latest, str) or not VERSION_RE.fullmatch(latest):
        raise ManifestError("latest_stable must be a x.y.z version")

    head = scripts_path(updater.API_FILE).read_text(encoding="utf-8")
    try:
        head_version, _ = updater.inspect_source(head)
    except updater.UnknownVersion as err:
        # A development version on main is fine; it is just never released.
        print(f"Warning: {updater.API_FILE}: {err}, skipping comparison with latest_stable")
        head_version = None
    if head_version and updater.parse_version(head_version) < updater.parse_version(latest):
        raise ManifestError(
            f"{updater.API_FILE} is {head_version}, older than latest_stable {latest}")

    if scripts_path(MANIFEST_NAME).exists():
        check_signed_release(latest, main_ref, updater)
    elif scripts_path(SIGNATURE_NAME).exists():
        raise ManifestError(f"{SIGNATURE_NAME} without {MANIFEST_NAME}")
    else:
        print(f"latest_stable {latest} OK, no signed release published (updater inactive)")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--main-ref", default="origin/main",
        help="ref of the official main branch (default: origin/main)",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    build_parser = sub.add_parser("build", help="describe the Sidecar package of a commit")
    build_parser.add_argument("commit")
    sub.add_parser("check", help="validate manifest, signature and versions")
    args = parser.parse_args(argv)
    updater = load_updater()
    try:
        if args.command == "build":
            build(args.commit, args.main_ref, updater)
        else:
            check(args.main_ref, updater)
    except (ManifestError, updater.UpdateError, OSError, ValueError) as err:
        print(f"Error: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
