"""Tests for scripts/sidecar-manifest.py against a temporary git repository.

Run: python3 -m unittest discover -s scripts -p "test_sidecar_*.py"

Signatures are made with a throwaway key created for the test run.
"""

import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
TOOL = SCRIPTS / "sidecar-manifest.py"
GIT_ENV = {
    "GIT_AUTHOR_NAME": "test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "test", "GIT_COMMITTER_EMAIL": "test@example.invalid",
    "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
}
MANIFEST = "sidecar-update-manifest.json"
SIGNATURE = MANIFEST + ".sig"
KEY = "sidecar-update-public.pem"


def sidecar(version, loopback=True):
    text = f'SIDECAR_VERSION = "{version}"\n'
    if loopback:
        text += 'LOOPBACK_HEALTH_PATH = "/health?compat=1"\n'
    return text


class ManifestToolTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.keys)
        for name in ("release", "other"):
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519",
                            "-out", str(cls.keys / f"{name}.pem")], check=True, capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", str(cls.keys / f"{name}.pem"), "-pubout",
                            "-out", str(cls.keys / f"{name}.pub")], check=True, capture_output=True)

    def setUp(self):
        self.repo = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.repo)
        self.scripts = self.repo / "scripts"
        self.scripts.mkdir()
        self.git("init", "-q", "-b", "main")
        self.write_versions({"schema_version": 1, "latest_stable": "1.1.1"})

        spec = importlib.util.spec_from_file_location("sidecar_manifest", TOOL)
        self.tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.tool)
        self.tool.ROOT = self.repo

    # --- helpers ------------------------------------------------------------

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.repo), *args], check=True, capture_output=True,
            text=True, env={**os.environ, **GIT_ENV},
        ).stdout.strip()

    def commit_package(self, text, files=None):
        package = {"pve-sensors-api.py": text, "pve-sensors-update.py": "print('update')\n",
                   "pve-sensors-update.timer": "[Timer]\nOnCalendar=daily\n",
                   "install-sidecar.sh": "not part of the package\n", **(files or {})}
        for name, content in package.items():
            if content is None:
                (self.scripts / name).unlink(missing_ok=True)
            else:
                (self.scripts / name).write_text(content)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "sidecar")
        return self.git("rev-parse", "HEAD")

    def set_main(self, commit):
        self.git("update-ref", "refs/remotes/origin/main", commit)

    def write_versions(self, data):
        (self.scripts / "sidecar-versions.json").write_text(json.dumps(data))

    def read(self, name):
        return json.loads((self.scripts / name).read_text())

    def sign(self, key="release"):
        (self.scripts / SIGNATURE).unlink(missing_ok=True)
        subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin",
                        "-inkey", str(self.keys / f"{key}.pem"), "-in", str(self.scripts / MANIFEST),
                        "-out", str(self.scripts / SIGNATURE)], check=True, capture_output=True)
        shutil.copy(self.keys / "release.pub", self.scripts / KEY)

    def edit_manifest(self, **changes):
        (self.scripts / MANIFEST).write_text(json.dumps({**self.read(MANIFEST), **changes}))
        self.sign()

    def release(self, version="1.2.0"):
        commit = self.commit_package(sidecar(version))
        self.set_main(commit)
        self.assertEqual(self.run_tool("build", "origin/main"), 0)
        self.sign()
        return commit

    def run_tool(self, *args):
        return self.tool.main(list(args))

    # --- tests --------------------------------------------------------------

    def test_build_sign_check_round_trip(self):
        commit = self.release()
        manifest = self.read(MANIFEST)
        self.assertEqual(manifest["version"], "1.2.0")
        self.assertEqual(manifest["revision"], commit)
        self.assertEqual(set(manifest["files"]), {
            "pve-sensors-api.py", "pve-sensors-update.py", "pve-sensors-update.timer"})
        self.assertEqual(self.read("sidecar-versions.json"),
                         {"schema_version": 1, "latest_stable": "1.2.0"})
        self.assertEqual(self.run_tool("check"), 0)

    @unittest.skipUnless(shutil.which("node"), "node required")
    def test_signing_script_produces_accepted_signature(self):
        self.release()
        (self.scripts / SIGNATURE).unlink()
        command = ["node", str(SCRIPTS / "sign-sidecar-release.mjs"), str(self.keys / "release.pem"),
                   str(self.scripts / MANIFEST), str(self.scripts / SIGNATURE)]
        subprocess.run(command, check=True)
        self.assertEqual(self.run_tool("check"), 0)
        # never overwrites a signature
        self.assertNotEqual(subprocess.run(command, capture_output=True, check=False).returncode, 0)

    @unittest.skipUnless(shutil.which("node"), "node required")
    def test_signing_script_shares_the_size_limit(self):
        limit = self.tool.load_updater().MANIFEST_MAX_BYTES
        source, target = self.repo / "m", self.repo / "s"
        for size, ok in ((limit, True), (limit + 1, False)):
            source.write_bytes(b"x" * size)
            target.unlink(missing_ok=True)
            result = subprocess.run(
                ["node", str(SCRIPTS / "sign-sidecar-release.mjs"), str(self.keys / "release.pem"),
                 str(source), str(target)], capture_output=True, check=False)
            self.assertEqual(result.returncode == 0, ok, size)

    def test_check_without_signed_release(self):
        self.commit_package(sidecar("1.2.0"))
        self.assertEqual(self.run_tool("check"), 0)

    def test_new_manifest_drops_the_old_signature(self):
        self.release()
        self.set_main(self.commit_package(sidecar("1.3.0")))
        self.assertEqual(self.run_tool("build", "origin/main"), 0)
        self.assertFalse((self.scripts / SIGNATURE).exists())
        self.assertEqual(self.run_tool("check"), 1)  # unsigned

    def test_wrong_key_or_changed_manifest_rejected(self):
        self.release()
        self.sign("other")
        self.assertEqual(self.run_tool("check"), 1)
        self.sign()
        self.assertEqual(self.run_tool("check"), 0)
        manifest = self.scripts / MANIFEST
        manifest.write_bytes(manifest.read_bytes() + b" ")
        self.assertEqual(self.run_tool("check"), 1)

    def test_missing_key_or_signature_or_manifest_rejected(self):
        for name in (KEY, SIGNATURE, MANIFEST):
            self.release()
            (self.scripts / name).unlink()
            self.assertEqual(self.run_tool("check"), 1, name)

    def test_signed_but_wrong_content_rejected(self):
        self.release()
        files = self.read(MANIFEST)["files"]
        for changed in (
            {**files, "pve-sensors-api.py": "0" * 64},
            {**files, "pve-sensors-extra.py": "0" * 64},
            {n: d for n, d in files.items() if n != "pve-sensors-update.timer"},
        ):
            self.edit_manifest(files=changed)
            self.assertEqual(self.run_tool("check"), 1, changed)
        self.edit_manifest(files=files)
        self.assertEqual(self.run_tool("check"), 0)

    def test_versions_must_match(self):
        self.release()
        self.write_versions({"schema_version": 1, "latest_stable": "1.1.1"})
        self.assertEqual(self.run_tool("check"), 1)
        self.write_versions({"schema_version": 1, "latest_stable": "1.2.0"})
        self.edit_manifest(version="1.1.1")
        self.assertEqual(self.run_tool("check"), 1)

    def test_commit_not_on_main_rejected(self):
        self.set_main(self.commit_package(sidecar("1.1.1")))
        branch_commit = self.commit_package(sidecar("1.2.0"))
        self.assertEqual(self.run_tool("build", branch_commit), 1)
        self.set_main(branch_commit)
        self.assertEqual(self.run_tool("build", branch_commit), 0)
        self.sign()
        self.assertEqual(self.run_tool("check"), 0)
        self.git("update-ref", "refs/remotes/origin/main", f"{branch_commit}^")
        self.assertEqual(self.run_tool("check"), 1)

    def test_unusable_packages_rejected(self):
        for text, files in (
            (sidecar("1.2.0", loopback=False), {}),
            (sidecar("1.2.0-dev"), {}),
            ("print('legacy')\n", {}),
            (sidecar("1.2.0"), {"pve-sensors-update.py": "def broken(:\n"}),
            (sidecar("1.2.0"), {"pve-sensors-update.py": None}),
        ):
            self.set_main(self.commit_package(text, files))
            self.assertEqual(self.run_tool("build", "origin/main"), 1, (text, files))
            self.assertFalse((self.scripts / MANIFEST).exists())

    def test_latest_stable_newer_than_head_rejected(self):
        self.commit_package(sidecar("1.2.0"))
        self.write_versions({"schema_version": 1, "latest_stable": "1.3.0"})
        self.assertEqual(self.run_tool("check"), 1)

    def test_dev_version_on_head_tolerated(self):
        self.commit_package('SIDECAR_VERSION = "1.3.0-dev"\n')
        self.assertEqual(self.run_tool("check"), 0)

    def test_malformed_versions_rejected_cleanly(self):
        self.set_main(self.commit_package(sidecar("1.2.0")))
        for content in ("[]", "null", '"text"', '{"schema_version": true, "latest_stable": "1.1.1"}',
                        '{"schema_version": "1", "latest_stable": "1.1.1"}'):
            (self.scripts / "sidecar-versions.json").write_text(content)
            self.assertEqual(self.run_tool("check"), 1, content)
            self.assertEqual(self.run_tool("build", "HEAD"), 1, content)

    def test_private_key_in_repository_rejected(self):
        self.commit_package(sidecar("1.2.0"))
        shutil.copy(self.keys / "release.pem", self.scripts / "oops.pem")
        self.assertEqual(self.run_tool("check"), 1)


if __name__ == "__main__":
    unittest.main()
