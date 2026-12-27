"""Tests for scripts/pve-sensors-update.py (standard library only).

Run: python3 -m unittest discover -s scripts -p "test_sidecar_*.py"

Network, systemd and time are replaced by fakes. Signatures are real: every
manifest is signed with a throwaway key created for the test run. The fake service decides how
the Sidecar behaves after a restart from the version of the file on disk.
"""

import hashlib
import importlib.util
import itertools
import json
import os
import shutil
import subprocess
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

UPDATER = Path(__file__).resolve().parent / "pve-sensors-update.py"
COMMIT = "a" * 40
API = "pve-sensors-api.py"
UPDATER_NAME = "pve-sensors-update.py"
TIMER = "pve-sensors-update.timer"
CONTROL = "pve-sensors-control.py"
BASE_URL = f"https://raw.githubusercontent.com/Javisen/proxmox_sensors/{COMMIT}/scripts/"
# Files of the installed package besides the API. CONTROL is new in the release.
OLD_FILES = {UPDATER_NAME: b"print('updater 1')\n", TIMER: b"[Timer]\nOnCalendar=daily\n"}
NEW_FILES = {UPDATER_NAME: b"print('updater 2')\n", TIMER: b"[Timer]\nOnCalendar=weekly\n",
             CONTROL: b"print('control 2')\n"}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class ReleaseKey:
    """A throwaway Ed25519 key pair, never written outside a temp directory."""

    def __init__(self, directory, name="key"):
        self.private = os.path.join(directory, name + ".pem")
        self.public = os.path.join(directory, name + ".pub")
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", self.private],
                       check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", self.private, "-pubout", "-out", self.public],
                       check=True, capture_output=True)
        os.chmod(self.public, 0o644)

    def sign(self, data):
        with tempfile.TemporaryDirectory() as work:
            source, target = os.path.join(work, "data"), os.path.join(work, "sig")
            Path(source).write_bytes(data)
            subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", self.private,
                            "-in", source, "-out", target], check=True, capture_output=True)
            return Path(target).read_bytes()


def load_updater():
    spec = importlib.util.spec_from_file_location("pve_sensors_update", UPDATER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sidecar(version, loopback=True, annotated=False):
    lines = []
    if version is not None:
        lines.append(f'SIDECAR_VERSION{": str" if annotated else ""} = "{version}"')
    if loopback:
        lines.append('LOOPBACK_HEALTH_PATH = "/health?compat=1"')
    lines.append("print('sidecar')")
    return ("\n".join(lines) + "\n").encode()


class FakeClock:
    def __init__(self, on_sleep):
        self.now = 0.0
        self.on_sleep = on_sleep

    def monotonic(self):
        return self.now

    def time(self):
        return 1_800_000_000 + self.now

    def sleep(self, seconds):
        self.now += seconds
        self.on_sleep(seconds)


class UpdaterTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key_dir = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.key_dir)
        cls.key = ReleaseKey(cls.key_dir)

    def setUp(self):
        self.upd = load_updater()
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        bin_dir = os.path.join(self.tmp, "bin")
        state = os.path.join(self.tmp, "state")
        u = self.upd
        u.SBIN_DIR = os.path.join(self.tmp, "sbin")
        u.UNIT_DIR = os.path.join(self.tmp, "units")
        for directory in (bin_dir, u.SBIN_DIR, u.UNIT_DIR):
            os.makedirs(directory)
        u.SIDECAR_PATH = os.path.join(bin_dir, "pve-sensors-api.py")
        u.STATE_DIR = state
        u.BACKUP_DIR = os.path.join(state, "backup")
        u.REQUEST_PATH = os.path.join(self.tmp, "request")
        u.STATUS_PATH = os.path.join(self.tmp, "status.json")
        u.PENDING_PATH = os.path.join(state, "pending")
        u.REJECTED_PATH = os.path.join(state, "rejected")
        u.RETRIES_PATH = os.path.join(state, "retries")
        u.CONFIG_PATH = os.path.join(self.tmp, "sidecar.conf")
        u.PUBLIC_KEY_PATH = self.key.public
        u.LOCK_PATH = os.path.join(self.tmp, "lock")
        self.write_conf("ALLOWED_IPS=10.0.0.1\nAUTO_UPDATE=true\n")
        self.put(sidecar("1.2.0"))
        for name, data in OLD_FILES.items():
            Path(u.target_path(name)).write_bytes(data)

        self.new = sidecar("1.3.0")
        self.extra = dict(NEW_FILES)  # what the server delivers besides the API
        self.manifest = {
            "schema_version": 2,
            "version": "1.3.0",
            "revision": COMMIT,
            "files": {API: sha256(self.new),
                      **{name: sha256(data) for name, data in self.extra.items()}},
        }
        self.signature = None  # bytes served instead of a valid signature
        self.unreachable = False
        # service model: behaviour per version on disk
        self.behaviour = {}  # version -> "ok" | "wrong_version" | "dead" | "crash_later"
        self.active = True
        self.system_state = "running"
        self.reported = "1.2.0"
        self.restarts = 0
        self.restart_calls = 0
        self.crash_pending = False
        self.control_active = False
        self.control_breaks = False  # control service does not start with 1.3.0
        self.systemctl_calls = []
        self.failing_systemctl = []
        self.running_units = {TIMER}  # timers and path units
        self.fetched = []

        u.systemctl = self.fake_systemctl
        u.control_answers = lambda: self.control_active
        u.fetch = self.fake_fetch
        u.restart_service = self.fake_restart
        u.service_active = lambda service=None: (
            self.control_active if service == u.CONTROL_SERVICE else self.active)
        u.service_restarts = lambda: self.restarts
        u.running_version = lambda: self.reported
        u.time = FakeClock(self.on_sleep)

    # --- helpers ------------------------------------------------------------

    def write_conf(self, text):
        Path(self.upd.CONFIG_PATH).write_text(text)

    def put(self, data, mode=0o755):
        Path(self.upd.SIDECAR_PATH).write_bytes(data)
        os.chmod(self.upd.SIDECAR_PATH, mode)

    def content(self):
        return Path(self.upd.SIDECAR_PATH).read_bytes()

    def fake_fetch(self, url, max_bytes):
        if self.unreachable:
            raise self.upd.SourceUnavailable("network down")
        if url == self.upd.MANIFEST_URL:
            return json.dumps(self.manifest).encode()
        if url == self.upd.SIGNATURE_URL:
            if self.signature is not None:
                return self.signature
            return self.key.sign(json.dumps(self.manifest).encode())
        self.assertTrue(url.startswith(BASE_URL), url)
        name = url[len(BASE_URL):]
        self.fetched.append(name)
        return self.new if name == API else self.extra[name]

    def fake_systemctl(self, *args, timeout=None):
        self.systemctl_calls.append(args)
        if args in self.failing_systemctl:
            return subprocess.CompletedProcess(args, 1, "", "failed")
        if args == ("is-system-running",):
            return subprocess.CompletedProcess(args, 0, self.system_state + "\n", "")
        unit = args[-1]
        if unit.endswith((".timer", ".path")):
            if args[0] == "is-active":
                return subprocess.CompletedProcess(args, 0 if unit in self.running_units else 3, "", "")
            if args[0] == "restart" or (args[0] == "try-restart" and unit in self.running_units):
                # Like systemd: stopped first, so a unit that cannot start stays inactive.
                self.running_units.discard(unit)
                path = Path(self.upd.target_path(unit))
                if not path.exists() or b"broken" in path.read_bytes():
                    return subprocess.CompletedProcess(args, 1, "", "start failed")
                self.running_units.add(unit)
        if args == ("restart", self.upd.CONTROL_SERVICE):
            broken = self.control_breaks and self.content() == self.new
            self.control_active = not broken
        return subprocess.CompletedProcess(args, 0, "", "")

    def package(self):
        """{name: content or None} of every package file on the node."""
        result = {}
        for name in (API, *NEW_FILES):
            path = Path(self.upd.target_path(name))
            result[name] = path.read_bytes() if path.exists() else None
        return result

    def keep_updater(self):
        """The release contains the installed updater unchanged."""
        self.extra[UPDATER_NAME] = OLD_FILES[UPDATER_NAME]
        self.manifest["files"][UPDATER_NAME] = sha256(OLD_FILES[UPDATER_NAME])

    def old_package(self):
        return {API: sidecar("1.2.0"), CONTROL: None, **OLD_FILES}

    def new_package(self):
        return {API: self.new, **self.extra}

    def status(self):
        return json.loads(Path(self.upd.STATUS_PATH).read_text())

    def fake_restart(self):
        self.restart_calls += 1
        source = self.content().decode()
        version, loopback = self.upd.inspect_source(source)
        mode = self.behaviour.get(version, "ok")
        if mode == "restart_fails":
            return False  # systemctl failed; old process keeps running
        if mode == "restart_reports_failure":
            # systemctl timed out or failed, but the job completed in systemd
            self.active, self.reported = True, version
            return False
        self.active = mode != "dead"
        self.reported = None if mode == "dead" or not loopback else (
            "9.9.9" if mode == "wrong_version" else version)
        self.crash_pending = mode == "crash_later"
        return True

    def on_sleep(self, seconds):
        if self.crash_pending and seconds >= self.upd.STABILITY_SECONDS:
            self.restarts += 1  # Restart=always brought it back after a crash

    def assert_unchanged(self):
        self.assertEqual(self.package(), self.old_package())
        self.assertFalse(os.path.exists(self.upd.PENDING_PATH))

    def no_temp_files(self):
        for directory in (os.path.dirname(self.upd.SIDECAR_PATH), self.upd.SBIN_DIR,
                          self.upd.UNIT_DIR, self.upd.STATE_DIR, self.upd.BACKUP_DIR, self.tmp):
            if os.path.isdir(directory):
                leftovers = [n for n in os.listdir(directory) if n.startswith(self.upd.TEMP_PREFIX)]
                self.assertEqual(leftovers, [])

    def run_main(self, *args):
        # Only the first call, main()'s root check: the key belongs to the real user.
        user = os.geteuid()
        with mock.patch.object(self.upd.os, "geteuid", side_effect=itertools.chain([0], itertools.repeat(user))):
            return self.upd.main(list(args))

    # --- enablement and checks ---------------------------------------------

    def test_disabled_by_default(self):
        self.write_conf("ALLOWED_IPS=10.0.0.1\n")
        self.assertEqual(self.upd.run(), 0)
        self.assert_unchanged()

    def test_force_when_disabled(self):
        self.write_conf("AUTO_UPDATE=false\n")
        self.assertEqual(self.upd.run(force=True), 0)
        self.assertEqual(self.content(), self.new)

    def test_check_only_changes_nothing(self):
        self.assertEqual(self.upd.run(check_only=True), 0)
        self.assert_unchanged()
        self.assertEqual(self.restart_calls, 0)

    def test_up_to_date_and_no_downgrade(self):
        self.put(sidecar("1.4.0"))
        self.assertEqual(self.upd.run(), 0)
        self.assertEqual(self.content(), sidecar("1.4.0"))
        self.assertEqual(self.restart_calls, 0)

    # --- B1: version parsing -------------------------------------------------

    def test_unrecognised_version_is_left_alone_quietly(self):
        for version in ("1.4.0-dev", "1.4.0b1", "v1.4.0"):
            self.put(sidecar(version))
            self.assertEqual(self.run_main(), 0)
            self.assertEqual(self.content(), sidecar(version))
            self.assertEqual(self.restart_calls, 0)

    def test_non_string_version_is_left_alone(self):
        self.put(b"SIDECAR_VERSION = get_version()\n")
        self.assertEqual(self.upd.run(), 0)
        self.assertEqual(self.content(), b"SIDECAR_VERSION = get_version()\n")

    def test_unrecognised_version_in_download_rejected(self):
        self.new = sidecar("1.3.0-dev")
        self.manifest["files"][API] = sha256(self.new)
        with self.assertRaises(self.upd.UpdateError):
            self.upd.run()
        self.assert_unchanged()

    def test_annotated_version_is_recognised(self):
        self.put(sidecar("1.4.0", annotated=True))
        self.assertEqual(self.upd.run(), 0)
        self.assertEqual(self.content(), sidecar("1.4.0", annotated=True))

    def test_legacy_without_version_is_updated(self):
        self.put(sidecar(None, loopback=False))
        self.assertEqual(self.upd.run(), 0)
        self.assertEqual(self.content(), self.new)

    # --- download verification ----------------------------------------------

    def test_downloads_only_from_signed_official_commit(self):
        self.assertEqual(self.upd.file_url(self.upd.parse_manifest(
            json.dumps(self.manifest).encode()), API), BASE_URL + API)

    def test_invalid_signature_rejected(self):
        other = ReleaseKey(self.key_dir, "other")
        raw = json.dumps(self.manifest).encode()
        for signature in (b"", b"x" * 64, b"x" * 63, other.sign(raw), self.key.sign(raw + b" ")):
            self.signature = signature
            with self.assertRaisesRegex(self.upd.UpdateError, "signature"):
                self.upd.run()
        self.assert_unchanged()

    def test_missing_or_unsafe_release_key(self):
        unsafe = os.path.join(self.tmp, "unsafe.pub")
        shutil.copy(self.key.public, unsafe)
        os.chmod(unsafe, 0o666)
        link = os.path.join(self.tmp, "link.pub")
        os.symlink(self.key.public, link)
        for path in (os.path.join(self.tmp, "missing"), unsafe, link):
            self.upd.PUBLIC_KEY_PATH = path
            with self.assertRaisesRegex(self.upd.UpdateError, "release key"):
                self.upd.run()
        self.assert_unchanged()

    def test_missing_openssl_is_a_failure(self):
        with mock.patch.object(self.upd.subprocess, "run", side_effect=FileNotFoundError("openssl")):
            with self.assertRaisesRegex(self.upd.UpdateError, "Cannot verify"):
                self.upd.verify_signature(b"x", b"x" * 64, self.key.public)

    def test_sha256_mismatch(self):
        self.new += b"# tampered\n"
        with self.assertRaisesRegex(self.upd.UpdateError, "SHA-256"):
            self.upd.run()
        self.assert_unchanged()

    def test_version_mismatch(self):
        self.new = sidecar("1.2.9")
        self.manifest["files"][API] = sha256(self.new)
        with self.assertRaisesRegex(self.upd.UpdateError, "reports 1.2.9"):
            self.upd.run()
        self.assert_unchanged()

    def test_download_without_loopback_health_rejected(self):
        self.new = sidecar("1.3.0", loopback=False)
        self.manifest["files"][API] = sha256(self.new)
        with self.assertRaisesRegex(self.upd.UpdateError, "loopback"):
            self.upd.run()
        self.assert_unchanged()

    def test_invalid_manifests(self):
        # correctly signed, but not acceptable
        valid = self.manifest
        files = valid["files"]
        for change in (
            {"schema_version": 1}, {"schema_version": "2"}, {"version": "v1"},
            {"version": "1.3.0-rc1"}, {"version": "1.3.0\n"}, {"revision": "main"},
            {"revision": COMMIT[:39]}, {"files": None}, {"files": {}}, {"command": "id"},
            {"files": {API: files[API]}}, {"files": {UPDATER_NAME: files[UPDATER_NAME]}},
            {"files": {**files, API: "x"}}, {"files": {**files, API: None}},
            {"files": {**files, "../../../etc/cron.d/x": "b" * 64}},
            {"files": {**files, "pve-sensors.service": "b" * 64}},
            {"files": {**files, "pve-sensors-x.sh": "b" * 64}},
        ):
            self.manifest = {**valid, **change}
            with self.assertRaises(self.upd.UpdateError, msg=change):
                self.upd.run()
        self.assert_unchanged()

    def test_duplicate_manifest_keys_rejected(self):
        raw = json.dumps(self.manifest).replace('"version"', '"version": "9.9.9", "version"', 1)
        with self.assertRaisesRegex(self.upd.UpdateError, "duplicate"):
            self.upd.parse_manifest(raw.encode())

    # --- successful update ---------------------------------------------------

    def test_success(self):
        self.assertEqual(self.upd.run(), 0)
        self.assertEqual(self.content(), self.new)
        self.assertEqual(os.stat(self.upd.SIDECAR_PATH).st_mode & 0o777, 0o755)
        self.assertEqual(Path(self.upd.BACKUP_DIR, API).read_bytes(), sidecar("1.2.0"))
        self.assertEqual(os.stat(os.path.join(self.upd.BACKUP_DIR, API)).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.upd.STATE_DIR).st_mode & 0o777, 0o700)
        self.assertFalse(os.path.exists(self.upd.PENDING_PATH))
        self.no_temp_files()

    # --- rollback (S2, S3, S4) -------------------------------------------------

    def test_rollback_on_wrong_version(self):
        self.behaviour["1.3.0"] = "wrong_version"
        self.assertEqual(self.upd.run(), 1)
        self.assert_unchanged()
        self.assertEqual(os.stat(self.upd.SIDECAR_PATH).st_mode & 0o777, 0o755)
        self.no_temp_files()

    def test_rollback_on_dead_service(self):
        self.behaviour["1.3.0"] = "dead"
        self.assertEqual(self.upd.run(), 1)
        self.assert_unchanged()

    def test_rollback_on_crash_during_stability_window(self):
        self.behaviour["1.3.0"] = "crash_later"
        self.assertEqual(self.upd.run(), 1)
        self.assert_unchanged()

    def test_rollback_to_version_without_loopback_succeeds(self):
        self.put(sidecar("1.1.1", loopback=False))
        self.behaviour["1.3.0"] = "dead"
        self.assertEqual(self.upd.run(), 1)
        self.assertEqual(self.content(), sidecar("1.1.1", loopback=False))

    def test_rollback_to_legacy_requires_stability(self):
        self.put(sidecar(None, loopback=False))
        self.behaviour["1.3.0"] = "dead"
        self.behaviour[None] = "crash_later"
        self.assertEqual(self.upd.run(), 2)

    def test_rollback_failure_reported(self):
        self.behaviour["1.3.0"] = "dead"
        self.behaviour["1.2.0"] = "dead"
        self.assertEqual(self.upd.run(), 2)
        self.assertTrue(os.path.exists(self.upd.PENDING_PATH))

    # --- S1: interrupted update ----------------------------------------------

    def interrupt_after_replace(self):
        """Simulate a kill right after the new file was installed."""
        original = self.upd.restart_service

        def killed():
            raise KeyboardInterrupt

        self.upd.restart_service = killed
        with self.assertRaises(KeyboardInterrupt):
            self.upd.run()
        self.upd.restart_service = original
        self.assertTrue(os.path.exists(self.upd.PENDING_PATH))
        self.assertEqual(self.content(), self.new)

    def test_interrupted_update_verified_on_next_run(self):
        self.keep_updater()
        self.interrupt_after_replace()
        self.reported = None  # service not restarted yet
        self.assertEqual(self.upd.run(), 0)
        self.assertEqual(self.content(), self.new)
        self.assertFalse(os.path.exists(self.upd.PENDING_PATH))

    def test_interrupted_broken_update_rolled_back_on_next_run(self):
        self.keep_updater()
        self.interrupt_after_replace()
        self.behaviour["1.3.0"] = "dead"
        self.active = False
        self.assertEqual(self.upd.run(), 1)
        self.assert_unchanged()

    def test_interrupted_before_replace_discarded(self):
        original = self.upd.atomic_write

        def fail_on_sidecar(path, data, mode, owner=None):
            if path == self.upd.SIDECAR_PATH:
                raise KeyboardInterrupt
            return original(path, data, mode, owner)

        self.upd.atomic_write = fail_on_sidecar
        with self.assertRaises(KeyboardInterrupt):
            self.upd.run()
        self.upd.atomic_write = original
        self.assertTrue(os.path.exists(self.upd.PENDING_PATH))
        self.assertEqual(self.upd.run(), 0)
        self.assert_unchanged()
        self.assertEqual(self.upd.run(), 0)  # not rejected, installed by the next run
        self.assertEqual(self.package(), self.new_package())

    def test_pending_with_externally_replaced_file_is_never_a_success(self):
        for name in (API, TIMER, UPDATER_NAME):
            self.setUp()
            self.interrupt_after_replace()
            Path(self.upd.target_path(name)).write_bytes(sidecar("1.5.0"))
            before = self.package()
            for force in (False, True):
                self.assertEqual(self.upd.run(force=force), 2, name)
                self.assertEqual(self.package(), before, name)
                self.assertEqual(self.status()["state"], "rollback_failed")
                self.assertTrue(os.path.exists(self.upd.PENDING_PATH))
            self.assertEqual(Path(self.upd.BACKUP_DIR, API).read_bytes(), sidecar("1.2.0"))

    def test_interrupted_update_with_old_process_restarts_without_waiting(self):
        self.interrupt_after_replace()
        self.reported = "1.2.0"  # old process still running
        self.assertEqual(self.upd.run(), 0)
        self.assertEqual(self.restart_calls, 1)
        self.assertLess(self.upd.time.now, self.upd.START_TIMEOUT_SECONDS)

    def test_rejected_target_never_accepted_on_retry(self):
        self.behaviour["1.3.0"] = "dead"
        original = self.upd.atomic_write

        def rollback_write_fails(path, data, mode, owner=None):
            if path == self.upd.SIDECAR_PATH and data == sidecar("1.2.0"):
                raise OSError("disk full")
            return original(path, data, mode, owner)

        self.upd.atomic_write = rollback_write_fails
        self.assertEqual(self.upd.run(), 2)
        self.upd.atomic_write = original
        self.behaviour["1.3.0"] = "ok"  # would now pass verification
        self.assertEqual(self.upd.run(), 1)
        self.assert_unchanged()
        restarts = self.restart_calls
        self.assertEqual(self.upd.run(), 1)  # third run: still rejected
        self.assert_unchanged()
        self.assertEqual(self.restart_calls, restarts)

    # --- rejected releases (final review B1) -----------------------------------

    def test_broken_release_installed_only_once(self):
        self.behaviour["1.3.0"] = "dead"
        self.assertEqual(self.run_main(), 1)
        restarts = self.restart_calls
        self.assertEqual(restarts, 2)  # install + rollback
        for _ in range(2):
            self.assertEqual(self.run_main(), 1)
            self.assert_unchanged()
        self.assertEqual(self.restart_calls, restarts)

    def test_new_pin_lifts_rejection(self):
        self.behaviour["1.3.0"] = "dead"
        self.assertEqual(self.upd.run(), 1)
        self.new = sidecar("1.3.1")
        self.manifest["version"] = "1.3.1"
        self.manifest["files"][API] = sha256(self.new)
        self.assertEqual(self.upd.run(), 0)
        self.assertEqual(self.content(), self.new)
        self.assertFalse(self.upd.is_rejected(self.upd.package_id(self.manifest)))

    def test_force_retries_rejected_release(self):
        self.behaviour["1.3.0"] = "dead"
        self.assertEqual(self.upd.run(), 1)
        self.behaviour["1.3.0"] = "ok"
        self.assertEqual(self.upd.run(), 1)
        self.assertEqual(self.upd.run(force=True), 0)
        self.assertEqual(self.content(), self.new)
        self.assertFalse(os.path.exists(self.upd.REJECTED_PATH))

    def test_check_reports_rejected_without_changes(self):
        self.behaviour["1.3.0"] = "dead"
        self.assertEqual(self.upd.run(), 1)
        restarts = self.restart_calls
        self.assertEqual(self.upd.run(check_only=True), 0)
        self.assertEqual(self.restart_calls, restarts)

    def test_interrupted_rollback_reports_failure(self):
        self.behaviour["1.3.0"] = "dead"
        original = self.upd.restart_service
        calls = []

        def killed_after_rollback_write():
            calls.append(1)
            if len(calls) == 2:  # the rollback's restart
                raise KeyboardInterrupt
            original()

        self.upd.restart_service = killed_after_rollback_write
        with self.assertRaises(KeyboardInterrupt):
            self.upd.run()
        self.upd.restart_service = original
        self.assertEqual(self.content(), sidecar("1.2.0"))
        self.assertTrue(os.path.exists(self.upd.PENDING_PATH))
        self.assertEqual(self.upd.run(), 1)  # rollback completed, still a failure
        self.assertFalse(os.path.exists(self.upd.PENDING_PATH))
        self.assertEqual(self.upd.run(), 1)  # and not reinstalled
        self.assert_unchanged()

    def test_externally_replaced_sidecar_not_running(self):
        self.interrupt_after_replace()
        self.put(sidecar("1.5.0"))
        self.active = False
        self.assertEqual(self.upd.run(), 2)
        self.assertTrue(os.path.exists(self.upd.PENDING_PATH))

    # --- review 4: recovery and failure paths -------------------------------

    def test_interrupted_rollback_to_unverifiable_version_restarts(self):
        # B1: previous 1.1.1 has no loopback check, rejected build stays active
        self.put(sidecar("1.1.1", loopback=False))
        self.behaviour["1.3.0"] = "wrong_version"
        original = self.upd.restart_service
        calls = []

        def killed_before_rollback_restart():
            calls.append(1)
            if len(calls) == 2:
                raise KeyboardInterrupt
            return original()

        self.upd.restart_service = killed_before_rollback_restart
        with self.assertRaises(KeyboardInterrupt):
            self.upd.run()
        self.upd.restart_service = original
        self.assertEqual(self.reported, "9.9.9")  # broken build still running
        self.assertEqual(self.content(), sidecar("1.1.1", loopback=False))
        self.assertEqual(self.upd.run(), 1)
        self.assertIsNone(self.reported)  # restarted: the 1.1.1 process runs now
        self.assertEqual(self.restart_calls, 2)
        self.assertFalse(os.path.exists(self.upd.PENDING_PATH))
        self.assertEqual(self.upd.run(), 1)  # still rejected, no reinstall
        self.assertEqual(self.restart_calls, 2)

    def test_restart_failure_after_replace_rolls_back(self):
        self.behaviour["1.3.0"] = "restart_fails"
        self.assertEqual(self.upd.run(), 1)
        self.assert_unchanged()

    def test_failed_restart_command_is_not_accepted(self):
        # B2: even if the service comes up, a failed systemctl restart fails the update
        self.behaviour["1.3.0"] = "restart_reports_failure"
        self.assertEqual(self.upd.run(), 1)
        self.assert_unchanged()

    def test_exception_during_verification_rolls_back(self):
        calls = []

        def flaky_running_version():
            calls.append(1)
            if self.upd.inspect_source(self.content().decode())[0] == "1.3.0":
                raise RuntimeError("unexpected")
            return self.reported

        self.upd.running_version = flaky_running_version
        self.assertEqual(self.upd.run(), 1)
        self.assert_unchanged()

    def test_exception_during_rollback_keeps_marker(self):
        self.behaviour["1.3.0"] = "dead"
        original_verify = self.upd.verify_service
        calls = []

        def verify(expected, check_health):
            calls.append(expected)
            if len(calls) == 2:  # the rollback's verification
                raise RuntimeError("systemd gone")
            return original_verify(expected, check_health)

        self.upd.verify_service = verify
        self.assertEqual(self.upd.run(), 2)
        self.assertTrue(os.path.exists(self.upd.PENDING_PATH))

    def test_rollback_restart_failure_reported(self):
        self.behaviour["1.3.0"] = "dead"
        self.behaviour["1.2.0"] = "restart_fails"
        self.assertEqual(self.upd.run(), 2)
        self.assertTrue(os.path.exists(self.upd.PENDING_PATH))

    def test_unreadable_restart_counter_fails_verification(self):
        self.upd.service_restarts = lambda: None
        self.assertEqual(self.upd.run(), 2)  # neither update nor rollback verifiable

    def test_restart_counter_unreadable_once_fails_verification(self):
        values = iter([3, None])
        self.upd.service_restarts = lambda: next(values, 3)
        self.assertEqual(self.upd.run(), 1)
        self.assert_unchanged()

    def test_earlier_rejected_release_stays_rejected(self):
        # S1: broken 1.4.0, then working 1.3.0, then 1.4.0 again
        broken = sidecar("1.4.0")
        good = sidecar("1.3.0")
        self.behaviour["1.4.0"] = "dead"

        def offer(data, version):
            self.new = data
            self.manifest["version"] = version
            self.manifest["files"][API] = sha256(data)

        offer(broken, "1.4.0")
        self.assertEqual(self.upd.run(), 1)
        offer(good, "1.3.0")
        self.assertEqual(self.upd.run(), 0)
        restarts = self.restart_calls
        offer(broken, "1.4.0")
        self.assertEqual(self.upd.run(), 1)
        self.assertEqual(self.restart_calls, restarts)
        self.assertEqual(self.content(), good)

    def test_alternating_broken_releases_both_stay_rejected(self):
        a, b = sidecar("1.4.0"), sidecar("1.4.1")
        self.behaviour["1.4.0"] = self.behaviour["1.4.1"] = "dead"

        def offer(data, version):
            self.new = data
            self.manifest["version"] = version
            self.manifest["files"][API] = sha256(data)

        offer(a, "1.4.0")
        self.assertEqual(self.upd.run(), 1)
        offer(b, "1.4.1")
        self.assertEqual(self.upd.run(), 1)
        restarts = self.restart_calls
        offer(a, "1.4.0")
        self.assertEqual(self.upd.run(), 1)
        self.assertEqual(self.restart_calls, restarts)

    def test_resumed_forced_retry_clears_its_rejection(self):
        # N1
        self.keep_updater()
        self.behaviour["1.3.0"] = "dead"
        self.assertEqual(self.upd.run(), 1)
        self.behaviour["1.3.0"] = "ok"
        original = self.upd.restart_service

        def killed():
            raise KeyboardInterrupt

        self.upd.restart_service = killed
        with self.assertRaises(KeyboardInterrupt):
            self.upd.run(force=True)
        self.upd.restart_service = original
        self.assertEqual(self.upd.run(), 0)
        self.assertFalse(self.upd.is_rejected(self.upd.package_id(self.manifest)))

    # --- whole package --------------------------------------------------------

    def test_success_installs_every_file(self):
        self.assertEqual(self.upd.run(), 0)
        self.assertEqual(self.package(), self.new_package())
        modes = {name: os.stat(self.upd.target_path(name)).st_mode & 0o777
                 for name in (CONTROL, TIMER)}
        self.assertEqual(modes[CONTROL], 0o755)
        self.assertIn(("daemon-reload",), self.systemctl_calls)
        self.assertIn(("restart", TIMER), self.systemctl_calls)
        self.assertEqual(self.status()["state"], "installed")
        self.assertEqual(self.status()["version"], "1.3.0")

    def test_rollback_restores_every_file_and_removes_new_ones(self):
        self.behaviour["1.3.0"] = "dead"
        self.assertEqual(self.run_main(), 1)
        self.assert_unchanged()
        self.no_temp_files()
        self.assertEqual(self.status()["state"], "rolled_back")
        self.assertEqual(self.status()["version"], "1.2.0")

    def test_current_only_if_every_file_matches(self):
        # maintainer draft: comparing only the API version reported "current"
        self.assertEqual(self.upd.run(), 0)
        for name in (UPDATER_NAME, TIMER, CONTROL):
            path = Path(self.upd.target_path(name))
            for damage in (lambda: path.write_bytes(b"print('stale')\n"), path.unlink):
                damage()
                self.fetched.clear()
                self.assertEqual(self.upd.run(), 0)
                self.assertEqual(self.package(), self.new_package())
                self.assertEqual(self.fetched, [name])
        self.fetched.clear()
        self.assertEqual(self.upd.run(), 0)
        self.assertEqual(self.fetched, [])
        self.assertEqual(self.status()["state"], "current")

    def test_newer_sidecar_keeps_its_other_files(self):
        self.put(sidecar("1.4.0"))
        before = self.package()
        self.assertEqual(self.upd.run(force=True), 0)
        self.assertEqual(self.package(), before)

    def test_tampered_extra_file_changes_nothing(self):
        for name in NEW_FILES:
            self.extra = dict(NEW_FILES)
            self.extra[name] += b"# tampered\n"
            with self.assertRaisesRegex(self.upd.UpdateError, "SHA-256"):
                self.upd.run()
            self.assert_unchanged()
        self.assertEqual(self.restart_calls, 0)

    def offer_file(self, name, data):
        self.extra[name] = data
        self.manifest["files"][name] = sha256(data)

    def test_unusable_python_files_refused(self):
        self.offer_file(CONTROL, b"def broken(:\n")
        with self.assertRaisesRegex(self.upd.UpdateError, "not valid Python"):
            self.upd.run()
        self.offer_file(CONTROL, NEW_FILES[CONTROL])
        self.offer_file(UPDATER_NAME, b"import module_that_does_not_exist\n")
        with self.assertRaisesRegex(self.upd.UpdateError, "does not start"):
            self.upd.run()
        self.assert_unchanged()
        self.no_temp_files()

    def test_symlinked_target_is_not_replaced(self):
        path = Path(self.upd.target_path(TIMER))
        real = Path(self.tmp, "elsewhere")
        path.rename(real)
        path.symlink_to(real)
        with self.assertRaisesRegex(self.upd.UpdateError, "regular file"):
            self.upd.run()
        self.assertTrue(path.is_symlink())

    def test_updater_is_replaced_last_after_verification(self):
        seen = []
        original = self.upd.verify_service

        def verify(expected, check_health):
            seen.append((expected, Path(self.upd.target_path(UPDATER_NAME)).read_bytes(),
                         Path(self.upd.target_path(TIMER)).read_bytes()))
            return original(expected, check_health)

        self.upd.verify_service = verify
        self.assertEqual(self.upd.run(), 0)
        self.assertEqual(seen, [("1.3.0", OLD_FILES[UPDATER_NAME], NEW_FILES[TIMER])])
        self.assertEqual(self.package(), self.new_package())

    def test_write_error_rolls_back_without_rejecting(self):
        original = self.upd.atomic_write
        for failing in (*NEW_FILES, API):
            target = self.upd.target_path(failing)
            failures = [1]

            def disk_full(path, data, mode, owner=None):
                if path == target and failures:
                    failures.pop()
                    raise OSError(28, "No space left on device")
                return original(path, data, mode, owner)

            self.upd.atomic_write = disk_full
            self.assertEqual(self.upd.run(), 1, failing)
            self.assert_unchanged()
            self.assertFalse(self.upd.is_rejected(self.upd.package_id(self.manifest)))
        self.upd.atomic_write = original
        self.assertEqual(self.upd.run(), 0)
        self.assertEqual(self.package(), self.new_package())

    def test_failed_daemon_reload_still_restarts_during_rollback(self):
        original = self.fake_systemctl

        def no_reload(*args, timeout=None):
            # The first one belongs to the update, the second one to the rollback.
            if args == ("daemon-reload",) and args in self.systemctl_calls:
                return subprocess.CompletedProcess(args, 1, "", "failed")
            return original(*args, timeout=timeout)

        self.upd.systemctl = no_reload
        self.behaviour["1.3.0"] = "wrong_version"
        self.assertEqual(self.upd.run(), 2)  # systemd may still use the new units
        self.assertEqual(self.package(), self.old_package())
        self.assertEqual(self.reported, "1.2.0")
        self.upd.systemctl = original
        self.assertEqual(self.upd.run(), 1)
        self.assert_unchanged()

    def test_rollback_needs_a_successful_restart(self):
        # The old release cannot be told apart from the broken one that still runs.
        self.put(sidecar("1.1.1", loopback=False))
        self.behaviour.update({"1.3.0": "wrong_version", "1.1.1": "restart_fails"})
        self.assertEqual(self.upd.run(), 2)
        self.assertEqual(self.reported, "9.9.9")
        self.assertEqual(self.status()["state"], "rollback_failed")
        self.assertTrue(os.path.exists(self.upd.PENDING_PATH))
        self.behaviour["1.1.1"] = "ok"
        self.assertEqual(self.upd.run(), 1)
        self.assertIsNone(self.reported)
        self.assertEqual(self.status()["state"], "rolled_back")
        self.assertFalse(os.path.exists(self.upd.PENDING_PATH))

    def test_failed_timer_restart_fails_the_update(self):
        self.failing_systemctl = [("restart", TIMER)]
        self.assertEqual(self.upd.run(), 2)  # the restored timer does not restart either
        self.assertEqual(self.package(), self.old_package())
        self.failing_systemctl = []
        self.assertEqual(self.upd.run(), 1)
        self.assert_unchanged()

    def test_rollback_does_not_restart_units_it_removed(self):
        new_path = "pve-sensors-new.path"
        self.offer_file(new_path, b"[Path]\n")
        self.behaviour["1.3.0"] = "dead"
        self.assertEqual(self.upd.run(), 1)
        self.assertNotIn(("restart", new_path), self.systemctl_calls)
        self.assertEqual(self.systemctl_calls.count(("restart", TIMER)), 2)

    def test_units_run_again_after_a_release_that_cannot_start_them(self):
        path_unit = "pve-sensors-update.path"
        for name in (TIMER, path_unit):
            self.setUp()
            Path(self.upd.target_path(path_unit)).write_bytes(b"[Path]\n")
            self.running_units = {TIMER, path_unit}
            self.offer_file(path_unit, b"[Path]\n# 2\n")
            self.offer_file(name, b"broken")
            self.assertEqual(self.upd.run(), 1, name)
            self.assertEqual(self.running_units, {TIMER, path_unit}, name)
            self.assertFalse(os.path.exists(self.upd.PENDING_PATH))

    def test_inactive_units_are_not_started(self):
        for behaviour, result in (("ok", 0), ("dead", 1)):
            self.setUp()
            self.running_units = set()
            self.behaviour["1.3.0"] = behaviour
            self.assertEqual(self.upd.run(), result)
            self.assertEqual(self.running_units, set())

    def test_unknown_unit_state_changes_nothing(self):
        self.failing_systemctl = [("is-active", "--quiet", TIMER)]
        self.assertEqual(self.run_main(), 1)
        self.assert_unchanged()

    def full_state_directory(self, writable=()):
        """Every write below STATE_DIR fails from the failed check on."""
        original = self.upd.write_state

        def write_state(path, payload):
            if self.restart_calls and path not in writable:
                raise OSError(28, "No space left on device")
            return original(path, payload)

        self.upd.write_state = write_state
        return lambda: setattr(self.upd, "write_state", original)

    def test_failed_release_is_not_installed_again_if_nothing_can_be_stored(self):
        self.behaviour["1.3.0"] = "dead"
        restore = self.full_state_directory()
        self.assertEqual(self.upd.run(), 1)
        self.assertEqual(self.package(), self.old_package())
        restore()
        self.behaviour["1.3.0"] = "ok"
        self.assertEqual(self.upd.run(resume_only=True), 1)
        self.assertEqual(self.upd.run(), 1)
        self.assert_unchanged()
        self.assertTrue(self.upd.is_rejected(self.upd.package_id(self.manifest)))

    def test_failed_check_during_recovery_is_known_if_nothing_can_be_stored(self):
        self.keep_updater()
        begin, self.upd.begin_verification = (
            self.upd.begin_verification, mock.Mock(side_effect=KeyboardInterrupt))
        with self.assertRaises(KeyboardInterrupt):
            self.upd.run()
        self.assertEqual(self.package(), self.new_package())
        self.upd.begin_verification = begin
        self.behaviour["1.3.0"] = "dead"
        restore = self.full_state_directory()
        self.assertEqual(self.upd.run(resume_only=True), 1)
        restore()
        self.assertEqual(self.upd.run(), 1)
        self.assert_unchanged()
        self.assertTrue(self.upd.is_rejected(self.upd.package_id(self.manifest)))

    def test_recovery_knows_a_rejection_that_is_missing_in_the_journal(self):
        for forced in (False, True):  # with --force there is an older rejection as well
            self.setUp()
            self.keep_updater()
            self.behaviour["1.3.0"] = "dead"
            if forced:
                self.assertEqual(self.upd.run(), 1)
                self.restart_calls = 0
            restore = self.full_state_directory(writable=[self.upd.REJECTED_PATH])
            original, self.upd.restore_files = (
                self.upd.restore_files, mock.Mock(side_effect=KeyboardInterrupt))
            with self.assertRaises(KeyboardInterrupt):
                self.upd.run(force=forced)
            self.assertEqual(self.package(), self.new_package())
            restore()
            self.upd.restore_files = original
            self.behaviour["1.3.0"] = "ok"  # starts this time
            self.assertEqual(self.upd.run(resume_only=True), 1)
            self.assert_unchanged()
            self.assertTrue(self.upd.is_rejected(self.upd.package_id(self.manifest)))

    def test_release_is_not_started_without_a_complete_journal(self):
        original = self.upd.write_state

        def no_space(path, payload):
            if payload.get("verifying"):
                raise OSError(28, "No space left on device")
            return original(path, payload)

        self.upd.write_state = no_space
        self.behaviour["1.3.0"] = "dead"
        self.assertEqual(self.upd.run(), 1)
        self.assertEqual(self.restart_calls, 1)  # only the restored release
        self.assert_unchanged()
        self.assertFalse(self.upd.is_rejected(self.upd.package_id(self.manifest)))

    def test_damaged_rejected_list_does_not_undo_an_update(self):
        os.makedirs(self.upd.STATE_DIR)
        for run in ("installer", "recovery"):
            self.setUp()
            if run == "recovery":
                self.keep_updater()
                finish, self.upd.finish_update = (
                    self.upd.finish_update, mock.Mock(side_effect=KeyboardInterrupt))
                with self.assertRaises(KeyboardInterrupt):
                    self.upd.run()
                self.upd.finish_update = finish
            os.makedirs(self.upd.STATE_DIR, exist_ok=True)
            Path(self.upd.REJECTED_PATH).write_text("{broken")
            result = self.install_from() if run == "installer" else self.run_main("--resume")
            self.assertEqual(result, 0, run)
            self.assertEqual(self.package(), self.new_package(), run)
            self.assertEqual(self.status()["state"], "installed", run)
            self.assertFalse(os.path.exists(self.upd.PENDING_PATH))
            # Automatic runs stop on it until the installer has replaced the list.
            self.offer("1.4.0")
            self.assertEqual(self.run_main(), 0 if run == "installer" else 1)

    def test_release_from_a_damaged_list_does_not_come_back_by_itself(self):
        self.behaviour["1.3.0"] = "dead"
        self.assertEqual(self.upd.run(), 1)
        Path(self.upd.REJECTED_PATH).write_text("{broken")
        restarts = self.restart_calls
        with mock.patch.object(self.upd, "write_state", side_effect=OSError(28, "No space")):
            self.assertEqual(self.install_from(), 1)
        with self.assertRaises(self.upd.UpdateError):  # still damaged, so nothing is installed
            self.upd.run()
        self.assertEqual(self.restart_calls, restarts)
        with mock.patch.object(self.upd, "install_files", side_effect=OSError(28, "No space")):
            self.assertEqual(self.install_from(), 1)
        self.assertEqual(Path(self.upd.REJECTED_PATH + ".damaged").read_text(), "{broken")
        restarts = self.restart_calls
        self.assertEqual(self.upd.run(), 1)
        self.assertEqual(self.restart_calls, restarts)
        self.behaviour["1.3.0"] = "ok"
        self.assertEqual(self.install_from(), 0)
        self.assertFalse(os.path.exists(self.upd.REJECTED_PATH))

    def test_shutdown_during_the_check_does_not_reject_the_release(self):
        for interrupted in (False, True):
            self.setUp()
            self.keep_updater()
            if interrupted:  # the shutdown comes while a recovery checks the release
                begin, self.upd.begin_verification = (
                    self.upd.begin_verification, mock.Mock(side_effect=KeyboardInterrupt))
                with self.assertRaises(KeyboardInterrupt):
                    self.upd.run()
                self.upd.begin_verification = begin
            self.system_state = "stopping"
            self.behaviour["1.3.0"] = self.behaviour["1.2.0"] = "dead"
            old = self.package() if not interrupted else None
            self.assertEqual(self.upd.run(), 2)
            self.assertTrue(os.path.exists(self.upd.PENDING_PATH))
            self.system_state = "starting"
            self.behaviour["1.3.0"] = self.behaviour["1.2.0"] = "ok"
            self.assertEqual(self.upd.run(resume_only=True), 0)
            self.assertFalse(os.path.exists(self.upd.PENDING_PATH))
            if old:
                self.assertEqual(self.package(), old)
            self.assertNotEqual(self.package(), self.new_package())
            self.assertFalse(self.upd.is_rejected(self.upd.package_id(self.manifest)))
            self.assertEqual(self.upd.run(), 0)
            self.assertEqual(self.package(), self.new_package())

    def test_broken_release_is_rejected_on_a_degraded_or_starting_node(self):
        for state in ("degraded", "starting", "maintenance", ""):
            self.setUp()
            self.system_state = state
            self.behaviour["1.3.0"] = "dead"
            self.assertEqual(self.upd.run(), 1)
            self.assertFalse(os.path.exists(self.upd.PENDING_PATH))
            self.assertTrue(self.upd.is_rejected(self.upd.package_id(self.manifest)))

    def test_forced_retry_succeeds_if_the_rejection_cannot_be_removed(self):
        self.behaviour["1.3.0"] = "dead"
        self.assertEqual(self.upd.run(), 1)
        self.behaviour["1.3.0"] = "ok"
        with mock.patch.object(self.upd, "unmark_rejected", side_effect=OSError(5, "I/O error")):
            self.assertEqual(self.run_main("--force"), 0)
        self.assertEqual(self.status()["state"], "installed")

    def test_retry_counter_does_not_fail_the_installer(self):
        with mock.patch.object(self.upd, "reset_retries", side_effect=self.upd.RetryStateError("x")):
            self.assertEqual(self.install_from(), 0)

    def test_one_file_that_cannot_be_restored_does_not_keep_the_rest_back(self):
        self.control_active = True
        self.behaviour["1.3.0"] = "wrong_version"
        verify = self.upd.verify_service

        def damage(expected, check_health):
            if expected == "1.3.0":
                Path(self.upd.BACKUP_DIR, TIMER).write_bytes(b"damaged")
            return verify(expected, check_health)

        self.upd.verify_service = damage
        self.assertEqual(self.upd.run(), 2)
        self.assertEqual(self.reported, "1.2.0")
        self.assertEqual({**self.package(), TIMER: None}, {**self.old_package(), TIMER: None})
        self.assertIn(TIMER, self.status()["reason"])
        self.assertTrue(os.path.exists(self.upd.PENDING_PATH))
        Path(self.upd.BACKUP_DIR, TIMER).write_bytes(OLD_FILES[TIMER])
        self.assertEqual(self.upd.run(), 1)
        self.assert_unchanged()

    def test_first_installation_that_cannot_be_removed_completely(self):
        os.unlink(self.upd.SIDECAR_PATH)
        self.behaviour["1.3.0"] = "dead"
        with mock.patch.object(self.upd, "_remove", side_effect=OSError(5, "I/O error")):
            self.assertEqual(self.install_from(), 2)
        self.assertIn(("stop", self.upd.SERVICE), self.systemctl_calls)
        self.assertTrue(os.path.exists(self.upd.PENDING_PATH))

    def test_older_rejection_without_update_number_is_not_mistaken(self):
        self.assertTrue(self.run_until_killed(9))
        pending = self.upd.read_pending()
        del pending["transaction"]
        self.upd.write_pending(pending)
        self.upd.mark_rejected("x", "1.0.0")
        self.assertEqual(self.upd.run(resume_only=True), 0)
        self.assertEqual(self.upd.run(), 0)
        self.assertEqual(self.package(), self.new_package())

    def test_good_release_is_not_rejected_if_the_disk_fills_up_at_the_end(self):
        original, updater = self.upd.atomic_write, self.upd.target_path(UPDATER_NAME)
        full = []

        def disk_full(path, data, mode, owner=None):
            if full or path == updater:
                full.append(path)
                if path != self.upd.SIDECAR_PATH:
                    raise OSError(28, "No space left on device")
            return original(path, data, mode, owner)

        self.upd.atomic_write = disk_full
        self.assertEqual(self.upd.run(), 2)
        self.upd.atomic_write = original
        self.assertEqual(self.upd.run(), 0)  # undone, not rejected
        self.assert_unchanged()
        self.assertEqual(self.upd.run(), 0)
        self.assertEqual(self.package(), self.new_package())

    def test_good_release_is_not_rejected_if_the_note_about_it_fails_first(self):
        original, failed = self.upd.write_state, []

        def fails_once(path, payload):
            if payload.get("verifying") is False and not failed:
                failed.append(1)
                raise OSError(28, "No space left on device")
            return original(path, payload)

        self.upd.write_state = fails_once
        self.behaviour["1.2.0"] = "dead"  # so that the journal is needed once more
        self.assertEqual(self.upd.run(), 2)
        self.assertEqual(failed, [1])
        self.behaviour["1.2.0"] = "ok"
        self.assertEqual(self.upd.run(), 0)
        self.assert_unchanged()
        self.assertFalse(self.upd.is_rejected(self.upd.package_id(self.manifest)))

    def test_closed_output_does_not_change_the_exit_code(self):
        program = ("import importlib.util as i; s = i.spec_from_file_location('u', %r); "
                   "u = i.module_from_spec(s); s.loader.exec_module(u); u.log('x'); u.log('y')")
        env = {name: value for name, value in os.environ.items() if name != "PYTHONUNBUFFERED"}
        with open("/dev/full", "wb") as full:
            result = subprocess.run(["python3", "-c", program % str(UPDATER)], env=env,
                                    stdout=full, stderr=subprocess.PIPE, check=False)
        self.assertEqual((result.returncode, result.stderr), (0, b""))

    def test_undoing_a_verified_release_does_not_reject_it(self):
        # The updater is replaced last. If that fails, the release itself was fine.
        original, updater = self.upd.atomic_write, self.upd.target_path(UPDATER_NAME)

        def disk_full(path, data, mode, owner=None):
            if path == updater:
                raise OSError(28, "No space left on device")
            return original(path, data, mode, owner)

        self.upd.atomic_write = disk_full
        verify, self.upd.verify_release = self.upd.verify_release, lambda previous, *_: previous == "1.3.0"
        self.assertEqual(self.upd.run(), 2)  # old files are back, but the check failed
        self.upd.atomic_write, self.upd.verify_release = original, verify
        self.assertEqual(self.upd.run(), 0)
        self.assert_unchanged()
        self.assertFalse(self.upd.is_rejected(self.upd.package_id(self.manifest)))
        self.assertEqual(self.upd.run(), 0)
        self.assertEqual(self.package(), self.new_package())

    def test_release_stays_rejected_if_the_rejection_cannot_be_stored(self):
        # The first failing write is the flag in the journal, then the list of rejected
        # releases, then the list again after the rollback.
        for failures in range(1, 4):
            self.setUp()
            self.behaviour["1.3.0"] = "dead"
            original = self.upd.write_state
            left = [failures]

            def no_space(path, payload):
                if left[0] and self.content() == self.new or path == self.upd.REJECTED_PATH and left[0]:
                    if path != self.upd.PENDING_PATH or payload.get("rejected"):
                        left[0] -= 1
                        raise OSError(28, "No space left on device")
                return original(path, payload)

            self.upd.write_state = no_space
            self.assertEqual(self.upd.run(), 1, failures)
            self.assertEqual(self.package(), self.old_package())
            self.assertEqual(self.reported, "1.2.0")
            self.assertEqual(self.status()["state"], "rolled_back")
            left[0] = 0
            restarts = self.restart_calls
            for _ in range(3):
                self.assertEqual(self.upd.run(), 1, failures)
            self.assertEqual(self.restart_calls, restarts, failures)
            self.assert_unchanged()
            self.assertTrue(self.upd.is_rejected(self.upd.package_id(self.manifest)))

    def test_damaged_backup_is_never_restored(self):
        def damage(expected, check_health):
            Path(self.upd.BACKUP_DIR, TIMER).write_bytes(b"damaged")
            return False

        self.upd.verify_service = damage
        self.assertEqual(self.upd.run(), 2)
        self.assertNotEqual(self.package()[TIMER], b"damaged")
        self.assertEqual(self.status()["state"], "rollback_failed")
        self.assertTrue(os.path.exists(self.upd.PENDING_PATH))

    def test_control_service_must_survive_the_update(self):
        self.control_active = True
        self.control_breaks = True
        self.assertEqual(self.upd.run(), 1)
        self.assert_unchanged()
        self.assertTrue(self.control_active)

    def test_inactive_control_service_is_not_started(self):
        self.assertEqual(self.upd.run(), 0)
        self.assertNotIn(("restart", self.upd.CONTROL_SERVICE), self.systemctl_calls)

    # Kill the updater at every single step, then let it run again.

    def killable(self, kill_at):
        """Count every write, delete and systemctl call; die before number KILL_AT."""
        steps = []

        def step(function):
            def wrapper(*args, **kwargs):
                steps.append(1)
                if len(steps) == kill_at:
                    raise KeyboardInterrupt
                return function(*args, **kwargs)
            return wrapper

        names = ("atomic_write", "_remove", "systemctl", "restart_service", "verify_service")
        originals = {name: getattr(self.upd, name) for name in names}
        for name, function in originals.items():
            setattr(self.upd, name, step(function))
        return steps, lambda: [setattr(self.upd, n, f) for n, f in originals.items()]

    def fresh_node(self, release_behaviour):
        self.setUp()
        self.control_active = True
        self.behaviour["1.3.0"] = release_behaviour

    def run_until_killed(self, kill_at):
        steps, restore = self.killable(kill_at)
        try:
            self.upd.run()
            return False
        except KeyboardInterrupt:
            return True
        finally:
            restore()

    def check_consistent(self, message):
        """Never a mixture of both releases, and the matching version runs."""
        package = self.package()
        self.assertIn(package, (self.old_package(), self.new_package()), message)
        expected = "1.2.0" if package == self.old_package() else "1.3.0"
        self.assertEqual((self.active, self.reported), (True, expected), message)
        self.assertTrue(self.control_active, message)
        self.assertFalse(os.path.exists(self.upd.PENDING_PATH), message)

    def test_killed_at_every_step_of_a_good_update(self):
        kill_at = 0
        while True:
            kill_at += 1
            self.fresh_node("ok")
            if not self.run_until_killed(kill_at):
                break
            self.assertEqual(self.upd.run(resume_only=True), 0, kill_at)
            self.check_consistent(kill_at)
            self.assertEqual(self.upd.run(), 0, kill_at)
            self.assertEqual(self.package(), self.new_package(), kill_at)
            self.check_consistent(kill_at)
        self.assertGreater(kill_at, 15)

    def test_killed_at_every_step_of_a_broken_update(self):
        kill_at = 0
        while True:
            kill_at += 1
            self.fresh_node("dead")
            if not self.run_until_killed(kill_at):
                break
            self.assertIn(self.upd.run(resume_only=True), (0, 1), kill_at)
            self.check_consistent(kill_at)
            self.assertEqual(self.upd.run(), 1, kill_at)
            self.assertEqual(self.package(), self.old_package(), kill_at)
            self.check_consistent(kill_at)
        self.assertGreater(kill_at, 25)

    def test_killed_again_while_recovering(self):
        first = 9  # some files replaced, see the assertion
        for second in range(1, 40):
            self.fresh_node("ok")
            self.assertTrue(self.run_until_killed(first))
            self.assertNotIn(self.package(), (self.old_package(), self.new_package()))
            killed = self.run_until_killed(second)
            self.assertEqual(self.upd.run(), 0, second)
            self.assertEqual(self.upd.run(), 0, second)
            self.check_consistent(second)
            self.assertEqual(self.package(), self.new_package(), second)
            if not killed:
                return
        self.fail("recovery never completed")

    def test_forced_run_installs_after_undoing(self):
        self.assertTrue(self.run_until_killed(9))
        self.assertEqual(self.upd.run(force=True), 0)
        self.assertEqual(self.package(), self.new_package())

    def test_resume_without_interruption_does_nothing(self):
        self.assertEqual(self.run_main("--resume"), 0)
        self.assert_unchanged()
        self.assertEqual(self.fetched, [])

    def test_unknown_journal_is_not_touched(self):
        os.makedirs(self.upd.STATE_DIR)
        entry = {"name": API, "path": self.upd.SIDECAR_PATH, "old": None, "new": "0" * 64,
                 "mode": 0o755, "owner": [0, 0]}
        journal = {"journal": 1, "target": "1.3.0", "id": "x", "files": [entry]}
        for change in ({"journal": 2}, {"id": None}, {"files": {}}, {"files": [{}]},
                       {"files": [{**entry, "mode": "0755"}]}):
            Path(self.upd.PENDING_PATH).write_text(json.dumps({**journal, **change}))
            self.assertEqual(self.run_main(), 1, change)
            self.assertTrue(os.path.exists(self.upd.PENDING_PATH))
        self.assertEqual(self.package(), self.old_package())

    # --- installer (--install-from) -------------------------------------------------

    def install_from(self):
        """Offer the current release like install-sidecar.sh does."""
        stage = Path(tempfile.mkdtemp(dir=self.tmp))
        raw = json.dumps(self.manifest).encode()
        (stage / "sidecar-update-manifest.json").write_bytes(raw)
        (stage / "sidecar-update-manifest.json.sig").write_bytes(self.key.sign(raw))
        for name, data in {API: self.new, **self.extra}.items():
            (stage / name).write_bytes(data)
        return self.run_main("--install-from", str(stage))

    def offer(self, version, behaviour="ok"):
        self.new = sidecar(version)
        self.manifest["version"] = version
        self.manifest["files"][API] = sha256(self.new)
        self.behaviour[version] = behaviour

    def test_installer_never_downgrades(self):
        self.assertEqual(self.upd.run(), 0)
        self.offer("1.5.0")
        self.assertEqual(self.upd.run(), 0)
        before = self.package()
        self.offer("1.3.0")
        self.offer_file(TIMER, b"[Timer]\nOnCalendar=hourly\n")
        restarts = self.restart_calls
        self.assertEqual(self.install_from(), 0)
        self.assertEqual(self.package(), before)
        self.assertEqual(self.restart_calls, restarts + 1)  # new settings take effect
        self.assertEqual(self.status()["version"], "1.5.0")

    def test_installer_refuses_an_incomplete_newer_package(self):
        self.put(sidecar("1.5.0"))  # without the control service
        before = self.package()
        self.assertEqual(self.install_from(), 1)
        self.assertEqual(self.package(), before)
        self.assertIn("1.5.0", self.status()["reason"])

    def test_installer_replaces_a_removed_or_development_sidecar(self):
        for prepare in (lambda: os.unlink(self.upd.SIDECAR_PATH), lambda: self.put(sidecar("2.0.0-dev"))):
            self.setUp()
            prepare()
            self.assertEqual(self.install_from(), 0)
            self.assertEqual(self.package(), self.new_package())

    def unfinished_rollback(self):
        """1.2.0 -> 1.3.0 failed, and the timer could not be restored."""
        self.behaviour["1.3.0"] = "dead"
        original = self.upd.atomic_write

        def timer_fails(path, data, mode, owner=None):
            if path == self.upd.target_path(TIMER) and data == OLD_FILES[TIMER]:
                raise OSError(5, "Input/output error")
            return original(path, data, mode, owner)

        self.upd.atomic_write = timer_fails
        self.assertEqual(self.upd.run(), 2)
        return lambda: setattr(self.upd, "atomic_write", original)

    def test_failed_repair_keeps_the_way_back(self):
        repaired_disk = self.unfinished_rollback()
        journal = json.loads(Path(self.upd.PENDING_PATH).read_text())
        before = self.package()
        for version in ("1.3.1", "1.3.2"):  # also a second attempt
            self.offer(version, "dead")
            self.offer_file(TIMER, b"[Timer]\nOnCalendar=hourly\n")
            self.assertEqual(self.install_from(), 2)
            self.assertEqual(self.package(), before)
            self.assertEqual(self.status()["state"], "rollback_failed")
            self.assertEqual(json.loads(Path(self.upd.PENDING_PATH).read_text()), journal)
        repaired_disk()
        self.assertEqual(self.upd.run(), 1)
        self.assert_unchanged()
        self.assertEqual(self.reported, "1.2.0")

    def test_killed_repair_keeps_the_way_back(self):
        kill_at, outcomes = 0, set()
        while True:
            kill_at += 1
            self.setUp()
            repaired_disk = self.unfinished_rollback()
            self.offer("1.3.1", "dead")
            steps, restore = self.killable(kill_at)
            try:
                self.install_from()
                break
            except KeyboardInterrupt:
                restore()
            repaired_disk()
            for _ in range(3):  # finishes the repair's rollback, then the first one
                result = self.upd.run(resume_only=True)
            outcomes.add(result)
            self.assertEqual(self.package(), self.old_package(), kill_at)
            self.assertEqual(self.reported, "1.2.0", kill_at)
            self.assertFalse(os.path.exists(self.upd.PENDING_PATH), kill_at)
        self.assertGreater(kill_at, 20)
        self.assertEqual(outcomes, {0})

    def test_successful_repair_ends_the_old_update(self):
        self.unfinished_rollback()
        self.offer("1.3.1")
        self.assertEqual(self.install_from(), 0)
        self.assertEqual(self.package(), self.new_package())
        self.assertFalse(os.path.exists(self.upd.PENDING_PATH))
        # the last known good files are kept until the next update
        self.assertEqual(Path(self.upd.BACKUP_DIR, API).read_bytes(), sidecar("1.2.0"))
        self.offer("1.3.2")
        self.assertEqual(self.upd.run(), 0)
        self.assertEqual(sorted(p.name for p in Path(self.upd.STATE_DIR).glob("backup*")), ["backup"])
        self.assertEqual(Path(self.upd.BACKUP_DIR, API).read_bytes(), sidecar("1.3.1"))

    def test_repair_after_unreadable_journal_keeps_its_backups(self):
        self.unfinished_rollback()
        Path(self.upd.PENDING_PATH).write_text("{broken")
        self.offer("1.3.1")
        self.assertEqual(self.install_from(), 0)
        self.assertEqual(self.package(), self.new_package())
        self.assertEqual(Path(self.upd.BACKUP_DIR, TIMER).read_bytes(), OLD_FILES[TIMER])

    def test_first_installation_that_cannot_be_stopped_is_not_undone(self):
        os.unlink(self.upd.SIDECAR_PATH)
        self.behaviour["1.3.0"] = "wrong_version"
        self.failing_systemctl = [("stop", self.upd.SERVICE)]
        self.assertEqual(self.install_from(), 2)
        self.assertTrue(os.path.exists(self.upd.PENDING_PATH))

    def test_journal_format_of_released_updaters_is_understood(self):
        # Never adapt this sample: a new updater may have to finish an update that
        # an older one started. A new format needs a second sample.
        paths = {API: self.upd.SIDECAR_PATH, TIMER: self.upd.target_path(TIMER)}
        old = {API: sidecar("1.2.0"), TIMER: OLD_FILES[TIMER]}
        new = {API: self.new, TIMER: NEW_FILES[TIMER]}
        for replaced, result in (((API,), 0), ((API, TIMER), 0)):
            for name in paths:
                Path(paths[name]).write_bytes(new[name] if name in replaced else old[name])
                backup = Path(self.upd.BACKUP_DIR, name)
                backup.parent.mkdir(parents=True, exist_ok=True)
                backup.write_bytes(old[name])
            Path(self.upd.PENDING_PATH).write_text(json.dumps({
                "journal": 1, "target": "1.3.0", "id": "f" * 64, "previous": "1.2.0",
                "previous_loopback": True, "fresh": False, "control": False,
                "files": [{"name": name, "path": paths[name], "old": sha256(old[name]),
                           "new": sha256(new[name]), "mode": 420,
                           "owner": [os.geteuid(), os.getegid()]} for name in paths]}))
            self.assertEqual(self.run_main("--resume"), result)
            expected = new if len(replaced) == 2 else old
            self.assertEqual({n: Path(p).read_bytes() for n, p in paths.items()}, expected)
            self.assertFalse(os.path.exists(self.upd.PENDING_PATH))

    # --- requests from Home Assistant -------------------------------------------

    def request(self):
        Path(self.upd.REQUEST_PATH).touch()
        self.number = str(os.stat(self.upd.REQUEST_PATH).st_mtime_ns)

    def test_request_works_without_auto_update_and_is_used_once(self):
        self.write_conf("AUTO_UPDATE=false\n")
        self.request()
        self.assertEqual(self.run_main(), 0)
        self.assertEqual(self.package(), self.new_package())
        self.assertFalse(os.path.exists(self.upd.REQUEST_PATH))

    def test_request_may_retry_a_rejected_release(self):
        self.behaviour["1.3.0"] = "dead"
        self.assertEqual(self.run_main(), 1)
        self.behaviour["1.3.0"] = "ok"
        self.assertEqual(self.run_main(), 1)
        self.request()
        self.assertEqual(self.run_main(), 0)
        self.assertEqual(self.package(), self.new_package())

    def test_status_tells_whether_the_run_was_requested(self):
        self.run_main()
        self.assertNotIn("requested", self.status())
        self.request()
        self.assertEqual(self.run_main(), 0)
        self.assertEqual((self.status()["state"], self.status()["requested"]), ("current", self.number))

    def test_requested_update_stays_requested_after_an_interruption(self):
        self.request()
        original, self.upd.restart_service = self.upd.restart_service, mock.Mock(side_effect=KeyboardInterrupt)
        with self.assertRaises(KeyboardInterrupt):
            self.run_main()
        os.unlink(self.upd.STATUS_PATH)  # reboot
        self.upd.restart_service = original
        self.upd._requested = None
        self.assertEqual(self.run_main("--resume"), 0)
        self.assertEqual(self.status()["requested"], self.number)

    def test_resume_waits_for_the_lock(self):
        self.assertTrue(self.run_until_killed(9))
        import fcntl
        with open(self.upd.LOCK_PATH, "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            clock = self.upd.time
            clock.on_sleep = lambda _seconds: clock.now >= 60 and fcntl.flock(held, fcntl.LOCK_UN)
            self.assertEqual(self.run_main("--resume"), 0)
        self.assert_unchanged()

    def test_resume_reports_a_lock_that_stays_busy(self):
        self.assertTrue(self.run_until_killed(9))
        import fcntl
        with open(self.upd.LOCK_PATH, "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.assertEqual(self.run_main("--resume"), 3)
        self.assertTrue(os.path.exists(self.upd.PENDING_PATH))
        # systemd tries again on this exit code instead of calling it a success
        unit = (UPDATER.parent / "pve-sensors-update-recover.service").read_text()
        self.assertNotIn("SuccessExitStatus", unit)
        self.assertIn("\nRestart=on-failure\n", unit)
        self.assertIn("\nRestartPreventExitStatus=1 2\n", unit)

    def test_check_and_resume_leave_the_request(self):
        self.request()
        self.run_main("--check")
        self.run_main("--resume")
        self.assertTrue(os.path.exists(self.upd.REQUEST_PATH))
        self.assert_unchanged()

    def test_request_waits_for_the_installer(self):
        import fcntl
        self.request()
        with open(self.upd.LOCK_PATH, "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.assertEqual(self.run_main(), 3)
            self.assertGreaterEqual(self.upd.time.now, self.upd.LOCK_WAIT_SECONDS)
        # removed all the same: the path unit must not start an endless loop
        self.assertFalse(os.path.exists(self.upd.REQUEST_PATH))
        self.assertEqual(self.status()["state"], "failed")

    # --- published status -------------------------------------------------------

    def test_status_reports_failures(self):
        self.unreachable = True
        self.run_main()
        self.assertEqual(self.status()["state"], "failed")
        self.unreachable = False
        self.signature = b"x" * 64
        self.run_main()
        self.assertEqual(self.status()["state"], "failed")
        self.assertIn("signature", self.status()["reason"])
        self.signature = None
        self.behaviour["1.3.0"] = "dead"
        self.run_main()
        self.run_main()
        self.assertEqual(self.status()["state"], "rejected")
        self.assertEqual(os.stat(self.upd.STATUS_PATH).st_mode & 0o777, 0o644)

    def test_status_untouched_by_check_and_disabled_runs(self):
        self.run_main("--check")
        self.write_conf("AUTO_UPDATE=false\n")
        self.run_main()
        self.assertFalse(os.path.exists(self.upd.STATUS_PATH))

    def test_unwritable_status_does_not_stop_the_update(self):
        self.upd.STATUS_PATH = os.path.join(self.tmp, "missing", "status.json")
        self.assertEqual(self.run_main(), 0)
        self.assertEqual(self.package(), self.new_package())

    def test_restrictive_permissions_preserved(self):
        # S7
        self.put(sidecar("1.2.0"), mode=0o700)
        self.assertEqual(self.upd.run(), 0)
        self.assertEqual(os.stat(self.upd.SIDECAR_PATH).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(os.path.join(self.upd.BACKUP_DIR, API)).st_mode & 0o777, 0o600)

    def test_restrictive_permissions_preserved_on_rollback(self):
        self.put(sidecar("1.2.0"), mode=0o750)
        self.behaviour["1.3.0"] = "dead"
        self.assertEqual(self.upd.run(), 1)
        self.assertEqual(os.stat(self.upd.SIDECAR_PATH).st_mode & 0o777, 0o750)

    def test_state_files_private(self):
        self.behaviour["1.3.0"] = "dead"
        self.upd.run()
        for path in (self.upd.REJECTED_PATH, os.path.join(self.upd.BACKUP_DIR, API)):
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600, path)
        self.assertEqual(os.stat(self.upd.STATE_DIR).st_mode & 0o777, 0o700)

    def test_lock_file_private(self):
        # S3: also corrects an existing, too open lock file
        Path(self.upd.LOCK_PATH).write_text("")
        os.chmod(self.upd.LOCK_PATH, 0o644)
        self.run_main("--check")
        self.assertEqual(os.stat(self.upd.LOCK_PATH).st_mode & 0o777, 0o600)

    def test_retry_state_write_failure_is_a_failure(self):
        # S2
        self.unreachable = True
        os.makedirs(self.upd.STATE_DIR, exist_ok=True)
        os.makedirs(self.upd.RETRIES_PATH)  # cannot be read or replaced as a file
        self.assertEqual(self.run_main(), 1)

    def test_retry_state_not_writable_is_a_failure(self):
        self.unreachable = True
        original = self.upd.write_state

        def no_space(path, payload):
            if path == self.upd.RETRIES_PATH:
                raise OSError(28, "No space left on device")
            return original(path, payload)

        self.upd.write_state = no_space
        self.assertEqual(self.run_main(), 1)

    def test_invalid_retry_state_is_a_failure(self):
        self.unreachable = True
        os.makedirs(self.upd.STATE_DIR, exist_ok=True)
        for content in ('{"count": -1}', '{"count": true}', "[1]", "nonsense"):
            Path(self.upd.RETRIES_PATH).write_text(content)
            self.assertEqual(self.run_main(), 1, content)

    def test_permanent_error_resets_retry_count(self):
        self.unreachable = True
        for _ in range(self.upd.RETRY_LIMIT - 1):
            self.assertEqual(self.run_main(), 3)
        self.unreachable = False
        self.new += b"# tampered\n"
        self.assertEqual(self.run_main(), 1)  # SHA-256 mismatch
        self.unreachable = True
        self.assertEqual(self.run_main(), 3)  # counting starts again

    def test_systemctl_timeout_is_a_failed_result(self):
        upd = load_updater()
        with mock.patch.object(upd.subprocess, "run",
                               side_effect=upd.subprocess.TimeoutExpired("systemctl", 1)):
            self.assertEqual(upd.systemctl("restart", "x").returncode, 124)
            self.assertFalse(upd.restart_service())
            self.assertFalse(upd.service_active())
            self.assertIsNone(upd.service_restarts())

    def test_systemctl_nonzero_restart_is_reported(self):
        upd = load_updater()
        failed = upd.subprocess.CompletedProcess([], 1, "", "Job failed")
        with mock.patch.object(upd.subprocess, "run", return_value=failed):
            self.assertFalse(upd.restart_service())

    def test_manifest_schema_version_must_be_integer(self):
        # N3
        self.manifest["schema_version"] = True
        with self.assertRaisesRegex(self.upd.UpdateError, "schema"):
            self.upd.run()

    def test_broken_marker_explains_what_to_do(self):
        os.makedirs(self.upd.STATE_DIR, exist_ok=True)
        Path(self.upd.PENDING_PATH).write_text("{not json")
        with self.assertRaisesRegex(self.upd.UpdateError, "delete .*installer again"):
            self.upd.run()

    def test_check_only_leaves_pending_alone(self):
        self.interrupt_after_replace()
        self.assertEqual(self.upd.run(check_only=True), 0)
        self.assertTrue(os.path.exists(self.upd.PENDING_PATH))

    # --- main(): exit codes, errors, housekeeping ---------------------------

    def test_source_unavailable_exit_code(self):
        self.unreachable = True
        self.assertEqual(self.run_main(), 3)
        self.assert_unchanged()

    def test_persistent_unavailability_becomes_failure(self):
        self.unreachable = True
        for run in range(1, self.upd.RETRY_LIMIT):
            self.assertEqual(self.run_main(), 3, msg=f"run {run}")
        self.assertEqual(self.run_main(), 1)
        self.unreachable = False
        self.assertEqual(self.run_main(), 0)
        self.assertFalse(os.path.exists(self.upd.RETRIES_PATH))

    def test_check_does_not_count_retries(self):
        self.unreachable = True
        for _ in range(self.upd.RETRY_LIMIT + 1):
            self.assertEqual(self.run_main("--check"), 3)
        self.assertFalse(os.path.exists(self.upd.RETRIES_PATH))

    def test_lock_busy_is_retried_not_failed(self):
        import fcntl
        with open(self.upd.LOCK_PATH, "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.assertEqual(self.run_main(), 3)
        self.assert_unchanged()

    def test_corrupt_installed_sidecar_handled(self):
        self.put(b"def broken(:\n")
        self.assertEqual(self.run_main(), 1)
        self.put(b"\xff\xfe not utf-8")
        self.assertEqual(self.run_main(), 1)

    def test_stale_temp_files_removed(self):
        stale = os.path.join(os.path.dirname(self.upd.SIDECAR_PATH), self.upd.TEMP_PREFIX + "abc")
        Path(stale).write_bytes(b"x")
        self.assertEqual(self.run_main(), 0)
        self.assertFalse(os.path.exists(stale))

    def test_requires_root(self):
        with mock.patch.object(self.upd.os, "geteuid", return_value=1000):
            self.assertEqual(self.upd.main([]), 1)


class FetchTest(unittest.TestCase):
    def setUp(self):
        self.upd = load_updater()

    def test_non_https_refused(self):
        with self.assertRaisesRegex(self.upd.UpdateError, "non-HTTPS"):
            self.upd.fetch("http://raw.githubusercontent.com/x", 10)

    def test_opener_has_no_default_redirect_handler(self):
        handlers = self.upd._OPENER.handlers
        self.assertFalse(any(type(h) is urllib.request.HTTPRedirectHandler for h in handlers))
        self.assertTrue(any(isinstance(h, self.upd._NoRedirect) for h in handlers))

    def test_redirect_refused(self):
        handler = self.upd._NoRedirect()
        request = urllib.request.Request("https://raw.githubusercontent.com/x")
        with self.assertRaises(urllib.error.HTTPError):
            handler.redirect_request(request, None, 302, "Found", {}, "https://evil.example/")

    def http_error(self, code):
        def opener(request, timeout):
            raise urllib.error.HTTPError(request.full_url, code, "x", {}, None)
        self.upd._OPENER.open = opener

    def test_temporary_http_errors_are_retried(self):
        for code in (500, 502, 503, 408, 429):
            self.http_error(code)
            with self.assertRaises(self.upd.SourceUnavailable, msg=code):
                self.upd.fetch("https://raw.githubusercontent.com/x", 10)

    def test_permanent_http_errors_fail(self):
        for code in (404, 403, 410, 301):
            self.http_error(code)
            with self.assertRaises(self.upd.UpdateError, msg=code) as ctx:
                self.upd.fetch("https://raw.githubusercontent.com/x", 10)
            self.assertNotIsInstance(ctx.exception, self.upd.SourceUnavailable)

    def test_oversized_download_refused(self):
        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self, n):
                return b"x" * n

        self.upd._OPENER.open = lambda request, timeout: Response()
        with self.assertRaisesRegex(self.upd.UpdateError, "too large"):
            self.upd.fetch("https://raw.githubusercontent.com/x", 10)


class RunningVersionTest(unittest.TestCase):
    """The real loopback health check against a local HTTP server."""

    def setUp(self):
        import http.server
        import threading

        self.body = b'{"version": "1.2.0", "capabilities": []}'
        test = self

        self.status = 200
        self.requests = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                test.requests.append(self.path)
                test.path = self.path
                if self.path != "/health?compat=1":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"version": "1.3.0"}')
                    return
                self.send_response(test.status)
                if 300 <= test.status < 400:
                    self.send_header("Location", "/other")
                self.end_headers()
                self.wfile.write(test.body)

            def log_message(self, *args):
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.upd = load_updater()
        self.upd.HEALTH_URL = f"http://127.0.0.1:{self.server.server_port}/health?compat=1"

    def test_reads_version(self):
        self.assertEqual(self.upd.running_version(), "1.2.0")
        self.assertEqual(self.path, "/health?compat=1")

    def test_ignores_proxy_environment(self):
        old = {k: os.environ.get(k) for k in ("http_proxy", "HTTP_PROXY", "no_proxy", "NO_PROXY")}
        os.environ.update({"http_proxy": "http://192.0.2.1:9", "HTTP_PROXY": "http://192.0.2.1:9"})
        os.environ.pop("no_proxy", None)
        os.environ.pop("NO_PROXY", None)
        try:
            self.assertEqual(self.upd.running_version(), "1.2.0")
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_redirect_not_followed(self):
        # B3: a redirect to another endpoint must not count as a health answer
        for status in (301, 302, 307, 308):
            self.status = status
            self.requests.clear()
            self.assertIsNone(self.upd.running_version(), status)
            self.assertEqual(self.requests, ["/health?compat=1"])

    def test_non_200_answer_rejected(self):
        for status in (203, 404, 500):
            self.status = status
            self.assertIsNone(self.upd.running_version(), status)

    def test_valid_json_followed_by_excess_data_rejected(self):
        self.body = b'{"version": "1.2.0"}' + b" " * 5000
        self.assertIsNone(self.upd.running_version())

    def test_invalid_or_oversized_answer(self):
        self.body = b"not json"
        self.assertIsNone(self.upd.running_version())
        self.body = b'{"version": "' + b"x" * 5000 + b'"}'
        self.assertIsNone(self.upd.running_version())


class LoopbackExceptionTest(unittest.TestCase):
    """_client_is_allowed in pve-sensors-api.py."""

    def setUp(self):
        path = Path(__file__).resolve().parent / "pve-sensors-api.py"
        spec = importlib.util.spec_from_file_location("pve_sensors_api", path)
        self.api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.api)
        self.api.ALLOWED_IPS = frozenset({"10.0.0.1"})

    def allowed(self, address, command, path):
        handler = self.api.Handler.__new__(self.api.Handler)
        handler.client_address = (address, 12345)
        handler.command = command
        handler.path = path
        return handler._client_is_allowed()

    def test_allowlisted_client_reaches_everything(self):
        for path in ("/health", "/sensors", "/smart", "/health?compat=1"):
            self.assertTrue(self.allowed("10.0.0.1", "GET", path))

    def test_loopback_only_compat_health(self):
        for address in ("127.0.0.1", "127.0.0.2", "::1"):
            self.assertTrue(self.allowed(address, "GET", "/health?compat=1"), address)

    def test_loopback_other_requests_refused(self):
        for command, path in (
            ("GET", "/health"),
            ("GET", "/sensors"),
            ("GET", "/health?compat=1&x=1"),
            ("GET", "/health?compat=1/"),
            ("GET", "/HEALTH?compat=1"),
            ("POST", "/health?compat=1"),
            ("HEAD", "/health?compat=1"),
        ):
            self.assertFalse(self.allowed("127.0.0.1", command, path), (command, path))

    def test_compat_request_never_touches_hardware(self):
        import http.server
        import threading

        def forbidden(*args, **kwargs):
            raise AssertionError("hardware access during compat health check")

        for name in ("_check_sensors", "_check_smartctl", "_get_disk_health_summary",
                     "_handle_sensors", "_handle_smart", "_handle_smart_extended"):
            if hasattr(self.api.Handler, name):
                setattr(self.api.Handler, name, forbidden)
        patcher = mock.patch.object(self.api.subprocess, "run", forbidden)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.api.ALLOWED_IPS = frozenset()
        self.api.Handler.log_message = lambda *args: None
        server = http.server.HTTPServer(("127.0.0.1", 0), self.api.Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        base = f"http://127.0.0.1:{server.server_port}"
        with opener.open(base + "/health?compat=1", timeout=5) as response:
            payload = json.loads(response.read())
        self.assertEqual(payload["version"], self.api.SIDECAR_VERSION)
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            opener.open(base + "/health", timeout=5)
        self.assertEqual(ctx.exception.code, 403)

    def test_other_clients_refused(self):
        for address in ("10.0.0.2", "192.0.2.1", "0.0.0.0", "not-an-ip"):
            self.assertFalse(self.allowed(address, "GET", "/health?compat=1"), address)


if __name__ == "__main__":
    unittest.main()
