"""Tests for scripts/install-sidecar.sh in a sandbox.

Run as root: python3 -m unittest discover -s scripts -p "test_sidecar_*.py"

The real installer, updater, API and control service run on a real terminal, but
every path is moved into a temp directory, ports and waiting times are changed,
and curl, systemctl and account tools are replaced by small stand-ins. Releases
are signed with a throwaway key.
"""

import hashlib
import json
import os
import pty
import re
import select
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
COMMIT = "c" * 40
PACKAGE_RE = re.compile(r"pve-sensors(?:-[a-z0-9]+)+\.(?:py|service|timer|path)")
KEY = "sidecar-update-public.pem"
MANIFEST = "sidecar-update-manifest.json"
CONTROL = "pve-sensors-control.service"

# Serves $SANDBOX/web/<path below the repository>. A file "status" there forces
# an HTTP status, a file "offline" a connection error.
CURL = r'''#!/usr/bin/env python3
import os, shutil, sys, urllib.request
args = sys.argv[1:]
url = next(a for a in args if a.startswith("http"))
if url.startswith("http://127.0.0.1"):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        sys.stdout.write(opener.open(url, timeout=3).read().decode())
    except OSError:
        sys.exit(7)
    sys.exit(0)
web = os.environ["SANDBOX"] + "/web/"
prefix = "https://raw.githubusercontent.com/Javisen/proxmox_sensors/"
assert url.startswith(prefix), url
if os.path.exists(web + "offline"):
    sys.exit(6)
source, target = web + url[len(prefix):], args[args.index("-o") + 1]
status = "200" if os.path.exists(source) else "404"
if os.path.exists(web + "status"):
    status = open(web + "status").read()
if "-w" in args:
    sys.stdout.write(status)
elif status != "200":
    sys.exit(22)
if status == "200":
    shutil.copy(source, target)
'''

# Starts the two services for real, keeps "enabled" and call log as files.
SYSTEMCTL = r'''#!/usr/bin/env python3
import os, signal, subprocess, sys, time
root = os.environ["SANDBOX"]
state = root + "/systemd/"
args = [a for a in sys.argv[1:] if not a.startswith("-")]
flags = [a for a in sys.argv[1:] if a.startswith("-")]
command, units = args[0], args[1:]
open(state + "log", "a").write(" ".join(sys.argv[1:]) + "\n")
programs = {"pve-sensors.service": root + "/usr/local/bin/pve-sensors-api.py",
            "pve-sensors-control.service": root + "/usr/local/sbin/pve-sensors-control"}
def pid(unit):
    if unit not in programs:  # timers and path units are only marked as active
        return os.path.exists(state + unit + ".active")
    try:
        number = int(open(state + unit + ".pid").read())
        with open(f"/proc/{number}/stat") as handle:
            return number if handle.read().rsplit(")", 1)[1].split()[0] != "Z" else None
    except (OSError, ValueError):
        return None
def stop(unit):
    if unit not in programs:
        if pid(unit):
            os.unlink(state + unit + ".active")
        return
    number = pid(unit)
    if number:
        os.kill(number, signal.SIGKILL)
        while pid(unit):
            time.sleep(0.01)
    if os.path.exists(state + unit + ".pid"):
        os.unlink(state + unit + ".pid")
def start(unit):
    if not os.path.exists(root + "/etc/systemd/system/" + unit):
        return 5
    if unit in programs:
        if unit == "pve-sensors-control.service":
            os.makedirs(root + "/run/pve-sensors-update", exist_ok=True)
        log = open(state + unit + ".out", "a")
        process = subprocess.Popen([sys.executable, programs[unit]], stdin=subprocess.DEVNULL,
                                   stdout=log, stderr=log, start_new_session=True, close_fds=True)
        open(state + unit + ".pid", "w").write(str(process.pid))
        time.sleep(0.3)
    else:
        open(state + unit + ".active", "w").close()
    return 0
code = 0
if command == "is-active":
    code = 0 if pid(units[0]) else 3
elif command == "is-enabled":
    code = 0 if os.path.exists(state + units[0] + ".enabled") else 1
elif command == "show":
    print(0)
elif command in ("enable", "disable"):
    for unit in units:
        if command == "enable" and not os.path.exists(root + "/etc/systemd/system/" + unit):
            sys.exit(1)
        path = state + unit + ".enabled"
        if command == "enable":
            open(path, "w").close()
            if "--now" in flags:
                code = start(unit) or code
        else:
            if os.path.exists(path):
                os.unlink(path)
            if "--now" in flags:
                stop(unit)
elif command == "stop":
    for unit in units:
        stop(unit)
elif command in ("restart", "try-restart"):
    for unit in units:
        if command == "restart" or pid(unit):
            stop(unit)
            code = start(unit) or code
sys.exit(code)
'''


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@unittest.skipUnless(os.geteuid() == 0, "needs root")
class InstallerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.keys)
        for name in ("release", "other"):
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out",
                            str(cls.keys / f"{name}.pem")], check=True, capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", str(cls.keys / f"{name}.pem"), "-pubout",
                            "-out", str(cls.keys / f"{name}.pub")], check=True, capture_output=True)

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="installer-"))
        self.addCleanup(shutil.rmtree, self.root)
        self.addCleanup(self.stop_services, self.root)
        for name in ("usr/local/bin", "usr/local/sbin", "etc/systemd/system", "run", "var/lib",
                     "var/tmp", "tools", "systemd", "web/main/scripts", f"web/{COMMIT}/scripts"):
            (self.root / name).mkdir(parents=True)
        self.api_port, self.control_port = free_port(), free_port()
        tools = {"curl": CURL, "systemctl": SYSTEMCTL, "sensors": "#!/bin/sh\n",
                 "getent": "#!/bin/sh\ntest -e $SANDBOX/user\n",
                 "useradd": "#!/bin/sh\necho \"$@\" > $SANDBOX/user\n",
                 "ip": "#!/bin/sh\necho '10.0.0.1 via 10.0.0.2 dev x src 127.0.0.1 uid 0'\n"}
        for name, text in tools.items():
            (self.root / "tools" / name).write_text(text)
            (self.root / "tools" / name).chmod(0o755)
        self.installer = self.root / "install-sidecar.sh"
        self.installer.write_text(self.adapt("install-sidecar.sh"))

    def stop_services(self, root=None):
        for path in ((root or self.root) / "systemd").glob("*.pid"):
            number = int(path.read_text())
            try:
                os.kill(number, signal.SIGKILL)
            except ProcessLookupError:
                pass

    # --- releases -------------------------------------------------------------

    def adapt(self, name):
        """A repository file with paths, ports and waiting times of the sandbox."""
        text = (SCRIPTS / name).read_text()
        for directory in ("/usr/local/", "/etc/", "/run/", "/var/"):
            text = re.sub(rf"(?<![\w$}}{{/]){directory}", f"{self.root}{directory}", text)
        text = text.replace("127.0.0.1:9000", f"127.0.0.1:{self.api_port}")
        if name == "pve-sensors-api.py":
            text = text.replace("port = 9000", f"port = {self.api_port}")
        text = text.replace("STABILITY_SECONDS = 15", "STABILITY_SECONDS = 0.3")
        text = text.replace("START_TIMEOUT_SECONDS = 30", "START_TIMEOUT_SECONDS = 3")
        text = text.replace("sleep 10\n", "sleep 0.3\n").replace("i < 30", "i < 3")
        text = text.replace("sleep 2\n", "sleep 0.3\n")
        # The service account does not exist here, everything runs as root.
        text = text.replace("if os.geteuid() == 0:\n        raise SystemExit(", "if False:\n        raise SystemExit(")
        text = text.replace("        entry = pwd.getpwnam(ACCOUNT)", "        entry = pwd.getpwnam('root')")
        return text

    def publish(self, version="1.2.0", key="release", api=None):
        files = {}
        for path in SCRIPTS.iterdir():
            if PACKAGE_RE.fullmatch(path.name):
                text = self.adapt(path.name)
                if path.name == "pve-sensors-api.py":
                    text = api or re.sub(r'(?m)^SIDECAR_VERSION = .*$', f'SIDECAR_VERSION = "{version}"', text)
                (self.root / "web" / COMMIT / "scripts" / path.name).write_text(text)
                files[path.name] = hashlib.sha256(text.encode()).hexdigest()
        main = self.root / "web/main/scripts"
        (main / MANIFEST).write_text(json.dumps(
            {"schema_version": 2, "version": version, "revision": COMMIT, "files": files}))
        subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(self.keys / f"{key}.pem"),
                        "-in", str(main / MANIFEST), "-out", str(main / (MANIFEST + ".sig"))], check=True)
        shutil.copy(self.keys / f"{key}.pub", main / KEY)
        return files

    # --- running the installer ----------------------------------------------------

    def install(self, *answers, stage_left=False, close_at=None):
        """Run the installer on a terminal. ANSWERS are typed at the prompts, "" keeps
        the default, a leading ^U replaces it. The terminal is closed as soon as it
        shows CLOSE_AT. Returns (exit code, output)."""
        pid, terminal = pty.fork()
        if pid == 0:
            env = {"SANDBOX": str(self.root), "HOME": "/root", "TERM": "dumb", "LC_ALL": "C",
                   "PATH": f"{self.root}/tools:{os.environ['PATH']}"}
            os.execvpe("bash", ["bash", str(self.installer)], env)
        output, answers = b"", list(answers)
        prompt = re.compile(rb"(Allowed IP\(s\)|\[y/N\]|\[Y/n\]|for Home Assistant|update service): [^\n]*$")
        deadline = time.monotonic() + 30
        answered = 0
        while time.monotonic() < deadline:
            ready, _, _ = select.select([terminal], [], [], 0.15)
            if ready:
                try:
                    data = os.read(terminal, 65536)
                except OSError:
                    break
                if not data:
                    break
                output += data
                if close_at and close_at in output:
                    break
            elif prompt.search(output[answered:]):
                self.assertTrue(answers, f"unexpected prompt: {output[-300:]!r}")
                answered = len(output)
                answer = answers.pop(0)
                os.write(terminal, answer.encode() + b"\n")
        else:
            os.kill(pid, signal.SIGKILL)
            self.fail(f"installer did not finish: {output[-1500:].decode(errors='replace')}")
        os.close(terminal)
        code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        text = output.decode(errors="replace")
        self.assertEqual(answers, [], text)
        self.assertEqual(any((self.root / "var/tmp").iterdir()), stage_left, "stage directory")
        return code, text

    def path(self, name):
        return self.root / name

    def config(self):
        return self.path("etc/proxmox-sensors/sidecar.conf").read_text().splitlines()

    def enabled(self):
        return {p.name.removesuffix(".enabled") for p in (self.root / "systemd").glob("*.enabled")}

    def running_version(self):
        import urllib.request
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(f"http://127.0.0.1:{self.api_port}/health?compat=1", timeout=3) as response:
                return json.loads(response.read())["version"]
        except OSError:
            return None

    def snapshot(self):
        """Every installed file with content and mode, without state and logs."""
        result = {}
        for base in ("usr", "etc"):
            for path in self.path(base).rglob("*"):
                if path.is_file():
                    result[str(path)] = (path.read_bytes(), path.stat().st_mode)
        return result

    def assert_installed(self, files):
        for name, digest in files.items():
            if name == "pve-sensors-api.py":
                path = self.path("usr/local/bin") / name
            elif name.endswith(".py"):
                path = self.path("usr/local/sbin") / name[:-3]
            else:
                path = self.path("etc/systemd/system") / name
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, name)

    # --- tests ------------------------------------------------------------------

    def test_fresh_installation_with_defaults(self):
        files = self.publish()
        code, output = self.install("10.0.0.1, 2001:db8::5", "", "")
        self.assertEqual(code, 0, output)
        self.assert_installed(files)
        self.assertEqual(self.running_version(), "1.2.0")
        # both options stay off
        self.assertEqual(self.config(), ["ALLOWED_IPS=10.0.0.1,2001:db8::5", "AUTO_UPDATE=false"])
        self.assertEqual(self.enabled(), {"pve-sensors.service", "pve-sensors-update-recover.service"})
        self.assertFalse(self.path("etc/proxmox-sensors-control").exists())
        self.assertFalse(self.path("user").exists())
        self.assertEqual(self.path("etc/proxmox-sensors/update-public.pem").read_bytes(),
                         (self.keys / "release.pub").read_bytes())

    def test_both_options(self):
        self.publish()
        code, output = self.install("10.0.0.1", "y", "y", "", f"\x15{self.control_port}")
        self.assertEqual(code, 0, output)
        self.assertIn("AUTO_UPDATE=true", self.config())
        self.assertEqual(self.enabled(), {
            "pve-sensors.service", "pve-sensors-update.timer", "pve-sensors-update-recover.service",
            CONTROL, "pve-sensors-update.path", "pve-sensors-control-renew.timer"})
        self.assertRegex(output, rf"pes-sidecar://127\.0\.0\.1:{self.control_port}/[0-9a-f-]+\?fp=")
        ca = self.path("etc/proxmox-sensors-control/ca.pem")
        context = ssl.create_default_context(cafile=str(ca))
        with socket.create_connection(("127.0.0.1", self.control_port), timeout=3) as raw:
            with context.wrap_socket(raw, server_hostname="127.0.0.1") as connection:
                connection.sendall(b"GET /info HTTP/1.0\r\n\r\n")
                self.assertIn(b" 403 ", connection.recv(100))
        self.assertTrue(self.path("user").exists())

        # Rerun with a new release: defaults keep everything, also the identity.
        identity = self.path("etc/proxmox-sensors-control/control.json").read_bytes()
        files = self.publish("1.3.0")
        code, output = self.install("", "", "", "", "")
        self.assertEqual(code, 0, output)
        self.assert_installed(files)
        self.assertEqual(self.running_version(), "1.3.0")
        self.assertEqual(self.path("etc/proxmox-sensors-control/control.json").read_bytes(), identity)
        self.assertIn("stays valid", output)
        self.assertNotIn("pes-sidecar://", output)

        # And off again.
        code, output = self.install("", "n", "n")
        self.assertEqual(code, 0, output)
        self.assertEqual(self.enabled(), {"pve-sensors.service", "pve-sensors-update-recover.service"})

    def test_remote_updates_need_an_ipv4_address(self):
        self.publish()
        code, output = self.install("2001:db8::5", "", "y")
        self.assertEqual(code, 1)
        self.assertIn("at least one IPv4", output)
        self.assertEqual(self.snapshot(), {})

    def legacy_installation(self):
        """A node with the last release before signed updates and own settings."""
        api = self.adapt("pve-sensors-api.py")
        api = re.sub(r'(?m)^SIDECAR_VERSION = .*$', 'SIDECAR_VERSION = "1.1.1"', api)
        api = re.sub(r'(?m)^LOOPBACK_HEALTH_PATH = .*$', 'LOOPBACK_HEALTH_PATH = "/none"', api)
        self.path("usr/local/bin/pve-sensors-api.py").write_text(api)
        self.path("usr/local/bin/pve-sensors-api.py").chmod(0o700)
        self.path("etc/proxmox-sensors").mkdir()
        self.path("etc/proxmox-sensors/sidecar.conf").write_text(
            "# mine\nALLOWED_IPS=10.0.0.9\nSMART_CACHE_TTL=77\n")
        self.path("etc/systemd/system/pve-sensors.service").write_text("[Service]\n# mine\n")
        env = {**os.environ, "SANDBOX": str(self.root)}
        for command in ("enable", "restart"):
            subprocess.run([str(self.root / "tools/systemctl"), command, "pve-sensors.service"],
                           check=True, env=env)

    def test_upgrade_keeps_configuration(self):
        self.legacy_installation()
        files = self.publish()
        code, output = self.install("", "", "")
        self.assertEqual(code, 0, output)
        self.assert_installed(files)
        self.assertEqual(self.config(), ["# mine", "SMART_CACHE_TTL=77", "ALLOWED_IPS=10.0.0.9",
                                         "AUTO_UPDATE=false"])
        mode = self.path("usr/local/bin/pve-sensors-api.py").stat().st_mode & 0o777
        self.assertEqual(mode, 0o700)

    def test_broken_release_restores_everything(self):
        self.legacy_installation()
        before = self.snapshot()
        self.publish(api='SIDECAR_VERSION = "1.2.0"\nLOOPBACK_HEALTH_PATH = "/health?compat=1"\n'
                         "raise SystemExit(1)\n")
        code, output = self.install("\x1510.0.0.1", "y", "")
        self.assertEqual(code, 1, output)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.enabled(), {"pve-sensors.service"})
        pid = self.path("systemd/pve-sensors.service.pid").read_text()
        self.assertTrue(os.path.exists(f"/proc/{pid}"))

    def test_broken_first_installation_leaves_nothing(self):
        self.publish(api='SIDECAR_VERSION = "1.2.0"\nLOOPBACK_HEALTH_PATH = "/health?compat=1"\n'
                         "raise SystemExit(1)\n")
        code, output = self.install("10.0.0.1", "", "")
        self.assertEqual(code, 1, output)
        self.assertEqual(self.snapshot(), {})
        self.assertEqual(self.enabled(), set())

    def test_nothing_changes_without_a_valid_release(self):
        web = self.path("web/main/scripts")

        def tampered_file():
            path = self.path(f"web/{COMMIT}/scripts/pve-sensors-control.py")
            path.write_text(path.read_text() + "# tampered\n")

        cases = {
            "signature is not valid": lambda: (web / MANIFEST).write_text(
                (web / MANIFEST).read_text() + " "),
            "checksum mismatch": tampered_file,
            "cannot download": lambda: (web / (MANIFEST + ".sig")).unlink(),
            "HTTP 500": lambda: self.path("web/status").write_text("500"),
            "cannot reach": lambda: self.path("web/offline").touch(),
        }
        self.legacy_installation()
        before = self.snapshot()
        for message, damage in cases.items():
            self.publish()
            damage()
            code, output = self.install()
            self.assertEqual(code, 1, output)
            self.assertIn(message, output)
            self.assertEqual(self.snapshot(), before)

    def test_changed_release_key_is_refused(self):
        self.publish()
        self.assertEqual(self.install("10.0.0.1", "", "")[0], 0)
        before = self.snapshot()
        self.publish("1.3.0", key="other")
        code, output = self.install()
        self.assertEqual(code, 1, output)
        self.assertIn("release key", output)
        # and no way back to unsigned installations either
        (self.path("web/main/scripts") / MANIFEST).unlink()
        code, output = self.install()
        self.assertEqual(code, 1, output)
        self.assertEqual(self.snapshot(), before)

    def test_without_signed_release_only_monitoring(self):
        (self.path("web/main/scripts") / "pve-sensors-api.py").write_text(
            self.adapt("pve-sensors-api.py"))
        code, output = self.install("10.0.0.1")
        self.assertEqual(code, 0, output)
        self.assertIn("monitoring service only", output)
        self.assertEqual(self.enabled(), {"pve-sensors.service"})
        self.assertIsNotNone(self.running_version())
        self.assertFalse(self.path("etc/proxmox-sensors/update-public.pem").exists())

    def test_key_installed_by_a_parallel_run_is_not_replaced(self):
        for signed in (True, False):
            self.setUp()
            key = self.path("etc/proxmox-sensors/update-public.pem")
            # The other installer finishes while this one waits for the lock.
            (self.root / "tools/flock").write_text(
                f"#!/bin/sh\nmkdir -p {key.parent}\ncp {self.keys}/other.pub {key}\n")
            (self.root / "tools/flock").chmod(0o755)
            if signed:
                self.publish()
            else:
                (self.path("web/main/scripts") / "pve-sensors-api.py").write_text(
                    self.adapt("pve-sensors-api.py"))
            code, output = self.install(*(("10.0.0.1", "", "") if signed else ("10.0.0.1",)))
            self.assertEqual(code, 1, output)
            self.assertEqual(list(self.snapshot()), [str(key)])
            self.assertEqual(key.read_bytes(), (self.keys / "other.pub").read_bytes())

    def test_killed_installer_never_leaves_a_truncated_file(self):
        real = shutil.which("mv")
        names = ("etc/proxmox-sensors/sidecar.conf", "etc/systemd/system/pve-sensors.service",
                 "etc/proxmox-sensors/update-public.pem")
        for number in (1, 2, 3):
            self.setUp()
            self.legacy_installation()
            self.publish()
            before = [self.path(n).read_bytes() if self.path(n).exists() else None for n in names]
            (self.root / "tools/mv").write_text(
                f'#!/bin/sh\necho x >>{self.root}/moves\n'
                f'[ "$(wc -l <{self.root}/moves)" = {number} ] && kill -9 "$PPID" && exit 1\n'
                f'exec {real} "$@"\n')
            (self.root / "tools/mv").chmod(0o755)
            code, output = self.install("\x1510.0.0.1", "y", "", stage_left=True)
            self.assertEqual(code, -signal.SIGKILL, output)
            for index, name in enumerate(names):
                content = self.path(name).read_bytes() if self.path(name).exists() else None
                if index >= number - 1:
                    self.assertEqual(content, before[index], name)
                else:
                    self.assertNotEqual(content, before[index], name)
                    self.assertTrue(content.endswith(b"\n"), name)
            self.assertEqual(self.running_version(), None)  # 1.1.1 without loopback check
            (self.root / "tools/mv").unlink()
            shutil.rmtree(next(self.path("var/tmp").iterdir()))
            code, output = self.install("", "", "")
            self.assertEqual(code, 0, output)

    def power_loss_during_first_update(self):
        """Kill the installer and its updater after the package files were replaced."""
        self.legacy_installation()
        files = self.publish()
        self.path("systemd/log").unlink()
        tool = self.root / "tools/systemctl"
        tool.write_text(SYSTEMCTL.replace("code = 0\n", """code = 0
if command == "daemon-reload" and os.path.exists(root + "/var/lib/pve-sensors-update/pending") \\
        and not os.path.exists(state + "killed"):
    open(state + "killed", "w").close()
    updater = os.getppid()
    with open(f"/proc/{updater}/stat") as handle:
        installer = int(handle.read().rsplit(")", 1)[1].split()[1])
    os.kill(installer, signal.SIGKILL)
    os.kill(updater, signal.SIGKILL)
""", 1))
        code, output = self.install("", "", "", stage_left=True)
        self.assertEqual(code, -signal.SIGKILL, output)
        self.stop_services()
        self.assertIn("pve-sensors-update-recover.service", self.enabled())
        return files

    def boot_recovery(self):
        """Run what the installed boot unit runs."""
        unit = self.path("etc/systemd/system/pve-sensors-update-recover.service").read_text()
        command = re.search(r"(?m)^ExecStart=/usr/bin/python3 (.*)$", unit).group(1).split()
        env = {**os.environ, "SANDBOX": str(self.root), "PATH": f"{self.root}/tools:{os.environ['PATH']}"}
        return subprocess.run(["python3", *command], env=env, capture_output=True, text=True, timeout=30)

    def test_first_update_is_finished_at_boot_after_a_power_loss(self):
        files = self.power_loss_during_first_update()
        result = self.boot_recovery()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_installed(files)
        self.assertEqual(self.running_version(), "1.2.0")

    def test_incomplete_first_update_is_undone_at_boot(self):
        self.power_loss_during_first_update()
        # As if the power had failed one file earlier.
        pending = self.path("var/lib/pve-sensors-update/pending")
        journal = json.loads(pending.read_text())
        del journal["verifying"]
        pending.write_text(json.dumps(journal))
        self.path("usr/local/sbin/pve-sensors-control").unlink()
        result = self.boot_recovery()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(pending.exists())
        self.assertIn('SIDECAR_VERSION = "1.1.1"', self.path("usr/local/bin/pve-sensors-api.py").read_text())
        self.assertEqual({p.name for p in self.path("usr/local/sbin").iterdir()}, {"pve-sensors-update"})
        # and the installer completes it
        shutil.rmtree(next(self.path("var/tmp").iterdir()))
        files = self.publish()
        code, output = self.install("", "", "")
        self.assertEqual(code, 0, output)
        self.assert_installed(files)

    def test_signal_during_the_update_does_not_undo_half_of_it(self):
        for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            self.setUp()
            self.legacy_installation()
            files = self.publish()
            # Before the updater writes its journal it asks for the state of the timer.
            (self.root / "tools/systemctl").write_text(SYSTEMCTL.replace("code = 0\n", f"""code = 0
if command == "is-active" and units[0].endswith(".timer") and not os.path.exists(state + "sent"):
    open(state + "sent", "w").close()
    updater = os.getppid()
    with open(f"/proc/{{updater}}/stat") as handle:
        installer = int(handle.read().rsplit(")", 1)[1].split()[1])
    os.kill(installer, {int(number)})
    os.kill(updater, {int(number)})
    time.sleep(0.5)
""", 1))
            code, output = self.install("", "y", "")
            self.assertTrue(self.path("systemd/sent").exists())
            self.assertEqual(code, 0, output)
            self.assert_installed(files)
            self.assertIn("AUTO_UPDATE=true", self.config())
            self.assertIn("pve-sensors-update-recover.service", self.enabled())

    def test_closed_terminal_during_the_update_leaves_a_complete_package(self):
        for legacy in (False, True):
            self.setUp()
            if legacy:
                self.legacy_installation()
            files = self.publish()
            _, output = self.install("\x1510.0.0.1", "y", "", close_at=b"Installing and verifying")
            self.assertIn("Installing", output)
            self.assert_installed(files)
            self.assertEqual(self.running_version(), "1.2.0")
            self.assertIn("AUTO_UPDATE=true", self.config())
            self.assertTrue(self.path("etc/proxmox-sensors/update-public.pem").exists())
            self.assertLessEqual({"pve-sensors.service", "pve-sensors-update.timer",
                                  "pve-sensors-update-recover.service"}, self.enabled())

    def test_shutdown_during_the_check_undoes_the_installation(self):
        # The shutdown begins when the new Sidecar is to be started.
        stub = SYSTEMCTL.replace("code = 0\n", """code = 0
if command == "is-system-running":
    print("stopping" if os.path.exists(state + "stopping") else "running")
    sys.exit(0)
if command == "restart" and units == ["pve-sensors.service"]:
    open(state + "stopping", "w").close()
    stop(units[0])
    sys.exit(1)
""", 1)
        for first in (True, False):
            self.setUp()
            if not first:
                self.publish("1.1.0")
                self.assertEqual(self.install("\x1510.0.0.1", "", "")[0], 0)
            before = self.snapshot()
            self.publish()
            (self.root / "tools/systemctl").write_text(stub)
            code, output = self.install("\x1510.9.9.9", "y", "")
            self.assertNotEqual(code, 0, output)
            self.assertEqual(self.snapshot(), before)
            state = self.path("var/lib/pve-sensors-update")
            self.assertFalse((state / "rejected").exists())
            self.assertEqual((state / "pending").exists(), not first)
            # The next boot
            (self.root / "tools/systemctl").write_text(SYSTEMCTL)
            if not first:
                env = {**os.environ, "SANDBOX": str(self.root),
                       "PATH": f"{self.root}/tools:{os.environ['PATH']}"}
                subprocess.run(["python3", str(self.path("usr/local/sbin/pve-sensors-update")),
                                "--resume"], env=env, check=True, stdout=subprocess.DEVNULL)
                self.assertFalse((state / "pending").exists())
                self.assertEqual(self.running_version(), "1.1.0")
                self.assertEqual(self.snapshot(), before)
            self.assertFalse((state / "rejected").exists())

    def test_signals_are_ignored_only_while_files_change(self):
        # Every systemctl call notes whether the installer ignores SIGTERM.
        def record(extra=""):
            (self.root / "tools/systemctl").write_text(SYSTEMCTL.replace("code = 0\n", f"""code = 0
with open(f"/proc/{{os.getppid()}}/status") as handle:
    ignored = int(next(l for l in handle if l.startswith("SigIgn")).split()[1], 16) >> 14 & 1
open(state + "signals", "a").write(f"{{ignored}} {{' '.join(args)}}\\n")
{extra}
""", 1))

        self.publish()
        record()
        self.assertEqual(self.install("10.0.0.1", "y", "")[0], 0)
        calls = self.path("systemd/signals").read_text().splitlines()
        self.assertIn("1 enable pve-sensors-update-recover.service", calls)
        self.assertIn("0 enable pve-sensors-update.timer", calls)
        self.setUp()
        self.legacy_installation()
        self.publish()
        record('if args == ["enable", "pve-sensors.service"]: sys.exit(1)')
        self.assertEqual(self.install("", "", "")[0], 1)
        calls = self.path("systemd/signals").read_text().splitlines()
        self.assertIn("0 enable pve-sensors.service", calls)
        self.assertIn("1 restart pve-sensors.service", calls)

    def test_configuration_changed_during_the_questions_is_not_overwritten(self):
        self.legacy_installation()
        self.publish()
        config = self.path("etc/proxmox-sensors/sidecar.conf")
        (self.root / "tools/flock").write_text(f"#!/bin/sh\necho ALLOWED_IPS=10.0.0.7 >{config}\n")
        (self.root / "tools/flock").chmod(0o755)
        code, output = self.install("", "", "")
        self.assertEqual(code, 1, output)
        self.assertIn("was changed while you answered", output)
        self.assertEqual(self.config(), ["ALLOWED_IPS=10.0.0.7"])

    def test_used_port_is_asked_again(self):
        self.publish()
        with socket.socket() as other:
            other.bind(("0.0.0.0", 0))
            other.listen()
            used = other.getsockname()[1]
            code, output = self.install("10.0.0.1", "", "y", "", f"\x15{used}", f"\x15{self.control_port}")
        self.assertEqual(code, 0, output)
        self.assertIn(f"Port {used} is already in use", output)

    def test_recovery_stays_if_the_first_update_cannot_be_undone(self):
        self.legacy_installation()
        self.publish(api='SIDECAR_VERSION = "1.2.0"\nLOOPBACK_HEALTH_PATH = "/health?compat=1"\n'
                         "raise SystemExit(1)\n")
        self.path("usr/local/bin/pve-sensors-api.py").write_text("raise SystemExit(1)\n")
        code, output = self.install("", "", "")
        self.assertEqual(code, 1, output)
        self.assertTrue(self.path("var/lib/pve-sensors-update/pending").exists(), output)
        self.assertTrue(self.path("usr/local/sbin/pve-sensors-update").exists())
        self.assertIn("pve-sensors-update-recover.service", self.enabled())

    def test_remote_updates_that_stay_on_are_reported(self):
        self.publish()
        self.assertEqual(self.install("10.0.0.1", "", "y", "", f"\x15{self.control_port}")[0], 0)
        tool = self.root / "tools/systemctl"
        for unit, only_stop in ((CONTROL, False), ("pve-sensors-update.path", False), (CONTROL, True)):
            tool.write_text(SYSTEMCTL.replace("code = 0\n", f"""code = 0
if command == "disable" and {unit!r} in units:
    if {only_stop}:
        os.unlink(state + {unit!r} + ".enabled")
    sys.exit(1)
""", 1))
            code, output = self.install("", "", "n")
            self.assertEqual(code, 1, output)
            self.assertIn("could not be turned off", output)
            self.assertRegex(output, f"disable --now .*{re.escape(unit)}")
        tool.write_text(SYSTEMCTL)
        code, output = self.install("", "", "n")
        self.assertEqual(code, 0, output)

    def test_invalid_node_address_is_asked_again(self):
        self.publish()
        code, output = self.install("10.0.0.1", "", "y", "\x151127.0.0.1", "\x15node.example", "",
                                    f"\x15{self.control_port}")
        self.assertEqual(code, 0, output)
        self.assertEqual(output.count("Invalid IPv4 address"), 2)
        config = json.loads(self.path("etc/proxmox-sensors-control/control.json").read_text())
        self.assertEqual(config["node_ip"], "127.0.0.1")

    def test_newer_sidecar_is_kept_but_reconfigured(self):
        newer = self.publish("1.5.0")
        self.assertEqual(self.install("10.0.0.1", "", "")[0], 0)
        self.publish("1.3.0")
        code, output = self.install("\x1510.0.0.2", "y", "")
        self.assertEqual(code, 0, output)
        self.assertIn("keeping it", output)
        self.assert_installed(newer)
        self.assertEqual(self.running_version(), "1.5.0")
        self.assertEqual(self.config(), ["ALLOWED_IPS=10.0.0.2", "AUTO_UPDATE=true"])

    def test_failing_control_service_does_not_affect_monitoring(self):
        self.publish()
        (self.root / "tools/useradd").write_text("#!/bin/sh\nexit 1\n")
        code, output = self.install("10.0.0.1", "", "y", "", f"\x15{self.control_port}")
        self.assertEqual(code, 1, output)
        self.assertIn("Monitoring is not affected", output)
        self.assertEqual(self.running_version(), "1.2.0")
        self.assertNotIn(CONTROL, self.enabled())

    def test_repairs_an_update_that_cannot_be_resumed(self):
        files = self.publish()
        self.assertEqual(self.install("10.0.0.1", "", "")[0], 0)
        pending = self.path("var/lib/pve-sensors-update/pending")
        pending.write_text("{broken")
        self.path("usr/local/sbin/pve-sensors-control").write_text("broken")
        code, output = self.install("", "", "")
        self.assertEqual(code, 0, output)
        self.assert_installed(files)
        self.assertFalse(pending.exists())


if __name__ == "__main__":
    unittest.main()
