"""Tests for pve-sensors-control and pve-sensors-control-setup.

Run: python3 -m unittest discover -s scripts -p "test_sidecar_*.py"

Real certificates, real TLS and a real server on a loopback port. Only the
service account is replaced by the current user.
"""

import contextlib
import hashlib
import hmac
import http.client
import importlib.util
import io
import ipaddress
import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

SCRIPTS = Path(__file__).resolve().parent
LOCAL = ipaddress.ip_address("127.0.0.1")


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ControlTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.setup_tool = load("pve-sensors-control-setup")
        self.setup_tool.CONTROL_DIR = str(self.tmp / "control")
        self.setup_tool.CA_DIR = str(self.tmp / "ca")
        self.setup_tool.RUNTIME_DIR = str(self.tmp / "run")
        self.setup_tool.account = lambda: (os.geteuid(), os.getegid())
        (self.tmp / "run").mkdir(mode=0o700)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]

    def configure(self, address="127.0.0.1", port=None):
        self.setup_tool.make_directory(self.setup_tool.CA_DIR, 0o700, os.getegid())
        self.setup_tool.configure(address, port or self.port)

    def control_file(self, name):
        return self.tmp / "control" / name


class SetupTest(ControlTestCase):
    def test_configure_is_repeatable_and_keeps_identity(self):
        self.configure()
        names = ("control.json", "auth.key", "server.pem", "ca.pem")
        before = {name: self.control_file(name).read_bytes() for name in names}
        self.configure()
        self.assertEqual({n: self.control_file(n).read_bytes() for n in names}, before)
        self.configure("192.0.2.7", 9555)
        config = json.loads(self.control_file("control.json").read_text())
        self.assertEqual(config, {"id": json.loads(before["control.json"])["id"],
                                  "node_ip": "192.0.2.7", "port": 9555})
        for name in ("auth.key", "ca.pem"):  # Home Assistant stays paired
            self.assertEqual(self.control_file(name).read_bytes(), before[name])
        self.assertTrue(self.setup_tool.certificate_valid("192.0.2.7", 0))
        self.assertFalse(self.setup_tool.certificate_valid("127.0.0.1", 0))

    def test_permissions(self):
        self.configure()
        self.assertEqual(self.control_file("").stat().st_mode & 0o777, 0o750)
        for name in ("control.json", "auth.key", "server.pem", "ca.pem"):
            self.assertEqual(self.control_file(name).stat().st_mode & 0o777, 0o640, name)
        self.assertEqual((self.tmp / "ca").stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.tmp / "ca" / "ca-bundle.pem").stat().st_mode & 0o777, 0o600)
        self.assertNotIn(b"PRIVATE", self.control_file("ca.pem").read_bytes())

    def test_invalid_address_or_port(self):
        for address, port in (("::1", 9443), ("host", 9443), ("127.0.0.1", 80),
                              ("127.0.0.1", 9000), ("127.0.0.1", 70000)):
            with self.assertRaises(self.setup_tool.SetupError):
                self.setup_tool.configure(address, port)
        self.assertFalse(self.control_file("control.json").exists())

    def test_interrupted_at_every_write_can_be_repeated(self):
        original = self.setup_tool.write_file
        for kill_at in range(1, 6):
            shutil.rmtree(self.tmp / "control", ignore_errors=True)
            shutil.rmtree(self.tmp / "ca", ignore_errors=True)
            calls = []

            def killed(*args):
                calls.append(1)
                if len(calls) == kill_at:
                    raise KeyboardInterrupt
                original(*args)

            self.setup_tool.write_file = killed
            with self.assertRaises(KeyboardInterrupt):
                self.configure()
            self.assertFalse(self.control_file("control.json").exists())
            self.setup_tool.write_file = original
            self.configure()
            self.assertTrue(self.setup_tool.certificate_valid("127.0.0.1", 0), kill_at)

    def test_renew_only_when_needed(self):
        self.configure()
        before = self.control_file("server.pem").read_bytes()
        self.assertEqual(self.setup_tool.renew(), "Certificate is still valid")
        self.assertEqual(self.control_file("server.pem").read_bytes(), before)
        self.setup_tool.RENEW_SECONDS = 31 * 24 * 3600
        self.assertEqual(self.setup_tool.renew(), "Certificate renewed")
        self.assertNotEqual(self.control_file("server.pem").read_bytes(), before)

    def test_renew_survives_leftovers_of_an_interrupted_run(self):
        # maintainer draft: *.next or *.previous files blocked every later renewal
        self.configure()
        self.setup_tool.CERT_DAYS, self.setup_tool.RENEW_SECONDS = 30, 31 * 24 * 3600
        original = self.setup_tool.os.replace
        with mock.patch.object(self.setup_tool.os, "replace", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.setup_tool.renew()
        self.assertIs(self.setup_tool.os.replace, original)
        for name in ("cert.pem.next", "key.pem.previous"):
            self.control_file(name).write_text("stale")
        self.assertEqual(self.setup_tool.renew(), "Certificate renewed")
        self.assertTrue(self.setup_tool.certificate_valid("127.0.0.1", 29 * 24 * 3600))

    @unittest.skipUnless(os.geteuid() == 0, "needs root")
    def test_command_line(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            self.assertEqual(self.setup_tool.main(["renew"]), 1)  # not configured
            self.assertEqual(self.setup_tool.main(
                ["configure", "--address", "127.0.0.1", "--port", str(self.port)]), 0)
            self.assertEqual(self.setup_tool.main(["renew"]), 0)
            output.truncate(0)
            self.assertEqual(self.setup_tool.main(["pair"]), 0)
        self.assertIn("pes-sidecar://127.0.0.1:", output.getvalue())

    def test_missing_ca_is_not_silently_replaced(self):
        self.configure()
        (self.tmp / "ca" / "ca-bundle.pem").unlink()
        with self.assertRaisesRegex(self.setup_tool.SetupError, "missing"):
            self.configure()

    def test_draft_installation_keeps_its_ca(self):
        self.configure()
        bundle = self.tmp / "ca" / "ca-bundle.pem"
        key, cert = bundle.read_bytes().split(b"-----BEGIN CERTIFICATE-----")
        (self.tmp / "ca" / "ca.key").write_bytes(key)
        (self.tmp / "ca" / "ca.pem").write_bytes(b"-----BEGIN CERTIFICATE-----" + cert)
        bundle.unlink()
        self.control_file("server.pem").unlink()
        before = self.control_file("ca.pem").read_bytes()
        self.configure()
        self.assertEqual(self.control_file("ca.pem").read_bytes(), before)
        self.assertTrue(self.setup_tool.certificate_valid("127.0.0.1", 0))

    def test_pair_needs_configuration_and_running_service(self):
        with self.assertRaisesRegex(self.setup_tool.SetupError, "not set up"):
            self.setup_tool.pair()
        self.configure()
        (self.tmp / "run").rmdir()
        with self.assertRaisesRegex(self.setup_tool.SetupError, "not running"):
            self.setup_tool.pair()

    def test_pair_does_not_follow_a_planted_link(self):
        self.configure()
        victim = self.tmp / "victim"
        victim.write_text("untouched")
        (self.tmp / "run" / "pair.json").symlink_to(victim)
        self.setup_tool.pair()
        self.assertEqual(victim.read_text(), "untouched")
        self.assertFalse((self.tmp / "run" / "pair.json").is_symlink())


class ServerTest(ControlTestCase):
    def setUp(self):
        super().setUp()
        self.configure()
        c = self.control = load("pve-sensors-control")
        c.CONFIG_PATH = str(self.control_file("control.json"))
        c.SECRET_PATH = str(self.control_file("auth.key"))
        c.SERVER_PEM_PATH = str(self.control_file("server.pem"))
        c.CA_CERT_PATH = str(self.control_file("ca.pem"))
        c.PAIR_PATH = str(self.tmp / "run" / "pair.json")
        c.REQUEST_PATH = str(self.tmp / "run" / "request")
        c.STATUS_PATH = str(self.tmp / "status.json")
        c.MONITOR_CONFIG_PATH = str(self.tmp / "sidecar.conf")
        Path(c.MONITOR_CONFIG_PATH).write_text('ALLOWED_IPS="127.0.0.1, 2001:db8::5"\n')
        self.secret = self.control_file("auth.key").read_bytes()
        self.server = c.make_server("127.0.0.1")
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def call(self, method, path, body=None, headers=None):
        # Strict verification is the default since Python 3.13 (Home Assistant).
        context = ssl.create_default_context(cafile=str(self.control_file("ca.pem")))
        context.verify_flags |= ssl.VERIFY_X509_STRICT
        connection = http.client.HTTPSConnection("127.0.0.1", self.port, timeout=5, context=context)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    def signed(self, method, path, nonce=None, timestamp=None, secret=None, signed_path=None):
        nonce = nonce or self.call("GET", "/challenge")[1]["nonce"]
        timestamp = str(timestamp or int(time.time()))
        message = f"{method}\n{signed_path or path}\n{nonce}\n{timestamp}".encode()
        digest = hmac.new(secret or self.secret, message, hashlib.sha256).hexdigest()
        return self.call(method, path, headers={
            "X-PES-Nonce": nonce, "X-PES-Timestamp": timestamp, "X-PES-Auth": digest,
            **({"Content-Length": "0"} if method == "POST" else {})})

    def requested(self):
        return os.path.exists(self.control.REQUEST_PATH)

    def test_info_and_trust(self):
        config = json.loads(self.control_file("control.json").read_text())
        self.assertEqual(self.call("GET", "/info"), (200, {
            "id": config["id"], "protocol": 1, "node": os.uname().nodename.split(".")[0]}))
        self.assertEqual(self.call("GET", "/trust")[1]["ca_pem"],
                         self.control_file("ca.pem").read_text())

    def test_update_request(self):
        status, first = self.signed("POST", "/update")
        self.assertEqual((status, first["state"]), (202, "accepted"))
        self.assertEqual(Path(self.control.REQUEST_PATH).read_bytes(), b"")
        number = str(os.stat(self.control.REQUEST_PATH).st_mtime_ns)
        self.assertEqual(first["request"], number)
        self.assertEqual(self.signed("POST", "/update"), (202, {"state": "queued", "request": number}))
        os.unlink(self.control.REQUEST_PATH)  # the updater runs it
        time.sleep(0.02)
        second = self.signed("POST", "/update")[1]
        self.assertEqual(second["state"], "accepted")
        self.assertGreater(int(second["request"]), int(number))

    def test_waiting_request_survives_the_restart_by_an_update(self):
        unit = (Path(__file__).resolve().parent / "pve-sensors-control.service").read_text()
        self.assertIn("\nRuntimeDirectoryPreserve=restart\n", unit)

    def test_request_taken_by_the_updater_meanwhile_is_created_again(self):
        Path(self.control.REQUEST_PATH).touch()
        real = os.stat

        def taken(path, *args, **kwargs):
            if path == self.control.REQUEST_PATH and os.path.lexists(path):
                os.unlink(path)
            return real(path, *args, **kwargs)

        with mock.patch.object(self.control.os, "stat", taken):
            state, number = self.control.request_update()
        self.assertEqual(state, "accepted")
        self.assertEqual(number, str(os.stat(self.control.REQUEST_PATH).st_mtime_ns))

    def test_update_needs_a_valid_signature(self):
        self.assertEqual(self.call("POST", "/update", headers={"Content-Length": "0"})[0], 401)
        for changes in ({"secret": b"x" * 32}, {"nonce": "never-issued-nonce-1234"},
                        {"timestamp": int(time.time()) - 31}, {"timestamp": int(time.time()) + 40},
                        {"signed_path": "/status"}):
            self.assertEqual(self.signed("POST", "/update", **changes)[0], 401, changes)
        self.assertFalse(self.requested())

    def test_recorded_request_cannot_be_replayed(self):
        nonce = self.call("GET", "/challenge")[1]["nonce"]
        now = int(time.time())
        self.assertEqual(self.signed("POST", "/update", nonce=nonce, timestamp=now)[0], 202)
        os.unlink(self.control.REQUEST_PATH)
        self.assertEqual(self.signed("POST", "/update", nonce=nonce, timestamp=now)[0], 401)
        self.assertFalse(self.requested())

    def test_expired_nonce_rejected(self):
        nonce = self.call("GET", "/challenge")[1]["nonce"]
        self.server.state.nonces[nonce] = time.monotonic() - 1
        self.assertEqual(self.signed("GET", "/status", nonce=nonce)[0], 401)

    def test_update_accepts_no_parameters(self):
        self.assertEqual(self.call("POST", "/update", body=b'{"version": "1.0.0"}')[0], 400)
        self.assertEqual(self.call("POST", "/update", headers={"Content-Length": "300"})[0], 400)
        self.assertFalse(self.requested())

    def test_status(self):
        self.assertEqual(self.call("GET", "/status")[0], 401)
        self.assertEqual(self.signed("GET", "/status"), (200, {"state": "unknown"}))
        Path(self.control.STATUS_PATH).write_text('{"state": "installed", "version": "1.3.0"}')
        self.assertEqual(self.signed("GET", "/status")[1]["version"], "1.3.0")
        for broken in ("[]", "not json", "x" * 5000):
            Path(self.control.STATUS_PATH).write_text(broken)
            self.assertEqual(self.signed("GET", "/status"), (200, {"state": "unknown"}))

    def enrollment(self):
        parts = urlsplit(self.setup_tool.pair())
        query = parse_qs(parts.query)
        return parts, query["fp"][0], query["code"][0]

    def test_pairing_works_once(self):
        parts, fingerprint, code = self.enrollment()
        self.assertEqual((parts.scheme, parts.hostname, parts.port),
                         ("pes-sidecar", "127.0.0.1", self.port))
        served = ssl.PEM_cert_to_DER_cert(ssl.get_server_certificate(("127.0.0.1", self.port)))
        self.assertEqual(hashlib.sha256(served).hexdigest(), fingerprint)
        self.assertEqual(self.call("POST", "/pair", body=b'{"code": "wrong"}')[0], 401)
        status, payload = self.call("POST", "/pair", body=json.dumps({"code": code}))
        self.assertEqual((status, payload["id"]), (200, parts.path[1:]))
        import base64
        self.assertEqual(base64.urlsafe_b64decode(payload["secret"] + "="), self.secret)
        self.assertEqual(self.call("POST", "/pair", body=json.dumps({"code": code}))[0], 401)

    def test_expired_or_broken_pairing_rejected(self):
        _, _, code = self.enrollment()
        path = Path(self.control.PAIR_PATH)
        pairing = json.loads(path.read_text())
        for content in (json.dumps({**pairing, "expires": time.time() - 1}), "[]", "{}", "x",
                        json.dumps({**pairing, "expires": "soon"})):
            path.write_text(content)
            self.assertEqual(self.call("POST", "/pair", body=json.dumps({"code": code}))[0], 401)
        for body in (b"[]", b"{}", b'{"code": "a", "x": 1}', b"\xff"):
            self.assertEqual(self.call("POST", "/pair", body=body)[0], 400)

    def test_code_that_cannot_be_deleted_is_not_accepted(self):
        _, _, code = self.enrollment()
        with mock.patch.object(self.control.os, "unlink", side_effect=PermissionError):
            self.assertIsNone(self.server.state.pair(code))

    def test_other_addresses(self):
        self.assertFalse(self.server.state.allowed("192.0.2.1"))
        self.assertTrue(self.server.state.allowed("2001:db8::5"))
        self.assertFalse(self.server.verify_request(None, ("192.0.2.1", 1)))
        # loopback without being allowed: handshake, but nothing else
        self.server.state.allowed_ips = frozenset()
        for method, path in (("GET", "/info"), ("GET", "/challenge"), ("POST", "/pair")):
            self.assertEqual(self.call(method, path)[0], 403)

    def test_rate_limit(self):
        self.control.REQUESTS_PER_MINUTE = 3
        self.assertEqual([self.call("GET", "/info")[0] for _ in range(4)], [200, 200, 200, 429])

    def test_unknown_paths(self):
        self.assertEqual(self.call("GET", "/info?x=1")[0], 404)
        self.assertEqual(self.call("POST", "/x", headers={"Content-Length": "0"})[0], 404)

    def test_stalled_handshake_does_not_block_others(self):
        # maintainer draft: the handshake ran in the accept loop
        with socket.create_connection(("127.0.0.1", self.port)):
            time.sleep(0.2)
            self.assertEqual(self.call("GET", "/info")[0], 200)

    def test_connections_are_limited(self):
        stalled = [socket.create_connection(("127.0.0.1", self.port))
                   for _ in range(self.control.MAX_CONNECTIONS)]
        time.sleep(0.3)
        with self.assertRaises(OSError):
            self.call("GET", "/info")
        for connection in stalled:
            connection.close()
        time.sleep(0.3)
        self.assertEqual(self.call("GET", "/info")[0], 200)

    def test_renewed_certificate_is_used_without_restart(self):
        def served():
            return ssl.get_server_certificate(("127.0.0.1", self.port))

        before = served()
        self.setup_tool.RENEW_SECONDS = 31 * 24 * 3600
        self.setup_tool.renew()
        after = served()
        self.assertNotEqual(before, after)
        with contextlib.redirect_stdout(io.StringIO()):
            self.control_file("server.pem").write_text("damaged")
            self.assertEqual(served(), after)

    def test_updater_recognises_the_running_service(self):
        updater = load("pve-sensors-update")
        updater.CONTROL_CONFIG_PATH = self.control.CONFIG_PATH
        updater.CONTROL_CA_PATH = self.control.CA_CERT_PATH
        self.assertTrue(updater.control_answers())
        self.server.state.allowed_ips = frozenset()
        self.assertTrue(updater.control_answers())
        self.setup_tool.configure("192.0.2.7", self.port)  # certificate for another address
        config = json.loads(self.control_file("control.json").read_text())
        self.control_file("control.json").write_text(json.dumps({**config, "node_ip": "127.0.0.1"}))
        self.assertFalse(updater.control_answers())


class StartTest(unittest.TestCase):
    @unittest.skipUnless(os.geteuid() == 0, "needs root")
    def test_refuses_to_run_as_root(self):
        result = subprocess.run(["python3", str(SCRIPTS / "pve-sensors-control.py")],
                                capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must not run as root", result.stderr)


if __name__ == "__main__":
    unittest.main()
