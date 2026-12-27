#!/usr/bin/env python3
"""Optional HTTPS service through which Home Assistant requests Sidecar updates.

Installed as /usr/local/sbin/pve-sensors-control, disabled by default. Runs as
an unprivileged user and cannot install anything itself: an authenticated
request only creates an empty file. pve-sensors-update.path then starts the
updater, which decides on its own what to install.

  GET  /info       identity of this Sidecar and name of its node
  GET  /trust      certificate of the local CA (used once, while pairing)
  POST /pair       exchange a one-time code for the shared secret
  GET  /challenge  one-time nonce for the next authenticated request
  GET  /status     result of the last update run (authenticated)
  POST /update     request an update (authenticated)

Every request must come from an address in ALLOWED_IPS of sidecar.conf.
Authenticated requests carry an HMAC over method, path, nonce and time, so a
recorded request cannot be replayed.

Listens on IPv4 only for now.
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import ssl
import threading
import time
import uuid
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MONITOR_CONFIG_PATH = "/etc/proxmox-sensors/sidecar.conf"
CONTROL_DIR = "/etc/proxmox-sensors-control"
CONFIG_PATH = os.path.join(CONTROL_DIR, "control.json")
SECRET_PATH = os.path.join(CONTROL_DIR, "auth.key")
# Private key and certificate in one file, so renewal replaces both at once.
SERVER_PEM_PATH = os.path.join(CONTROL_DIR, "server.pem")
CA_CERT_PATH = os.path.join(CONTROL_DIR, "ca.pem")
RUNTIME_DIR = "/run/pve-sensors-update"
PAIR_PATH = os.path.join(RUNTIME_DIR, "pair.json")
REQUEST_PATH = os.path.join(RUNTIME_DIR, "request")
STATUS_PATH = "/run/pve-sensors-update-status.json"

PROTOCOL = 1
SECRET_BYTES = 32
NONCE_SECONDS = 30
MAX_NONCES = 128
MAX_BODY_BYTES = 256
MAX_FILE_BYTES = 4096
# Home Assistant polls /challenge and /status while an update runs.
REQUESTS_PER_MINUTE = 120
MAX_CONNECTIONS = 16
SOCKET_TIMEOUT_SECONDS = 10


def allowed_ips(path=MONITOR_CONFIG_PATH):
    """ALLOWED_IPS of sidecar.conf: one allowlist for monitoring and updates."""
    value = ""
    with open(path, "r", encoding="utf-8") as config_file:
        for raw_line in config_file:
            line = raw_line.strip()
            if line and not line.startswith("#") and "=" in line:
                name, raw_value = line.split("=", 1)
                if name.strip() == "ALLOWED_IPS":
                    value = raw_value.strip().strip("\"'")
    return frozenset(ipaddress.ip_address(item.strip()) for item in value.split(",") if item.strip())


def read_small_file(path):
    with open(path, "rb") as handle:
        data = handle.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"{path} is too large")
    return data


class ControlState:
    def __init__(self, identity, allowed, secret):
        self.identity = str(uuid.UUID(identity))
        self.allowed_ips = allowed
        if len(secret) != SECRET_BYTES:
            raise ValueError("Invalid shared secret")
        self.secret = secret
        self.lock = threading.Lock()
        self.nonces = {}
        self.requests = {}

    def allowed(self, address):
        try:
            return ipaddress.ip_address(address) in self.allowed_ips
        except ValueError:
            return False

    def rate_allowed(self, address):
        """Only called for allowed addresses, so the table stays small."""
        now = time.monotonic()
        with self.lock:
            recent = self.requests.setdefault(address, deque())
            while recent and recent[0] <= now - 60:
                recent.popleft()
            if len(recent) >= REQUESTS_PER_MINUTE:
                return False
            recent.append(now)
            return True

    def challenge(self):
        """A new one-time nonce, or None if too many are pending."""
        now = time.monotonic()
        with self.lock:
            self.nonces = {n: expiry for n, expiry in self.nonces.items() if expiry > now}
            if len(self.nonces) >= MAX_NONCES:
                return None
            nonce = secrets.token_urlsafe(24)
            self.nonces[nonce] = now + NONCE_SECONDS
        return nonce

    def authenticate(self, method, path, nonce, timestamp, digest):
        if not all(isinstance(value, str) and value.isascii() for value in (nonce, timestamp, digest)):
            return False
        if len(nonce) > 64 or len(timestamp) > 20 or not timestamp.isdigit():
            return False
        # Used up by the first attempt, successful or not.
        with self.lock:
            expiry = self.nonces.pop(nonce, None)
        if expiry is None or expiry <= time.monotonic():
            return False
        if abs(int(timestamp) - int(time.time())) > NONCE_SECONDS:
            return False
        message = f"{method}\n{path}\n{nonce}\n{timestamp}".encode("ascii")
        expected = hmac.new(self.secret, message, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, digest)

    def pair(self, code):
        """Return the shared secret once for the code made by pve-sensors-control-setup."""
        if not isinstance(code, str) or len(code) > 128:
            return None
        digest = hashlib.sha256(code.encode("utf-8", "replace")).hexdigest()
        with self.lock:
            try:
                pairing = json.loads(read_small_file(PAIR_PATH))
                expires, expected = pairing["expires"], pairing["sha256"]
                if expires <= time.time() or not hmac.compare_digest(digest, expected):
                    return None
                os.unlink(PAIR_PATH)
            except (OSError, ValueError, KeyError, TypeError):
                return None
        return base64.urlsafe_b64encode(self.secret).decode("ascii").rstrip("=")


def request_update():
    """Create the request file, or join the request that is still waiting.

    Its time identifies the request. The updater publishes it with the result.
    """
    while True:
        try:
            descriptor = os.open(REQUEST_PATH, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            try:
                return "queued", str(os.stat(REQUEST_PATH).st_mtime_ns)
            except FileNotFoundError:
                continue  # the updater just took it
        try:
            return "accepted", str(os.fstat(descriptor).st_mtime_ns)
        finally:
            os.close(descriptor)


class TlsContext:
    """TLS settings that pick up a renewed certificate without a restart."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.version = None
        self.context = None
        self.current()

    def current(self):
        with self.lock:
            try:
                info = os.stat(self.path)
                version = (info.st_ino, info.st_mtime_ns)
                if version != self.version:
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    context.minimum_version = ssl.TLSVersion.TLSv1_2
                    context.load_cert_chain(self.path)
                    self.context, self.version = context, version
            except OSError as err:  # includes ssl.SSLError
                if self.context is None:
                    raise
                print(f"Keeping the previous certificate: {err}", flush=True)
            return self.context


class ControlServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, state, tls):
        self.state = state
        self.tls = tls
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(address, Handler)

    def verify_request(self, request, client_address):
        # Other addresses do not even reach the TLS handshake. Loopback does,
        # for the updater's check that this service works, but is answered 403.
        address = client_address[0]
        return self.state.allowed(address) or ipaddress.ip_address(address).is_loopback

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def finish_request(self, request, client_address):
        # The handshake runs in the worker thread: a client that never finishes
        # it must not block the others.
        request.settimeout(SOCKET_TIMEOUT_SECONDS)
        with self.tls.current().wrap_socket(request, server_side=True) as connection:
            self.RequestHandlerClass(connection, client_address, self)

    def handle_error(self, request, client_address):
        pass  # aborted handshakes and connections are not worth a traceback


class Handler(BaseHTTPRequestHandler):
    server_version = "pve-sensors-control"
    sys_version = ""

    def _send(self, status, payload):
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _admitted(self):
        address = self.client_address[0]
        if not self.server.state.allowed(address):
            self._send(403, {"error": "forbidden"})
            return False
        if not self.server.state.rate_allowed(address):
            self._send(429, {"error": "rate_limited"})
            return False
        return True

    def _authenticated(self):
        if self.server.state.authenticate(
            self.command, self.path, self.headers.get("X-PES-Nonce"),
            self.headers.get("X-PES-Timestamp"), self.headers.get("X-PES-Auth"),
        ):
            return True
        self._send(401, {"error": "unauthorized"})
        return False

    def do_GET(self):
        if not self._admitted():
            return
        if self.path == "/info":
            # Proxmox VE uses the short host name as node name. Home Assistant
            # compares it, so a code is not used for another node by mistake.
            self._send(200, {"id": self.server.state.identity, "protocol": PROTOCOL,
                             "node": os.uname().nodename.split(".")[0]})
        elif self.path == "/trust":
            try:
                self._send(200, {"ca_pem": read_small_file(CA_CERT_PATH).decode("ascii")})
            except (OSError, ValueError):
                self._send(503, {"error": "trust_unavailable"})
        elif self.path == "/challenge":
            nonce = self.server.state.challenge()
            if nonce is None:
                self._send(429, {"error": "rate_limited"})
                return
            self._send(200, {"nonce": nonce, "expires_in": NONCE_SECONDS,
                             "server_time": int(time.time())})
        elif self.path == "/status":
            if not self._authenticated():
                return
            try:
                status = json.loads(read_small_file(STATUS_PATH))
            except (OSError, ValueError):
                status = None
            self._send(200, status if isinstance(status, dict) else {"state": "unknown"})
        else:
            self._send(404, {"error": "not_found"})

    def do_POST(self):
        if not self._admitted():
            return
        length = self.headers.get("Content-Length") or ""
        if not (length.isascii() and length.isdigit() and int(length) <= MAX_BODY_BYTES):
            self._send(400, {"error": "invalid_body"})
            return
        body = self.rfile.read(int(length))
        if self.path == "/pair":
            try:
                payload = json.loads(body)
            except ValueError:
                payload = None
            if not isinstance(payload, dict) or set(payload) != {"code"}:
                self._send(400, {"error": "invalid_body"})
                return
            secret = self.server.state.pair(payload["code"])
            if secret is None:
                self._send(401, {"error": "unauthorized"})
                return
            self._send(200, {"id": self.server.state.identity, "secret": secret})
        elif self.path == "/update":
            # Takes no parameters: the updater alone decides what to install.
            if body:
                self._send(400, {"error": "invalid_body"})
                return
            if not self._authenticated():
                return
            try:
                state, number = request_update()
            except OSError:
                self._send(503, {"error": "request_failed"})
                return
            self._send(202, {"state": state, "request": number})
        else:
            self._send(404, {"error": "not_found"})

    def log_message(self, *_args):
        pass


def make_server(host="0.0.0.0"):
    config = json.loads(read_small_file(CONFIG_PATH))
    port = config["port"]
    if type(port) is not int or not 1024 <= port <= 65535 or port == 9000:
        raise ValueError("Invalid control port")
    state = ControlState(config["id"], allowed_ips(MONITOR_CONFIG_PATH), read_small_file(SECRET_PATH))
    return ControlServer((host, port), state, TlsContext(SERVER_PEM_PATH))


def main():
    if os.geteuid() == 0:
        raise SystemExit("pve-sensors-control must not run as root")
    make_server().serve_forever()


if __name__ == "__main__":
    main()
