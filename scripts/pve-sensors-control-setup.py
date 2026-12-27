#!/usr/bin/env python3
"""Local administration of pve-sensors-control. Never reachable over the network.

Installed as /usr/local/sbin/pve-sensors-control-setup. Run as root:

  configure --address IPV4 --port PORT
           Create identity, secret and certificate, or adapt the certificate to a
           new address. Identity and secret are kept, so pairing stays valid.
  pair     Print a one-time enrollment string for Home Assistant (10 minutes).
  rotate   Replace the shared secret. Home Assistant must be paired again.
  renew    Renew the certificate if it expires soon (daily, by a timer).

Every step can be interrupted and repeated: files are replaced atomically, and
private key and certificate share one file.
"""

import argparse
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import pwd
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
import uuid

ACCOUNT = "pve-sensors-control"
SERVICE = "pve-sensors-control.service"
CONTROL_DIR = "/etc/proxmox-sensors-control"
CA_DIR = "/etc/proxmox-sensors-control-ca"
RUNTIME_DIR = "/run/pve-sensors-update"

CONFIG_NAME = "control.json"
SECRET_NAME = "auth.key"
SERVER_NAME = "server.pem"
CA_CERT_NAME = "ca.pem"
CA_BUNDLE_NAME = "ca-bundle.pem"

CA_DAYS = 3650
CERT_DAYS = 30
RENEW_SECONDS = 10 * 24 * 3600
PAIR_SECONDS = 600
SECRET_BYTES = 32
OPENSSL_TIMEOUT_SECONDS = 60


class SetupError(Exception):
    pass


def control_path(name):
    return os.path.join(CONTROL_DIR, name)


def ca_bundle_path():
    return os.path.join(CA_DIR, CA_BUNDLE_NAME)


def account():
    """(uid, gid) of the unprivileged service user."""
    try:
        entry = pwd.getpwnam(ACCOUNT)
    except KeyError as err:
        raise SetupError(f"User {ACCOUNT} does not exist, run the Sidecar installer") from err
    return entry.pw_uid, entry.pw_gid


def openssl(*args, check=True):
    try:
        result = subprocess.run(["openssl", *args], check=False, capture_output=True, text=True,
                                timeout=OPENSSL_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as err:
        raise SetupError(f"openssl {args[0]} failed: {err}") from err
    if check and result.returncode != 0:
        raise SetupError(f"openssl {args[0]} failed: {result.stderr.strip()[:300]}")
    return result.returncode == 0


def write_file(path, data, mode, gid):
    """Replace PATH atomically, owned by root and readable by the group GID."""
    directory = os.path.dirname(path)
    descriptor, temporary = tempfile.mkstemp(prefix=".setup-", dir=directory)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fchown(handle.fileno(), os.geteuid(), gid)
            os.fchmod(handle.fileno(), mode)
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)
        raise


def read_file(path):
    with open(path, "rb") as handle:
        return handle.read()


def make_directory(path, mode, gid):
    os.makedirs(path, mode=0o700, exist_ok=True)
    if os.path.islink(path) or os.stat(path).st_uid != os.geteuid():
        raise SetupError(f"{path} must be a directory owned by root")
    # The service only reads its files, it cannot replace its own credentials.
    os.chown(path, os.geteuid(), gid)
    os.chmod(path, mode)
    for name in os.listdir(path):
        if name.startswith(".setup-") and not os.path.isdir(os.path.join(path, name)):
            os.unlink(os.path.join(path, name))


@contextlib.contextmanager
def locked():
    """The renewal timer and an administrator must not interleave."""
    make_directory(CA_DIR, 0o700, os.getegid())
    descriptor = os.open(os.path.join(CA_DIR, "lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


# --- certificates ---------------------------------------------------------------


def certificate_part(pem):
    begin, end = b"-----BEGIN CERTIFICATE-----", b"-----END CERTIFICATE-----"
    start, stop = pem.find(begin), pem.find(end)
    if start < 0 or stop < 0:
        raise SetupError("No certificate found")
    return pem[start:stop + len(end)] + b"\n"


def ensure_ca(gid):
    """The local CA that Home Assistant pins. Created once, key and certificate
    in one root-only file."""
    draft_files = [os.path.join(CA_DIR, name) for name in ("ca.key", "ca.pem")]
    if not os.path.exists(ca_bundle_path()) and all(map(os.path.exists, draft_files)):
        # Test installations of the first draft kept them apart. Keep the pairing.
        write_file(ca_bundle_path(), b"".join(map(read_file, draft_files)), 0o600, os.getegid())
    if not os.path.exists(ca_bundle_path()):
        if os.path.exists(control_path(CA_CERT_NAME)):
            raise SetupError(f"{ca_bundle_path()} is missing. Restore it, or delete {CONTROL_DIR} "
                             "and pair Home Assistant again")
        with tempfile.TemporaryDirectory(dir=CA_DIR) as work:
            key, cert = os.path.join(work, "key"), os.path.join(work, "cert")
            openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-sha256", "-days", str(CA_DAYS), "-subj", "/CN=PES Sidecar Local CA",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                    "-keyout", key, "-out", cert)
            write_file(ca_bundle_path(), read_file(key) + read_file(cert), 0o600, os.getegid())
    public = certificate_part(read_file(ca_bundle_path()))
    if not os.path.exists(control_path(CA_CERT_NAME)):
        write_file(control_path(CA_CERT_NAME), public, 0o640, gid)
    elif read_file(control_path(CA_CERT_NAME)) != public:
        raise SetupError(f"{control_path(CA_CERT_NAME)} does not belong to the local CA")


def certificate_valid(address, seconds):
    """The installed certificate fits the CA and ADDRESS for another SECONDS."""
    path = control_path(SERVER_NAME)
    return (
        os.path.exists(path)
        and openssl("x509", "-checkend", str(seconds), "-noout", "-in", path, check=False)
        and openssl("verify", "-x509_strict", "-CAfile", control_path(CA_CERT_NAME),
                    "-verify_ip", address, path, check=False)
    )


def issue_certificate(address, gid):
    with tempfile.TemporaryDirectory(dir=CA_DIR) as work:
        key, request, cert, extensions = (
            os.path.join(work, name) for name in ("key", "request", "cert", "extensions"))
        with open(extensions, "w", encoding="ascii") as handle:
            # Key identifiers are required by Python's strict verification (3.13+).
            handle.write("basicConstraints=critical,CA:FALSE\n"
                         "keyUsage=critical,digitalSignature\n"
                         "extendedKeyUsage=serverAuth\n"
                         "subjectKeyIdentifier=hash\n"
                         "authorityKeyIdentifier=keyid:always\n"
                         f"subjectAltName=IP:{address}\n")
        openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-sha256", "-subj", "/CN=PES Sidecar Control",
                "-keyout", key, "-out", request)
        openssl("x509", "-req", "-in", request, "-CA", ca_bundle_path(), "-CAkey", ca_bundle_path(),
                "-set_serial", str(secrets.randbits(127) + 1), "-sha256", "-days", str(CERT_DAYS),
                "-extfile", extensions, "-out", cert)
        openssl("verify", "-x509_strict", "-CAfile", control_path(CA_CERT_NAME),
                "-verify_ip", address, cert)
        # The running service notices the new file and uses it without a restart.
        write_file(control_path(SERVER_NAME), read_file(key) + read_file(cert), 0o640, gid)


# --- commands ---------------------------------------------------------------------


def load_config():
    try:
        config = json.loads(read_file(control_path(CONFIG_NAME)))
        return {"id": str(uuid.UUID(config["id"])), "port": int(config["port"]),
                "node_ip": str(ipaddress.IPv4Address(config["node_ip"]))}
    except FileNotFoundError as err:
        raise SetupError("Updates from Home Assistant are not set up, run the Sidecar installer") from err
    except (KeyError, TypeError, ValueError) as err:
        raise SetupError(f"Invalid {control_path(CONFIG_NAME)}: {err}") from err


def configure(address, port):
    try:
        address = str(ipaddress.IPv4Address(address))
    except ValueError as err:
        raise SetupError(f"Not an IPv4 address: {address}") from err
    if not 1024 <= port <= 65535 or port == 9000:
        raise SetupError("The port must be between 1024 and 65535 and not 9000")
    _, gid = account()
    make_directory(CONTROL_DIR, 0o750, gid)
    identity = load_config()["id"] if os.path.exists(control_path(CONFIG_NAME)) else str(uuid.uuid4())
    ensure_ca(gid)
    if not os.path.exists(control_path(SECRET_NAME)):
        write_file(control_path(SECRET_NAME), secrets.token_bytes(SECRET_BYTES), 0o640, gid)
    if not certificate_valid(address, RENEW_SECONDS):
        issue_certificate(address, gid)
    # Last: an interrupted first setup is simply not configured yet.
    config = {"id": identity, "node_ip": address, "port": port}
    write_file(control_path(CONFIG_NAME), (json.dumps(config) + "\n").encode(), 0o640, gid)


def renew():
    config = load_config()
    _, gid = account()
    if certificate_valid(config["node_ip"], RENEW_SECONDS):
        return "Certificate is still valid"
    ensure_ca(gid)
    issue_certificate(config["node_ip"], gid)
    return "Certificate renewed"


def rotate():
    load_config()
    _, gid = account()
    write_file(control_path(SECRET_NAME), secrets.token_bytes(SECRET_BYTES), 0o640, gid)
    result = subprocess.run(["systemctl", "restart", SERVICE], check=False, timeout=150)
    if result.returncode != 0:
        raise SetupError(f"{SERVICE} did not restart, check it with systemctl status")


def pair():
    """Create a one-time code. The running service deletes it when it is used."""
    renew()
    config = load_config()
    uid, gid = account()
    if not os.path.isdir(RUNTIME_DIR):
        raise SetupError(f"{SERVICE} is not running")
    code = secrets.token_urlsafe(24)
    payload = {"sha256": hashlib.sha256(code.encode()).hexdigest(),
               "expires": int(time.time()) + PAIR_SECONDS}
    path = os.path.join(RUNTIME_DIR, "pair.json")
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)
    # The directory belongs to the service: never follow a link placed there.
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        os.fchown(handle.fileno(), uid, gid)
        handle.write(json.dumps(payload).encode())
    pem = certificate_part(read_file(control_path(SERVER_NAME))).decode("ascii")
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    return (f"pes-sidecar://{config['node_ip']}:{config['port']}/{config['id']}"
            f"?fp={fingerprint}&code={code}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Set up Sidecar updates from Home Assistant")
    commands = parser.add_subparsers(dest="command", required=True)
    configure_parser = commands.add_parser("configure", help="create or adapt the configuration")
    configure_parser.add_argument("--address", required=True, help="IPv4 address of this node")
    configure_parser.add_argument("--port", required=True, type=int)
    commands.add_parser("pair", help="print a one-time enrollment string")
    commands.add_parser("rotate", help="replace the shared secret")
    commands.add_parser("renew", help="renew the certificate if it expires soon")
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print("pve-sensors-control-setup must be run as root", file=sys.stderr)
        return 1
    os.umask(0o077)
    try:
        with locked():
            if args.command == "configure":
                configure(args.address, args.port)
            elif args.command == "renew":
                print(renew())
            else:
                if args.command == "rotate":
                    rotate()
                print(pair())
    except (SetupError, OSError, subprocess.SubprocessError) as err:
        print(f"Error: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
