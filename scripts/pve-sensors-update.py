#!/usr/bin/env python3
"""Verified updater for the Proxmox Extended Sensors Hardware Sidecar.

Installed as /usr/local/sbin/pve-sensors-update and run by
pve-sensors-update.service: daily through pve-sensors-update.timer if
AUTO_UPDATE is enabled, and through pve-sensors-update.path if Home Assistant
requested an update. pve-sensors-update-recover.service runs it at boot if an
update was interrupted.

Only installs the stable release described by the official manifest. The manifest
must carry a valid Ed25519 signature of the release key installed on this node;
files are downloaded from the signed commit and verified by SHA-256.
Never downgrades. A release is installed as a whole: if the restarted service
does not stay up and report the expected version on GET /health?compat=1
(loopback only), every file is rolled back.

A journal with the old and new checksum of every changed file is written first.
After an interruption (reboot, kill) the next run finishes the update or undoes
all of it. This program is itself part of the release. It is replaced last,
after the new release was verified, and it must stay a single file: that makes
its replacement atomic, so a complete updater exists at any time.
"""

import argparse
import ast
import fcntl
import glob
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

CONFIG_PATH = "/etc/proxmox-sensors/sidecar.conf"
# Trust anchor for release manifests, installed by install-sidecar.sh.
PUBLIC_KEY_PATH = "/etc/proxmox-sensors/update-public.pem"
SIDECAR_PATH = "/usr/local/bin/pve-sensors-api.py"
SBIN_DIR = "/usr/local/sbin"
UNIT_DIR = "/etc/systemd/system"
STATE_DIR = "/var/lib/pve-sensors-update"
# Previous version of every file changed by the last update. If the installer repairs
# an update that could not be undone, its backups go to backup-2 and so on.
BACKUP_DIR = os.path.join(STATE_DIR, "backup")
# Journal of an update in progress.
PENDING_PATH = os.path.join(STATE_DIR, "pending")
# Releases (by package id) that failed verification; kept across runs and rollbacks.
REJECTED_PATH = os.path.join(STATE_DIR, "rejected")
# Consecutive runs that ended with a temporary error.
RETRIES_PATH = os.path.join(STATE_DIR, "retries")
SERVICE = "pve-sensors.service"
# Optional HTTPS service for updates requested by Home Assistant.
CONTROL_SERVICE = "pve-sensors-control.service"
CONTROL_CONFIG_PATH = "/etc/proxmox-sensors-control/control.json"
CONTROL_CA_PATH = "/etc/proxmox-sensors-control/ca.pem"
# Created by the control service for an authenticated request.
REQUEST_PATH = "/run/pve-sensors-update/request"
# Result of the last run, readable by the control service. Contains no secrets.
STATUS_PATH = "/run/pve-sensors-update-status.json"
# Shared with install-sidecar.sh so installer and updater never overlap.
LOCK_PATH = "/run/pve-sensors-update.lock"
TEMP_PREFIX = ".pve-sensors-tmp."

REPO_RAW_URL = "https://raw.githubusercontent.com/Javisen/proxmox_sensors/"
MANIFEST_URL = REPO_RAW_URL + "main/scripts/sidecar-update-manifest.json"
SIGNATURE_URL = MANIFEST_URL + ".sig"
MANIFEST_SCHEMA = 2
JOURNAL_VERSION = 1
API_FILE = "pve-sensors-api.py"
UPDATER_FILE = "pve-sensors-update.py"
REQUIRED_FILES = (API_FILE, UPDATER_FILE)
# Names a release may contain. pve-sensors.service is deliberately not among
# them: the monitoring unit belongs to the administrator.
PACKAGE_NAME_RE = re.compile(r"pve-sensors(?:-[a-z0-9]+)+\.(?:py|service|timer|path)")
BACKUP_NAME_RE = re.compile(r"backup(?:-[0-9]+)?")
REVISION_RE = re.compile(r"[0-9a-f]{40}")
VERSION_RE = re.compile(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
LOOPBACK_HEALTH_PATH = "/health?compat=1"

HEALTH_URL = "http://127.0.0.1:9000" + LOOPBACK_HEALTH_PATH
START_TIMEOUT_SECONDS = 30
CONTROL_TIMEOUT_SECONDS = 10
# An update requested in Home Assistant and the recovery at boot wait for a
# running installer. The daily run simply tries again the next day.
LOCK_WAIT_SECONDS = 300
STABILITY_SECONDS = 15
MANIFEST_MAX_BYTES = 8192
HEALTH_MAX_BYTES = 4096
SIGNATURE_BYTES = 64
FILE_MAX_BYTES = 2 * 1024 * 1024
HTTP_TIMEOUT_SECONDS = 15
# After this many consecutive temporary failures (one per day with the timer),
# a persistent problem such as a missing proxy is reported as a failure.
RETRY_LIMIT = 7
SYSTEMCTL_TIMEOUT_SECONDS = 60
OPENSSL_TIMEOUT_SECONDS = 15
SELF_CHECK_TIMEOUT_SECONDS = 30
# Stopping a service can take up to its TimeoutStopSec (90 s by default).
RESTART_TIMEOUT_SECONDS = 150
# Rejected releases kept per node (oldest dropped first).
REJECTED_KEEP = 50

EXIT_OK = 0
EXIT_FAILED = 1  # nothing changed, or the update was rolled back
EXIT_ROLLBACK_FAILED = 2  # manual intervention required
EXIT_RETRY = 3  # temporary (source unreachable, lock busy), retried next run

# HTTP status codes that are worth retrying on the next run.
RETRY_HTTP_CODES = {408, 425, 429}


class UpdateError(Exception):
    pass


class SourceUnavailable(UpdateError):
    pass


class UnknownVersion(UpdateError):
    pass


# Number of the Home Assistant request behind this run or the update it resumes.
_requested = None


def log(message):
    try:
        print(message, flush=True)
    except OSError:
        # E.g. the terminal of the installer is gone, no reason to stop halfway. Python
        # writes the rest again at exit, and failing there would change the exit code.
        with open(os.devnull, "wb") as devnull:
            os.dup2(devnull.fileno(), 1)


# --- configuration ----------------------------------------------------------


def read_config_value(key):
    """Return the last value of KEY in sidecar.conf, parsed like the Sidecar does."""
    value = None
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as config_file:
            for raw_line in config_file:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                name, raw_value = line.split("=", 1)
                if name.strip() == key:
                    value = raw_value.strip().strip("\"'")
    except FileNotFoundError:
        return None
    return value


def auto_update_enabled():
    value = (read_config_value("AUTO_UPDATE") or "").lower()
    return value in ("1", "true", "yes", "on")


# --- Sidecar source inspection (never executed) -------------------------------


def _module_constant(tree, name):
    """Return (found, value) for a top-level NAME = <constant> or NAME: T = <constant>."""
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        if any(isinstance(t, ast.Name) and t.id == name for t in targets):
            return True, value.value if isinstance(value, ast.Constant) else None
    return False, None


def inspect_source(source):
    """Return (version, has_loopback_health) of a Sidecar source.

    version is None for a Legacy Sidecar without SIDECAR_VERSION. A present
    but unrecognised version raises UpdateError, so an unknown (e.g. dev)
    build is never treated as outdated and replaced.
    """
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError) as err:
        raise UpdateError(f"Sidecar source is not valid Python: {err}") from err
    found, version = _module_constant(tree, "SIDECAR_VERSION")
    if found and not (isinstance(version, str) and VERSION_RE.fullmatch(version)):
        raise UnknownVersion(f"Unrecognised SIDECAR_VERSION {version!r}")
    _, path = _module_constant(tree, "LOOPBACK_HEALTH_PATH")
    return (version if found else None), path == LOOPBACK_HEALTH_PATH


def read_file(path):
    with open(path, "rb") as source_file:
        return source_file.read()


def inspect_file(path):
    try:
        return inspect_source(read_file(path).decode("utf-8"))
    except UnicodeError as err:
        raise UpdateError(f"{path} is not valid UTF-8: {err}") from err


def parse_version(value):
    return tuple(int(part) for part in value.split("."))


# --- files ------------------------------------------------------------------


def atomic_write(path, data, mode, owner=None):
    """Write DATA to PATH via a synced temp file and rename, never in place.

    OWNER is an optional (uid, gid) applied before the rename.
    """
    directory = os.path.dirname(path)
    fd, tmp_path = tempfile.mkstemp(prefix=TEMP_PREFIX, dir=directory)
    try:
        with os.fdopen(fd, "wb") as tmp_file:
            tmp_file.write(data)
            tmp_file.flush()
            if owner is not None:
                os.fchown(tmp_file.fileno(), *owner)
            os.fchmod(tmp_file.fileno(), mode)
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise
    sync_directory(directory)


def sync_directory(directory):
    dir_fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def ensure_state_dir():
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)


def write_state(path, payload):
    ensure_state_dir()
    atomic_write(path, json.dumps(payload).encode(), 0o600)


def write_status(state, **details):
    """Publish the state for the control service. Never fails an update."""
    payload = {"state": state, "updated_at": time.time(), **details}
    if _requested:
        # Home Assistant must not take the result of another request for its own.
        payload["requested"] = _requested
    try:
        atomic_write(STATUS_PATH, json.dumps(payload).encode(), 0o644)
    except OSError as err:
        log(f"Cannot write {STATUS_PATH}: {err}")


def remove_stale_temp_files():
    """Remove temp files left by a killed run (called under the lock)."""
    for directory in (os.path.dirname(SIDECAR_PATH), SBIN_DIR, UNIT_DIR, STATE_DIR,
                      BACKUP_DIR, os.path.dirname(STATUS_PATH)):
        for path in glob.glob(os.path.join(glob.escape(directory), TEMP_PREFIX + "*")):
            try:
                os.unlink(path)
                log(f"Removed stale temp file {path}")
            except OSError:
                pass


def _remove(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def read_pending():
    try:
        with open(PENDING_PATH, "r", encoding="utf-8") as pending_file:
            pending = json.load(pending_file)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as err:
        raise UpdateError(_broken_marker(err)) from err
    if not isinstance(pending, dict) or pending.get("journal") != JOURNAL_VERSION \
            or not all(isinstance(pending.get(key), str) for key in ("target", "id")) \
            or not BACKUP_NAME_RE.fullmatch(str(pending.get("backup", "backup"))) \
            or not isinstance(pending.get("files"), list) \
            or not all(_valid_journal_file(entry) for entry in pending["files"]):
        raise UpdateError(_broken_marker("unexpected content"))
    return pending


def _valid_journal_file(entry):
    return (
        isinstance(entry, dict)
        and all(isinstance(entry.get(key), str) for key in ("name", "path", "new"))
        and (entry.get("old") is None or isinstance(entry["old"], str))
        and type(entry.get("mode")) is int
        and isinstance(entry.get("owner"), list) and len(entry["owner"]) == 2
    )


def _broken_marker(reason):
    return (f"Unreadable pending marker {PENDING_PATH} ({reason}). Check that "
            f"{SERVICE} runs, delete {PENDING_PATH} and run the Sidecar installer again")


def write_pending(pending):
    write_state(PENDING_PATH, pending)


def clear_pending():
    _remove(PENDING_PATH)


# Rejected releases: every package id that failed verification on this node.


def _read_rejected():
    try:
        with open(REJECTED_PATH, "r", encoding="utf-8") as state_file:
            data = json.load(state_file)
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as err:
        raise UpdateError(f"Unreadable {REJECTED_PATH} ({err}), run the installer again") from err
    entries = data.get("rejected") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise UpdateError(f"Invalid content in {REJECTED_PATH}, run the installer again")
    return [e for e in entries if isinstance(e, dict) and isinstance(e.get("id"), str)]


def mark_rejected(release_id, version, transaction=None):
    entries = [e for e in _read_rejected() if e["id"] != release_id]
    entries.append({"id": release_id, "version": version, "transaction": transaction})
    write_state(REJECTED_PATH, {"rejected": entries[-REJECTED_KEEP:]})


def unmark_rejected(release_id):
    entries = _read_rejected()
    remaining = [e for e in entries if e["id"] != release_id]
    if len(remaining) == len(entries):
        return
    if remaining:
        write_state(REJECTED_PATH, {"rejected": remaining})
    else:
        _remove(REJECTED_PATH)


def record_rejection(pending):
    """Remember outside the journal that this release failed. False if that failed."""
    try:
        mark_rejected(pending["id"], pending["target"], pending.get("transaction"))
        return True
    except (OSError, UpdateError) as err:
        log(f"Could not mark {pending['target']} as rejected: {err}")
        return False


def begin_verification(pending):
    """Note in the journal that the new release is about to be started.

    From here on a failed check is known even if nothing can be written any more:
    only a rollback puts old files back. Without this note, do not start it.
    """
    if not pending.get("verifying"):
        pending["verifying"] = True
        write_pending(pending)


def verification_failed(pending, installed):
    """Whether this update failed its check before it was interrupted. INSTALLED
    are the digests of the journal's files on disk."""
    if pending.get("rejected"):
        return True
    transaction = pending.get("transaction")
    try:
        # An older rejection of the same release does not count: --force retries it.
        if transaction and any(e.get("transaction") == transaction for e in _read_rejected()):
            return True
    except UpdateError as err:
        log(str(err))
    # The updater itself is replaced after the check and says nothing about it.
    return bool(pending.get("verifying")) and any(
        digest != entry["new"] for entry, digest in zip(pending["files"], installed)
        if entry["name"] != UPDATER_FILE)


def is_rejected(release_id):
    return any(e["id"] == release_id for e in _read_rejected())


# Consecutive runs that ended with a temporary error.


class RetryStateError(Exception):
    pass


def count_retry():
    """Record one more consecutive temporary failure and return the count."""
    try:
        with open(RETRIES_PATH, "r", encoding="utf-8") as state_file:
            data = json.load(state_file)
        count = data.get("count") if isinstance(data, dict) else None
        if type(count) is not int or count < 0:
            raise RetryStateError(f"invalid content in {RETRIES_PATH}")
    except FileNotFoundError:
        count = 0
    except (OSError, ValueError) as err:
        raise RetryStateError(f"cannot read {RETRIES_PATH}: {err}") from err
    try:
        write_state(RETRIES_PATH, {"count": count + 1})
    except OSError as err:
        raise RetryStateError(f"cannot write {RETRIES_PATH}: {err}") from err
    return count + 1


def reset_retries():
    try:
        _remove(RETRIES_PATH)
    except OSError as err:
        raise RetryStateError(f"cannot remove {RETRIES_PATH}: {err}") from err


# --- network ----------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects: downloads never leave the pinned URL, and the health
    check only accepts an answer from the health endpoint itself."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, f"redirect refused: {newurl}", headers, fp
        )


_OPENER = urllib.request.build_opener(_NoRedirect)
# Loopback request: no proxy from the environment, no redirects.
_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def fetch(url, max_bytes):
    if not url.startswith("https://"):
        raise UpdateError(f"Refusing non-HTTPS URL: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "pve-sensors-update"})
    try:
        with _OPENER.open(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
            data = response.read(max_bytes + 1)
    except urllib.error.HTTPError as err:
        # Server errors and rate limits are temporary; anything else (redirect,
        # 404 for a vanished pin, 403) needs attention and fails the unit.
        if err.code >= 500 or err.code in RETRY_HTTP_CODES:
            raise SourceUnavailable(f"Download failed: {url}: {err}") from err
        raise UpdateError(f"Download refused: {url}: {err}") from err
    except (urllib.error.URLError, http.client.HTTPException, OSError) as err:
        raise SourceUnavailable(f"Download failed: {url}: {err}") from err
    if len(data) > max_bytes:
        raise UpdateError(f"Download too large: {url}")
    return data


# --- signed release manifest --------------------------------------------------


def check_public_key(path):
    """The trust anchor must be a regular file that only root can change."""
    try:
        info = os.lstat(path)
    except OSError as err:
        raise UpdateError(
            f"No release key at {path} ({err}). Run the Sidecar installer again") from err
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise UpdateError(f"Unsafe release key {path}: must be a regular file, "
                          "owned by root and not writable by others")


def verify_signature(manifest, signature, key_path):
    """Verify the Ed25519 signature over the exact manifest bytes."""
    if len(signature) != SIGNATURE_BYTES:
        raise UpdateError(f"Manifest signature must be {SIGNATURE_BYTES} bytes")
    with tempfile.TemporaryDirectory(prefix="pve-sensors-verify-") as directory:
        manifest_path = os.path.join(directory, "manifest")
        signature_path = os.path.join(directory, "signature")
        for path, data in ((manifest_path, manifest), (signature_path, signature)):
            with open(path, "wb") as handle:
                handle.write(data)
        try:
            result = subprocess.run(
                ["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", key_path,
                 "-in", manifest_path, "-sigfile", signature_path],
                check=False, capture_output=True, text=True, timeout=OPENSSL_TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.TimeoutExpired) as err:
            raise UpdateError(f"Cannot verify the manifest signature: {err}") from err
    if result.returncode != 0:
        # Right after a release, the CDN can serve manifest and signature of
        # different releases for a few minutes. The next run then succeeds.
        raise UpdateError("Manifest signature is not valid for the release key of this node "
                          f"(openssl: {(result.stderr or result.stdout).strip()[:200]})")


def _unique_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def parse_manifest(raw):
    """Validate a manifest whose signature was already verified."""
    try:
        payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys)
    except ValueError as err:
        raise UpdateError(f"Invalid manifest JSON: {err}") from err
    if not isinstance(payload, dict) or type(payload.get("schema_version")) is not int \
            or payload["schema_version"] != MANIFEST_SCHEMA:
        raise UpdateError("Unsupported manifest schema, run the Sidecar installer again")
    if set(payload) != {"schema_version", "version", "revision", "files"}:
        raise UpdateError("Unexpected fields in manifest")
    version, revision, files = payload["version"], payload["revision"], payload["files"]
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        raise UpdateError("Invalid version in manifest")
    if not isinstance(revision, str) or not REVISION_RE.fullmatch(revision):
        raise UpdateError("Invalid revision in manifest")
    if not isinstance(files, dict):
        raise UpdateError("Invalid files in manifest")
    for name, digest in files.items():
        if not PACKAGE_NAME_RE.fullmatch(name):
            raise UpdateError(f"File not allowed in a release: {name!r}")
        if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
            raise UpdateError(f"Invalid SHA-256 for {name} in manifest")
    missing = [name for name in REQUIRED_FILES if name not in files]
    if missing:
        raise UpdateError(f"Manifest lacks {', '.join(missing)}")
    return {"version": version, "revision": revision, "files": files}


def verified_release(manifest, signature):
    check_public_key(PUBLIC_KEY_PATH)
    verify_signature(manifest, signature, PUBLIC_KEY_PATH)
    return parse_manifest(manifest)


def fetch_release():
    check_public_key(PUBLIC_KEY_PATH)
    manifest = fetch(MANIFEST_URL, MANIFEST_MAX_BYTES)
    return verified_release(manifest, fetch(SIGNATURE_URL, SIGNATURE_BYTES))


def package_id(release):
    """Identifies the content of a release, independent of how often it is signed."""
    content = {"version": release["version"], "files": release["files"]}
    return hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()


def file_url(release, name):
    return f"{REPO_RAW_URL}{release['revision']}/scripts/{name}"


def verify_file(name, data, release):
    expected = release["files"][name]
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected:
        raise UpdateError(f"SHA-256 mismatch for {name}: expected {expected}, got {digest}")
    if name.endswith(".py"):
        try:
            source = data.decode("utf-8")
            ast.parse(source)
        except (SyntaxError, ValueError) as err:
            raise UpdateError(f"{name} is not valid Python: {err}") from err
        if name == API_FILE:
            version, has_loopback = inspect_source(source)
            if version != release["version"]:
                raise UpdateError(
                    f"{name} reports {version}, manifest says {release['version']}")
            if not has_loopback:
                raise UpdateError(f"{name} cannot be verified (no loopback health check)")
        elif name == UPDATER_FILE:
            check_updater_starts(data)


def check_updater_starts(data):
    """An updater that does not even start could never repair itself."""
    ensure_state_dir()
    with tempfile.TemporaryDirectory(prefix=TEMP_PREFIX, dir=STATE_DIR) as directory:
        path = os.path.join(directory, UPDATER_FILE)
        with open(path, "wb") as handle:
            handle.write(data)
        try:
            result = subprocess.run([sys.executable, "-I", path, "--help"], check=False,
                                    capture_output=True, timeout=SELF_CHECK_TIMEOUT_SECONDS)
        except (OSError, subprocess.TimeoutExpired) as err:
            raise UpdateError(f"The new {UPDATER_FILE} does not start: {err}") from err
    if result.returncode != 0:
        raise UpdateError(f"The new {UPDATER_FILE} does not start on this node")


def download_changes(release, changes):
    """Fetch and verify every changed file before anything is installed."""
    contents = {}
    for change in changes:
        name = change["name"]
        data = fetch(file_url(release, name), FILE_MAX_BYTES)
        verify_file(name, data, release)
        contents[name] = data
    return contents


# --- package files on this node -----------------------------------------------


def target_path(name):
    if name == API_FILE:
        return SIDECAR_PATH
    if name.endswith(".py"):
        return os.path.join(SBIN_DIR, name[:-len(".py")])
    return os.path.join(UNIT_DIR, name)


def is_unit(name):
    return not name.endswith(".py")


def file_digest(path):
    """SHA-256 of an installed file, None if it does not exist."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise UpdateError(f"{path} is not a regular file, not touching it")
    return hashlib.sha256(read_file(path)).hexdigest()


def find_changes(release):
    """Journal entries for every file that differs from the release."""
    changes = []
    for name, new in sorted(release["files"].items()):
        path = target_path(name)
        old = file_digest(path)
        if old == new:
            continue
        if old is None:
            mode = 0o644 if is_unit(name) else 0o755
            owner = (os.geteuid(), os.getegid())
        else:
            # Keep permissions an administrator may have restricted.
            info = os.stat(path)
            mode, owner = stat.S_IMODE(info.st_mode), (info.st_uid, info.st_gid)
        changes.append({"name": name, "path": path, "old": old, "new": new,
                        "mode": mode, "owner": list(owner)})
    return changes


def backup_directory(pending):
    return os.path.join(STATE_DIR, pending.get("backup", os.path.basename(BACKUP_DIR)))


def create_backups(entries, keep_existing=False):
    """Save the files that are about to change. Returns the name of the directory."""
    ensure_state_dir()
    directory = BACKUP_DIR
    if keep_existing:
        number = 1
        while os.path.lexists(directory):
            number += 1
            directory = f"{BACKUP_DIR}-{number}"
    else:
        for path in glob.glob(glob.escape(BACKUP_DIR) + "*"):
            shutil.rmtree(path, ignore_errors=True)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    for entry in entries:
        if entry["old"] is not None:
            data = read_file(entry["path"])
            if hashlib.sha256(data).hexdigest() != entry["old"]:
                raise UpdateError(f"{entry['path']} changed during the update")
            atomic_write(os.path.join(directory, entry["name"]), data, 0o600)
    return os.path.basename(directory)


def install_files(entries, contents):
    for entry in entries:
        atomic_write(entry["path"], contents[entry["name"]], entry["mode"], tuple(entry["owner"]))


def restore_file(pending, entry):
    path = entry["path"]
    if file_digest(path) == entry["old"]:
        return
    if entry["old"] is None:
        _remove(path)
        sync_directory(os.path.dirname(path))
        return
    backup = os.path.join(backup_directory(pending), entry["name"])
    data = read_file(backup)
    if hashlib.sha256(data).hexdigest() != entry["old"]:
        raise UpdateError(f"Backup {backup} is damaged")
    atomic_write(path, data, entry["mode"], tuple(entry["owner"]))


def restore_files(pending):
    """Bring every file back to its state before the update. Returns what went
    wrong: one file that cannot be restored must not keep the others back."""
    problems = []
    for entry in pending["files"]:
        try:
            restore_file(pending, entry)
        except (OSError, UpdateError) as err:
            problems.append(str(err))
    return problems


# --- service ----------------------------------------------------------------


def systemctl(*args, timeout=SYSTEMCTL_TIMEOUT_SECONDS):
    """Run systemctl. Never raises: a timeout or exec error is a failed result."""
    try:
        return subprocess.run(
            ["systemctl", *args], check=False, capture_output=True, text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args, 124, "", f"timed out after {timeout}s")
    except OSError as err:
        return subprocess.CompletedProcess(args, 127, "", str(err))


def service_active(service=None):
    return systemctl("is-active", "--quiet", service or SERVICE).returncode == 0


def active_units(entries):
    """Names of the timers and path units among ENTRIES that run now."""
    active = []
    for name in (entry["name"] for entry in entries):
        if name.endswith((".timer", ".path")):
            code = systemctl("is-active", "--quiet", name).returncode
            if code not in (0, 3, 4):  # 3: inactive or failed, 4: no such unit
                raise UpdateError(f"Cannot read the state of {name}")
            if code == 0:
                active.append(name)
    return active


def control_answers():
    """One request to the control service through its TLS certificate. Loopback is
    not in its allowlist, so 403 is the expected answer."""
    try:
        config = json.loads(read_file(CONTROL_CONFIG_PATH))
        context = ssl.create_default_context(cafile=CONTROL_CA_PATH)
        with socket.create_connection(("127.0.0.1", config["port"]), timeout=3) as raw:
            with context.wrap_socket(raw, server_hostname=config["node_ip"]) as connection:
                connection.sendall(b"GET /info HTTP/1.1\r\nHost: localhost\r\n\r\n")
                status = connection.recv(64).split(b"\r\n", 1)[0].split(b" ")
    except (OSError, ValueError, KeyError, TypeError):
        return False
    return len(status) > 1 and status[1] in (b"200", b"403")


def control_ready():
    if not service_active(CONTROL_SERVICE):
        return False
    deadline = time.monotonic() + CONTROL_TIMEOUT_SECONDS
    while not control_answers():
        if time.monotonic() >= deadline:
            return False
        time.sleep(1)
    return True


def service_restarts():
    """NRestarts of the service, or None if it cannot be read."""
    result = systemctl("show", "-p", "NRestarts", "--value", SERVICE)
    value = result.stdout.strip()
    return int(value) if result.returncode == 0 and value.isdigit() else None


def shutting_down():
    """While the node shuts down, systemd stops services and refuses to start them.
    A check that fails then says nothing about the release."""
    return systemctl("is-system-running").stdout.strip() == "stopping"


def restart_service():
    """Restart the service. Returns False (and logs why) if systemctl fails.

    A timed-out systemctl may leave the restart job running in systemd; the
    caller's verification decides whether the service ends up healthy.
    """
    systemctl("reset-failed", SERVICE)
    result = systemctl("restart", SERVICE, timeout=RESTART_TIMEOUT_SECONDS)
    if result.returncode != 0:
        log(f"systemctl restart {SERVICE} failed ({result.returncode}): "
            f"{result.stderr.strip()}")
        return False
    return True


def activate(pending):
    """Make systemd and the services use the files now on disk.

    Runs every step even if one fails: during a rollback, the restored service
    still has to be restarted when e.g. daemon-reload timed out.
    """
    success = True
    if any(is_unit(entry["name"]) for entry in pending["files"]):
        result = systemctl("daemon-reload")
        if result.returncode != 0:
            log(f"systemctl daemon-reload failed: {result.stderr.strip()}")
            success = False
        # Running timers and path units keep their old settings until restarted.
        # Only units that ran before the update. Not try-restart: a unit that the
        # new release could not start is inactive, but has to run after a rollback.
        for name in pending.get("active", []):
            result = systemctl("restart", name)
            if result.returncode != 0:
                log(f"systemctl restart {name} failed: {result.stderr.strip()}")
                success = False
    if not restart_service():
        success = False
    if pending.get("control"):
        systemctl("reset-failed", CONTROL_SERVICE)
        result = systemctl("restart", CONTROL_SERVICE, timeout=RESTART_TIMEOUT_SECONDS)
        if result.returncode != 0:
            log(f"systemctl restart {CONTROL_SERVICE} failed: {result.stderr.strip()}")
            success = False
    return success


def running_version():
    try:
        with _LOCAL_OPENER.open(HEALTH_URL, timeout=3) as response:
            if response.status != 200:
                return None
            body = response.read(HEALTH_MAX_BYTES + 1)
    except (urllib.error.URLError, http.client.HTTPException, OSError):
        return None
    if len(body) > HEALTH_MAX_BYTES:
        return None
    try:
        payload = json.loads(body)
    except ValueError:
        return None
    version = payload.get("version") if isinstance(payload, dict) else None
    return version if isinstance(version, str) else None


def _healthy(expected, check_health):
    if not service_active():
        return False
    return not check_health or running_version() == expected


def verify_service(expected, check_health):
    """Wait for the service to come up, then require it to stay up.

    With check_health, it must also report EXPECTED on the loopback health
    check, at start and again after the stability window. An unreadable
    restart counter fails the verification.
    """
    deadline = time.monotonic() + START_TIMEOUT_SECONDS
    while not _healthy(expected, check_health):
        if time.monotonic() >= deadline:
            log(f"Service did not come up: active={service_active()}, "
                f"reported version={running_version() if check_health else 'n/a'}")
            return False
        time.sleep(1)
    restarts = service_restarts()
    time.sleep(STABILITY_SECONDS)
    after = service_restarts()
    if restarts is None or after is None:
        log(f"Cannot read NRestarts of {SERVICE}, stability not verifiable")
        return False
    if not _healthy(expected, check_health) or after != restarts:
        log(f"Service not stable within {STABILITY_SECONDS}s: active={service_active()}, "
            f"restarts {restarts} -> {after}")
        return False
    return True


# --- update and rollback -----------------------------------------------------


def verify_release(expected, check_health, control):
    if not verify_service(expected, check_health):
        return False
    # Checked after the stability window: a crash loop shows up by then.
    if control and not control_ready():
        log(f"{CONTROL_SERVICE} does not run after the update")
        return False
    return True


def finish_update(pending, message):
    clear_pending()
    # The update is complete from here on, whatever happens to other state files.
    try:
        unmark_rejected(pending["id"])
    except (OSError, UpdateError) as err:
        log(f"Could not update the rejected releases: {err}")
    log(message)
    write_status("installed", version=pending["target"], previous=pending.get("previous"))
    return EXIT_OK


def rollback(pending, reject=True):
    """Restore every file. Never raises: any error is a failed rollback (exit 2)
    and the journal stays for the next run.

    With REJECT, the release is not installed again until --force. Without it,
    the update was only interrupted and may be repeated.
    """
    previous = pending.get("previous")
    label = previous or "Legacy"
    try:
        log(f"Rolling back to {label}")
        recorded = True
        if reject:
            pending["rejected"] = True
            try:
                write_pending(pending)
            except OSError as err:
                log(f"Could not update the journal: {err}")
            # Stored outside the journal as well, so it survives the rollback.
            recorded = record_rejection(pending)
        elif pending.pop("verifying", False):
            # Old files must not look like a failed check, see begin_verification().
            try:
                write_pending(pending)
            except OSError as err:
                log(f"Could not update the journal: {err}")
        problems = restore_files(pending)
        if pending.get("fresh"):
            # First installation: there is nothing to go back to.
            if systemctl("stop", SERVICE).returncode != 0:
                problems.append(f"cannot stop {SERVICE}")
            if problems:
                raise UpdateError("; ".join(problems))
            log("Installation undone")
            return finish_rollback(pending, recorded)
        # Always restart, and insist on it: the failed build may still run, and
        # without a health check nothing tells it apart from the restored one.
        if not (activate(pending) and verify_release(
                previous, bool(pending.get("previous_loopback")), bool(pending.get("control")))):
            problems.append(f"{SERVICE} does not run properly after the rollback")
        if not problems:
            log(f"Rolled back to {label}")
            return finish_rollback(pending, recorded)
        reason = "; ".join(problems)
    except Exception as err:  # noqa: BLE001 - any failure here needs a human
        reason = str(err)
    log(f"Rollback failed: {reason}. The next run tries again. Check {SERVICE}, "
        f"backups are in {backup_directory(pending)}")
    write_status("rollback_failed", version=previous, target=pending["target"],
                 reason=reason[:300])
    return EXIT_ROLLBACK_FAILED


def finish_rollback(pending, recorded):
    """The node is back to the state before the update. Close the journal, unless
    it still holds something that must not get lost."""
    superseded = pending.get("superseded")
    if superseded:
        # This was the repair of an update that could not be undone, and the node
        # is as incomplete as before it. Its journal and backups are the way back.
        write_pending(superseded)
        reason = f"the interrupted update to {superseded['target']} is still not undone"
        log(f"Repair undone, {reason}")
        write_status("rollback_failed", target=pending["target"], reason=reason)
        return EXIT_ROLLBACK_FAILED
    write_status("rolled_back", version=pending.get("previous"), target=pending["target"])
    if recorded or record_rejection(pending):
        clear_pending()
        return EXIT_FAILED
    log("Keeping the journal until the rejection can be stored")
    pending["restored"] = True
    try:
        write_pending(pending)
    except OSError as err:
        log(f"Could not update the journal: {err}")
    return EXIT_FAILED


def resume_pending(pending):
    """Finish or undo an update that was interrupted after the journal was written.

    Returns (exit code, undone): undone means the node is back to the state
    before the update and the release may be installed again.
    """
    global _requested
    _requested = _requested or pending.get("requested")
    target, entries = pending["target"], pending["files"]
    if pending.get("restored"):
        log(f"{target} failed and was undone, only its rejection is not stored yet")
        return finish_rollback(pending, False), False
    log(f"Found interrupted update to {target}, checking it")
    write_status("installing", target=target)
    installed = [file_digest(entry["path"]) for entry in entries]
    foreign = [entry["path"] for entry, digest in zip(entries, installed)
               if digest not in (entry["old"], entry["new"])]
    if foreign:
        # Not ours to overwrite, but the package may be a mixture of two releases.
        reason = f"{', '.join(foreign)} changed outside the updater during an update"
        log(f"{reason}. Nothing was touched. Run the Sidecar installer again to install "
            f"a complete release, backups are in {backup_directory(pending)}")
        write_status("rollback_failed", target=target, reason=reason[:300])
        return EXIT_ROLLBACK_FAILED, False
    if verification_failed(pending, installed):
        log(f"{target} already failed verification")
        return rollback(pending), False
    if all(digest == entry["new"] for entry, digest in zip(entries, installed)):
        try:
            begin_verification(pending)
        except OSError as err:
            log(f"Cannot verify {target}: {err}")
        else:
            try:
                if activate(pending) and verify_release(
                        target, True, bool(pending.get("control"))):
                    return finish_update(
                        pending, f"Interrupted update to {target} verified"), False
            except Exception as err:  # noqa: BLE001 - fall back to rollback
                log(f"Verification of {target} failed: {err}")
            return rollback(pending, reject=not shutting_down()), False
    # The release was not fully installed or cannot be verified, undo it.
    result = rollback(pending, reject=False)
    if result != EXIT_FAILED:
        return result, False
    log("Interrupted update undone")
    return EXIT_OK, True


def install(release, contents, changes, previous, previous_loopback, fresh=False,
            superseded=None, keep_backups=False):
    """Install CHANGES and verify the result, or undo everything.

    SUPERSEDED is the journal of an update that could not be finished or undone.
    It comes back if this installation fails as well.
    """
    pending = {
        "backup": create_backups(changes, keep_existing=bool(superseded) or keep_backups),
        "journal": JOURNAL_VERSION,
        "transaction": secrets.token_hex(16),
        "target": release["version"],
        "id": package_id(release),
        "previous": previous,
        "previous_loopback": previous_loopback,
        "fresh": fresh,
        "requested": _requested,
        "superseded": superseded,
        # Only require the control service to run afterwards if it did before.
        "control": control_ready(),
        "active": active_units(changes),
        "files": changes,
    }
    write_status("installing", version=previous, target=release["version"])
    write_pending(pending)

    # From here on every failure ends in a rollback.
    updater = [entry for entry in changes if entry["name"] == UPDATER_FILE]
    others = [entry for entry in changes if entry["name"] != UPDATER_FILE]
    try:
        install_files(others, contents)
        begin_verification(pending)
    except Exception as err:  # noqa: BLE001
        # E.g. disk full: says nothing about the release, so do not reject it.
        log(f"Cannot install files: {err}")
        return rollback(pending, reject=False)
    try:
        log(f"Installed Sidecar {release['version']}, restarting {SERVICE}")
        verified = activate(pending) and verify_release(
            release["version"], True, pending["control"])
    except Exception as err:  # noqa: BLE001 - fall back to rollback
        log(f"Update failed: {err}")
        verified = False
    if not verified:
        log("Update failed verification")
        # Without changed files (installer rerun), the release is not to blame.
        return rollback(pending, reject=bool(changes) and not shutting_down())
    try:
        if updater:
            # Undoing the update from here on says nothing about the release.
            write_pending({**pending, "verifying": False})
            pending["verifying"] = False
        install_files(updater, contents)
    except Exception as err:  # noqa: BLE001
        log(f"Cannot install files: {err}")
        return rollback(pending, reject=False)
    if fresh:
        return finish_update(pending, f"Sidecar {release['version']} installed")
    if previous == release["version"]:
        return finish_update(pending, f"Sidecar {previous} verified"
                             + (", files repaired" if changes else ""))
    return finish_update(
        pending, f"Sidecar updated from {previous or 'Legacy'} to {release['version']}")


def run(force=False, check_only=False, resume_only=False):
    pending = read_pending()
    if pending is not None:
        if check_only:
            log(f"Interrupted update to {pending['target']} pending, run without --check")
            return EXIT_OK
        result, undone = resume_pending(pending)
        if not (undone and force):
            return result
    if resume_only:
        return EXIT_OK

    if not force and not check_only and not auto_update_enabled():
        log("AUTO_UPDATE is not enabled in sidecar.conf, nothing to do")
        return EXIT_OK

    if not check_only:
        write_status("checking")
    release = fetch_release()
    latest = release["version"]
    try:
        previous, previous_loopback = inspect_file(SIDECAR_PATH)
    except UnknownVersion as err:
        log(f"{err}: not a release build, leaving it alone")
        if not check_only:
            write_status("failed", target=latest, reason="not a release build")
        return EXIT_OK
    if previous is not None and parse_version(previous) > parse_version(latest):
        log(f"Sidecar {previous} is newer than the latest stable {latest}, never downgrading")
        if not check_only:
            write_status("current", version=previous)
        return EXIT_OK
    changes = find_changes(release)
    if not changes:
        log(f"Sidecar {previous} is up to date (latest stable {latest})")
        if not check_only:
            write_status("current", version=previous)
        return EXIT_OK

    if previous == latest:
        log(f"Sidecar {latest} is incomplete, files to repair: "
            + ", ".join(entry["path"] for entry in changes))
    else:
        log(f"Update available: {previous or 'Legacy'} -> {latest}")
    if is_rejected(package_id(release)):
        log(f"Release {latest} failed verification on this node before "
            "and is not installed again until a different one is released "
            "(--force overrides)")
        if check_only:
            return EXIT_OK
        if not force:
            write_status("rejected", version=previous, target=latest)
            return EXIT_FAILED
    if check_only:
        return EXIT_OK

    contents = download_changes(release, changes)
    return install(release, contents, changes, previous, previous_loopback)


def install_from(directory):
    """Install the release that install-sidecar.sh downloaded to DIRECTORY.

    An administrator runs the installer on purpose, so unlike an update this
    also replaces development builds and rejected releases, and it is the way out
    of an update that could not be finished or undone. A newer Sidecar is kept:
    it is only restarted and verified, so that changed settings take effect.
    """
    release = verified_release(*(
        read_file(os.path.join(directory, os.path.basename(url)))
        for url in (MANIFEST_URL, SIGNATURE_URL)))
    contents = {name: read_file(os.path.join(directory, name)) for name in release["files"]}
    for name, data in contents.items():
        verify_file(name, data, release)

    try:
        _read_rejected()
    except UpdateError as err:
        # Every daily run would fail on it. The damaged list is kept for a look.
        log(f"{err}, starting a new list")
        _remove(REJECTED_PATH + ".damaged")
        os.link(REJECTED_PATH, REJECTED_PATH + ".damaged")
        # This release may have been on it. Installing it now removes it again.
        write_state(REJECTED_PATH, {"rejected": [
            {"id": package_id(release), "version": release["version"], "transaction": None}]})

    # The old journal stays until the new one replaces it.
    unresolved, unreadable = None, False
    try:
        pending = read_pending()
        if pending is not None:
            resume_pending(pending)
            unresolved = read_pending()
            if unresolved and unresolved.get("restored"):
                unresolved = None  # nothing left to undo
    except UpdateError as err:
        log(str(err))
        unreadable = True

    fresh, previous, previous_loopback = False, None, False
    try:
        previous, previous_loopback = inspect_file(SIDECAR_PATH)
    except FileNotFoundError:
        fresh = True
    except UpdateError as err:
        log(f"Replacing the installed Sidecar: {err}")
    changes = find_changes(release)
    if previous is not None and parse_version(previous) > parse_version(release["version"]):
        missing = [entry["path"] for entry in changes if entry["old"] is None]
        if unresolved or unreadable or missing:
            raise UpdateError(
                f"Sidecar {previous} is newer than the latest stable {release['version']}, but "
                f"incomplete. To replace it, delete {SIDECAR_PATH} and run the installer again")
        log(f"Sidecar {previous} is newer than the latest stable {release['version']}, keeping it")
        release, changes = {**release, "version": previous}, []
    return install(release, contents, changes, previous, previous_loopback, fresh,
                   superseded=unresolved, keep_backups=unreadable)


def open_lock(inherited=None):
    """Open the lock file privately (0600): a lock that other users can open
    could be held by them and block every update and installer run.

    INHERITED is the installer's descriptor of the same file. Locking it again
    succeeds because both processes share the open file.
    """
    if inherited is not None:
        if not os.path.samestat(os.fstat(inherited), os.stat(LOCK_PATH)):
            raise SystemExit(f"--lock-fd is not {LOCK_PATH}")
        return os.fdopen(os.dup(inherited), "w")
    fd = os.open(LOCK_PATH, os.O_RDWR | os.O_CREAT, 0o600)
    os.fchmod(fd, 0o600)
    return os.fdopen(fd, "w")


def take_lock(lock_file, wait_seconds):
    deadline = time.monotonic() + wait_seconds
    while True:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(1)


def consume_request():
    """The number of the request if Home Assistant requested this run, else None.
    Removed first, otherwise the path unit would start the updater again and again.

    The number is the time of the request file, so its content is never read. It
    only tells Home Assistant which request a published result belongs to.
    """
    try:
        number = str(os.lstat(REQUEST_PATH).st_mtime_ns)
        os.unlink(REQUEST_PATH)
    except FileNotFoundError:
        return None
    except OSError as err:
        log(f"Ignoring update request, cannot remove {REQUEST_PATH}: {err}")
        return None
    log("Update requested by Home Assistant")
    return number


def main(argv=None):
    global _requested
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--check", action="store_true", help="only report whether an update is available"
    )
    group.add_argument(
        "--resume", action="store_true",
        help="only finish or undo an interrupted update (used at boot)"
    )
    group.add_argument(
        "--force", action="store_true",
        help="run even if AUTO_UPDATE is not enabled, and retry a rejected release"
    )
    # Used by install-sidecar.sh, which already holds the lock.
    group.add_argument("--install-from", metavar="DIRECTORY", help=argparse.SUPPRESS)
    parser.add_argument("--lock-fd", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if os.geteuid() != 0:
        log("pve-sensors-update must be run as root")
        return EXIT_FAILED

    # An explicit click counts like --force: it works without AUTO_UPDATE and may
    # retry a release that failed before.
    requested = (None if args.check or args.resume or args.install_from
                 else consume_request())
    _requested = requested
    with open_lock(args.lock_fd) as lock_file:
        if not take_lock(lock_file, LOCK_WAIT_SECONDS if requested or args.resume else 0):
            log("Another pve-sensors-update or installer run is in progress, retrying next run")
            if requested:
                write_status("failed", reason="another update or installer run is in progress")
            return EXIT_RETRY
        try:
            if not args.check:
                remove_stale_temp_files()
            if args.install_from:
                result = install_from(args.install_from)
            else:
                result = run(force=args.force or bool(requested), check_only=args.check,
                             resume_only=args.resume)
        except SourceUnavailable as err:
            if args.check:
                log(f"Release source unavailable: {err}")
                return EXIT_RETRY
            write_status("failed", reason=str(err)[:300])
            try:
                count = count_retry()
            except RetryStateError as state_err:
                log(f"Release source unavailable ({err}) and {state_err}")
                return EXIT_FAILED
            if count >= RETRY_LIMIT:
                log(f"Release source unavailable for {count} consecutive runs: {err}. "
                    "Check network, DNS and proxy settings of pve-sensors-update.service")
                return EXIT_FAILED
            log(f"Release source unavailable, will retry next run ({count}/{RETRY_LIMIT}): {err}")
            return EXIT_RETRY
        except (UpdateError, OSError, subprocess.SubprocessError) as err:
            log(f"Update aborted: {err}")
            if not args.check:
                write_status("failed", reason=str(err)[:300])
            result = EXIT_FAILED
        # Any outcome other than a temporary failure ends a run of retries.
        if not args.check:
            try:
                reset_retries()
            except RetryStateError as err:
                log(str(err))
                if not args.install_from:
                    return max(result, EXIT_FAILED)
        return result


if __name__ == "__main__":
    sys.exit(main())
