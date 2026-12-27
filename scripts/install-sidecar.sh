#!/usr/bin/env bash
# Installs or updates the Hardware Sidecar. Asks before enabling anything
# optional and downloads and verifies everything before changing the node.
set -euo pipefail

REPO_RAW="https://raw.githubusercontent.com/Javisen/proxmox_sensors"
SIDECAR_PATH="/usr/local/bin/pve-sensors-api.py"
CONTROL_SETUP_PATH="/usr/local/sbin/pve-sensors-control-setup"
UPDATER_PATH="/usr/local/sbin/pve-sensors-update"
RECOVER_UNIT="pve-sensors-update-recover.service"
RECOVER_PATH="/etc/systemd/system/pve-sensors-update-recover.service"
# Exists while an update is unfinished.
PENDING_PATH="/var/lib/pve-sensors-update/pending"
CONFIG_DIR="/etc/proxmox-sensors"
CONFIG_PATH="${CONFIG_DIR}/sidecar.conf"
# Trust anchor for every later update.
KEY_PATH="${CONFIG_DIR}/update-public.pem"
CONTROL_CONFIG_PATH="/etc/proxmox-sensors-control/control.json"
SERVICE_PATH="/etc/systemd/system/pve-sensors.service"
CONTROL_USER="pve-sensors-control"
CONTROL_UNITS=(pve-sensors-control.service pve-sensors-update.path pve-sensors-control-renew.timer)
# Shared with pve-sensors-update so installer and updater never overlap.
LOCK_PATH="/run/pve-sensors-update.lock"

fail() {
  echo "Error: $*" >&2
  exit 1
}

if [[ ${EUID} -ne 0 ]]; then
  echo "This installer must be run as root."
  exit 1
fi

echo "Proxmox Extended Sensors - Hardware Sidecar installer"
echo

# Check the unit file written by this installer directly. A pipe into `grep -q`
# can fail under pipefail (SIGPIPE, exit 141) and miss an existing install.
if [[ -f "${SERVICE_PATH}" ]]; then
  echo "Existing Sidecar installation detected."
fi

# The prompts need an interactive stdin. With `curl ... | bash`, stdin is the
# script itself, so `read` would consume script lines instead of user input.
if [[ ! -t 0 ]]; then
  echo "Error: stdin is not a terminal. Run the installer interactively, e.g.:" >&2
  echo "  bash <(curl -fsSL ${REPO_RAW}/main/scripts/install-sidecar.sh)" >&2
  exit 1
fi

# --- release ------------------------------------------------------------------

STAGE="$(mktemp -d /var/tmp/pve-sensors-install.XXXXXX)"
cleanup() { rm -rf -- "${STAGE}"; }
trap cleanup EXIT

download() {  # $1 = path below the repository, $2 = destination
  curl -fsSL --proto '=https' --proto-redir '=https' "${REPO_RAW}/$1" -o "$2" \
    || fail "cannot download $1. Nothing was changed."
}

check_release_key() {
  if ((!SIGNED)); then
    [[ ! -e "${KEY_PATH}" ]] \
      || fail "no signed release found, but this node only accepts signed ones. Nothing was changed."
  elif [[ -e "${KEY_PATH}" ]] && ! cmp -s -- "${KEY_PATH}" "${STAGE}/key.pem"; then
    echo "The release key differs from ${KEY_PATH}, which this node trusts." >&2
    echo "If the project announced a new key, delete that file and run the installer again." >&2
    fail "release key changed. Nothing was changed."
  fi
}

MANIFEST="sidecar-update-manifest.json"
echo "Looking up the current Sidecar release..."
HTTP_STATUS="$(curl -sSL --proto '=https' --proto-redir '=https' -w '%{http_code}' \
  "${REPO_RAW}/main/scripts/${MANIFEST}" -o "${STAGE}/${MANIFEST}")" \
  || fail "cannot reach the release source. Nothing was changed."
case "${HTTP_STATUS}" in
  200) SIGNED=1 ;;
  404) SIGNED=0 ;;
  *) fail "the release source answered HTTP ${HTTP_STATUS}. Nothing was changed." ;;
esac

if ((SIGNED)); then
  openssl pkeyutl -help 2>&1 | grep -- '-rawin' >/dev/null \
    || fail "OpenSSL 3.0 or newer is required to verify releases (Proxmox VE 8, PBS 3 or newer)."
  download "main/scripts/${MANIFEST}.sig" "${STAGE}/${MANIFEST}.sig"
  download "main/scripts/sidecar-update-public.pem" "${STAGE}/key.pem"
  # The key is trusted on first use, like this installer itself. Later it must
  # not change silently.
  check_release_key
  openssl pkeyutl -verify -rawin -pubin -inkey "${STAGE}/key.pem" \
    -in "${STAGE}/${MANIFEST}" -sigfile "${STAGE}/${MANIFEST}.sig" >/dev/null 2>&1 \
    || fail "the release signature is not valid. Right after a release, try again in a few minutes."
  # First line: commit, then one "sha256  name" line per file.
  python3 - "${STAGE}/${MANIFEST}" >"${STAGE}/files" <<'PY'
import json
import re
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    manifest = json.load(handle)
if manifest["schema_version"] != 2 or not re.fullmatch(r"[0-9a-f]{40}", manifest["revision"]):
    raise SystemExit("Unsupported release manifest")
print(manifest["revision"])
for name, digest in manifest["files"].items():
    if not re.fullmatch(r"pve-sensors[a-z0-9.-]+", name) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise SystemExit("Invalid file in release manifest")
    print(f"{digest}  {name}")
PY
  REVISION="$(head -n1 "${STAGE}/files")"
  tail -n +2 "${STAGE}/files" >"${STAGE}/SHA256SUMS"
  echo "Downloading and verifying the signed release..."
  while read -r _ name; do
    download "${REVISION}/scripts/${name}" "${STAGE}/${name}"
  done <"${STAGE}/SHA256SUMS"
  (cd -- "${STAGE}" && sha256sum --quiet --strict -c SHA256SUMS) \
    || fail "checksum mismatch. Nothing was changed."
else
  # Before the first signed release, install the monitoring API as before.
  check_release_key
  echo "No signed release has been published yet. Installing the monitoring service only,"
  echo "without automatic updates and updates from Home Assistant."
  download "main/scripts/pve-sensors-api.py" "${STAGE}/pve-sensors-api.py"
  python3 -c 'import ast, pathlib, sys; ast.parse(pathlib.Path(sys.argv[1]).read_text())' \
    "${STAGE}/pve-sensors-api.py"
fi

# --- questions ----------------------------------------------------------------

echo
echo "Enter the Home Assistant IP address(es) allowed to access the Sidecar."
echo "Use commas to separate multiple addresses."
echo "Example: 192.168.1.50,192.168.1.60"

config_checksum() {
  sha256sum "${CONFIG_PATH}" 2>/dev/null | cut -d' ' -f1 || true
}
# Defaults below come from this state of sidecar.conf (rechecked under the lock).
CONFIG_SNAPSHOT="$(config_checksum)"

# Read existing ALLOWED_IPS from sidecar.conf as default (parsed, not sourced)
DEFAULT_IPS=""
if [[ -r "${CONFIG_PATH}" ]]; then
  DEFAULT_IPS="$(sed -n 's/^[[:space:]]*ALLOWED_IPS[[:space:]]*=[[:space:]]*//p' "${CONFIG_PATH}" \
    | tail -n1 | tr -d "\"' \r")"
  if [[ -n "${DEFAULT_IPS}" ]]; then
    echo "Current value from ${CONFIG_PATH}: ${DEFAULT_IPS}"
    echo "Press Enter to keep it, or edit the line."
  fi
fi

while true; do
  # -e: use readline, -i: pre-fill the editable input line with the default
  read -r -e -i "${DEFAULT_IPS}" -p "Allowed IP(s): " ALLOWED_INPUT
  # Empty input falls back to the default (safety net if -i has no effect)
  ALLOWED_INPUT="${ALLOWED_INPUT:-${DEFAULT_IPS}}"
  if python3 - "${ALLOWED_INPUT}" <<'PY'
import ipaddress
import sys

raw = sys.argv[1]
items = [item.strip() for item in raw.split(",") if item.strip()]
if not items:
    raise SystemExit(1)
for item in items:
    ipaddress.ip_address(item)
PY
  then
    break
  fi
  echo "Invalid IP list. Please try again."
done

ALLOWED_IPS="${ALLOWED_INPUT//[[:space:]]/}"

ask_yes_no() {  # $1 = question, $2 = default (y or n); empty input keeps the default
  local hint="[y/N]" answer
  if [[ "$2" == "y" ]]; then hint="[Y/n]"; fi
  while true; do
    read -r -p "$1 ${hint}: " answer
    case "$(echo "${answer:-$2}" | tr '[:upper:]' '[:lower:]')" in
      y|yes) return 0 ;;
      n|no) return 1 ;;
    esac
    echo "Please answer y or n."
  done
}

AUTO_UPDATE="false"
REMOTE_UPDATE="false"
if ((SIGNED)); then
  # Both options are disabled unless explicitly enabled. A rerun suggests the
  # current setting.
  DEFAULT_ANSWER="n"
  case "$(sed -n 's/^[[:space:]]*AUTO_UPDATE[[:space:]]*=[[:space:]]*//p' "${CONFIG_PATH}" 2>/dev/null \
    | tail -n1 | tr -d "\"' \r" | tr '[:upper:]' '[:lower:]')" in
    1|true|yes|on) DEFAULT_ANSWER="y" ;;
  esac
  echo
  echo "Automatic updates install new signed Sidecar releases once a day, with"
  echo "automatic rollback on failure."
  if ask_yes_no "Enable automatic updates?" "${DEFAULT_ANSWER}"; then AUTO_UPDATE="true"; fi

  DEFAULT_ANSWER="n"
  if systemctl is-enabled --quiet pve-sensors-control.service 2>/dev/null; then DEFAULT_ANSWER="y"; fi
  echo
  echo "Updates from Home Assistant add an update button there. This starts a second,"
  echo "separate HTTPS service on this node, protected by the IP list and by pairing."
  if ask_yes_no "Enable updates from Home Assistant?" "${DEFAULT_ANSWER}"; then REMOTE_UPDATE="true"; fi
fi

if [[ "${REMOTE_UPDATE}" == "true" ]]; then
  # The update service is IPv4 only for now. IPv6 entries stay in the list.
  HA_IPV4=""
  IFS=',' read -r -a ALLOWED_LIST <<<"${ALLOWED_IPS}"
  for address in "${ALLOWED_LIST[@]}"; do
    if [[ -n "${address}" && "${address}" != *:* ]]; then HA_IPV4="${address}"; break; fi
  done
  if [[ -z "${HA_IPV4}" ]]; then
    fail "updates from Home Assistant need at least one IPv4 address in the list. Nothing was changed."
  fi
  current_setting() {  # $1 = key in control.json
    python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' \
      "${CONTROL_CONFIG_PATH}" "$1" 2>/dev/null || true
  }
  CURRENT_PORT="$(current_setting port)"
  DEFAULT_PORT="${CURRENT_PORT:-9443}"
  CURRENT_ADDRESS="$(current_setting node_ip)"
  DEFAULT_ADDRESS="${CURRENT_ADDRESS}"
  if [[ -z "${DEFAULT_ADDRESS}" ]]; then
    DEFAULT_ADDRESS="$(ip -4 route get "${HA_IPV4}" 2>/dev/null \
      | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1 || true)"
  fi
  while true; do
    read -r -e -i "${DEFAULT_ADDRESS}" -p "IPv4 address of this node for Home Assistant: " NODE_ADDRESS
    NODE_ADDRESS="${NODE_ADDRESS:-${DEFAULT_ADDRESS}}"
    if python3 -c 'import ipaddress, sys; ipaddress.IPv4Address(sys.argv[1])' "${NODE_ADDRESS}" 2>/dev/null; then
      break
    fi
    echo "Invalid IPv4 address. Please try again."
  done
  while true; do
    read -r -e -i "${DEFAULT_PORT}" -p "HTTPS port of the update service: " CONTROL_PORT
    CONTROL_PORT="${CONTROL_PORT:-${DEFAULT_PORT}}"
    if [[ ! "${CONTROL_PORT}" =~ ^[1-9][0-9]{3,4}$ ]] || ((CONTROL_PORT < 1024 || CONTROL_PORT > 65535 || CONTROL_PORT == 9000)); then
      echo "Use a port between 1024 and 65535, except 9000."
    elif [[ "${CONTROL_PORT}" != "${CURRENT_PORT}" ]] && ! python3 - "${CONTROL_PORT}" <<'PY'
import socket
import sys

with socket.socket() as probe:
    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        probe.bind(("0.0.0.0", int(sys.argv[1])))
    except OSError:
        raise SystemExit(1)
PY
    then
      echo "Port ${CONTROL_PORT} is already in use."
    else
      break
    fi
  done
fi

# --- installation ---------------------------------------------------------------

# The lock is private (0600): a lock file that other users can open could be
# held by them and block every update and installer run.
(umask 077 && : >>"${LOCK_PATH}")
chmod 0600 "${LOCK_PATH}"
exec 9>>"${LOCK_PATH}"
if ! flock -w 120 9; then
  fail "another Sidecar update or installation is still running. Try again later."
fi

# The prompts ran without the lock: refuse to apply answers based on a
# configuration that another installer run changed in the meantime.
if [[ "$(config_checksum)" != "${CONFIG_SNAPSHOT}" ]]; then
  fail "${CONFIG_PATH} was changed while you answered the prompts. Run the installer again."
fi
check_release_key  # the other run may have installed the first key

if ! command -v sensors >/dev/null 2>&1; then
  echo "Installing lm-sensors for the /sensors endpoint..."
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y lm-sensors
fi

# Keep the current configuration and unit to restore them if anything fails.
SAVED="${STAGE}/saved"
mkdir -- "${SAVED}"
# Replaces $1 with a copy of $2 in one step. A power loss leaves the old or the
# new file, never a truncated one. Each of these files works with the old Sidecar
# too. $3 = mode, without it owner and mode of $2 are kept.
replace_file() {
  local temporary directory
  directory="$(dirname "$1")"
  temporary="$(mktemp "${directory}/.pve-sensors-tmp.XXXXXX")" || return
  if [[ -n "${3:-}" ]]; then
    cat -- "$2" >"${temporary}" && chmod "$3" "${temporary}" || return
  else
    cp -p -- "$2" "${temporary}" || return
  fi
  sync -- "${temporary}" && mv -f -- "${temporary}" "$1" && sync -- "${directory}"
}
save_file() { if [[ -e "$1" ]]; then cp -p -- "$1" "${SAVED}/$(basename "$1")"; fi; }
restore_file() {
  if [[ -e "${SAVED}/$(basename "$1")" ]]; then
    replace_file "$1" "${SAVED}/$(basename "$1")"
  else
    rm -f -- "$1"
  fi
}
save_file "${CONFIG_PATH}"
save_file "${SERVICE_PATH}"
save_file "${KEY_PATH}"

# The first installation has no updater yet that could undo it after a power loss.
# So put the updater and its boot unit in place before any other file changes.
ADDED=()
prepare_recovery() {
  if [[ ! -e "${UPDATER_PATH}" ]]; then
    ADDED+=("${UPDATER_PATH}")
    replace_file "${UPDATER_PATH}" "${STAGE}/pve-sensors-update.py" 0755
  fi
  if [[ ! -e "${RECOVER_PATH}" ]]; then
    ADDED+=("${RECOVER_PATH}")
    replace_file "${RECOVER_PATH}" "${STAGE}/${RECOVER_UNIT}" 0644
  fi
  systemctl daemon-reload
  # Does nothing without an interrupted update.
  systemctl enable "${RECOVER_UNIT}" >/dev/null
}
remove_recovery() {
  # Still needed if the update could not be undone.
  if ((${#ADDED[@]} == 0)) || [[ -e "${PENDING_PATH}" ]]; then return; fi
  systemctl disable "${RECOVER_UNIT}" >/dev/null 2>&1 || true
  rm -f -- "${ADDED[@]}"
}

undo_installation() {
  trap '' HUP INT TERM
  trap cleanup EXIT
  set +e
  echo "Restoring the previous configuration..." >&2
  restore_file "${CONFIG_PATH}"
  restore_file "${SERVICE_PATH}"
  restore_file "${KEY_PATH}"
  remove_recovery
  if [[ -e "${SERVICE_PATH}" ]]; then
    systemctl daemon-reload || true
    systemctl restart pve-sensors.service || true
  else
    systemctl disable --now pve-sensors.service >/dev/null 2>&1 || true
    systemctl daemon-reload || true
  fi
  cleanup
}
trap undo_installation EXIT

install -d -m 0755 "${CONFIG_DIR}" /usr/local/sbin
# Set only ALLOWED_IPS and AUTO_UPDATE, keep every other line (e.g. SMART_*).
python3 - "${CONFIG_PATH}" "${ALLOWED_IPS}" "${AUTO_UPDATE}" >"${STAGE}/sidecar.conf" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
values = {"ALLOWED_IPS": sys.argv[2], "AUTO_UPDATE": sys.argv[3]}
lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
lines = [line for line in lines if line.strip().split("=", 1)[0].strip() not in values]
lines.extend(f"{key}={value}" for key, value in values.items())
sys.stdout.reconfigure(encoding="utf-8")
print("\n".join(lines))
PY
replace_file "${CONFIG_PATH}" "${STAGE}/sidecar.conf" 0644

cat >"${STAGE}/pve-sensors.service" <<'EOF'
[Unit]
Description=PVE Sensors API
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /usr/local/bin/pve-sensors-api.py
Restart=always
RestartSec=10s

NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full

[Install]
WantedBy=multi-user.target
EOF
replace_file "${SERVICE_PATH}" "${STAGE}/pve-sensors.service" 0644

systemctl daemon-reload
systemctl enable pve-sensors.service >/dev/null

if ((SIGNED)); then
  if [[ ! -e "${KEY_PATH}" ]]; then replace_file "${KEY_PATH}" "${STAGE}/key.pem" 0644; fi
  # A signal must not undo files here while the updater still installs others.
  # The updater ignores these signals as well and finishes or rolls back.
  trap '' HUP INT TERM
  prepare_recovery
  echo "Installing and verifying the Sidecar..."
  # The updater of the new release installs all files, checks the running
  # service and rolls everything back if it does not work.
  if ! python3 -I "${STAGE}/pve-sensors-update.py" --install-from "${STAGE}" --lock-fd 9; then
    fail "the Sidecar was not installed, see the messages above."
  fi
else
  STAGED_SIDECAR="$(mktemp "${SIDECAR_PATH}.XXXXXX")"
  cat -- "${STAGE}/pve-sensors-api.py" >"${STAGED_SIDECAR}"
  if [[ -e "${SIDECAR_PATH}" ]]; then
    # Keep permissions and ownership an administrator may have restricted.
    chmod --reference="${SIDECAR_PATH}" "${STAGED_SIDECAR}"
    chown --reference="${SIDECAR_PATH}" "${STAGED_SIDECAR}"
  else
    chmod 0755 "${STAGED_SIDECAR}"
  fi
  mv -f -- "${STAGED_SIDECAR}" "${SIDECAR_PATH}"
  systemctl restart pve-sensors.service
  EXPECTED_VERSION="$(python3 "${SIDECAR_PATH}" --version)"

  running_version() {
    curl -s --noproxy '*' --max-time 3 --max-redirs 0 'http://127.0.0.1:9000/health?compat=1' \
      | python3 -c 'import json, sys; print(json.load(sys.stdin).get("version", ""))' 2>/dev/null || true
  }

  restart_count() {
    systemctl show -p NRestarts --value pve-sensors.service 2>/dev/null || true
  }

  sidecar_healthy() {
    systemctl is-active --quiet pve-sensors.service && [[ "$(running_version)" == "${EXPECTED_VERSION}" ]]
  }

  # The running service must report the installed version and stay up for a
  # short stability window, the same check the updater uses.
  sidecar_verified() {
    local i restarts
    for ((i = 0; i < 30; i++)); do
      if sidecar_healthy; then
        restarts="$(restart_count)"
        sleep 10
        sidecar_healthy && [[ -n "${restarts}" && "$(restart_count)" == "${restarts}" ]]
        return
      fi
      sleep 1
    done
    return 1
  }

  echo "Verifying the running Sidecar..."
  if ! sidecar_verified; then
    trap cleanup EXIT
    echo "Sidecar did not start or does not report version ${EXPECTED_VERSION}."
    systemctl --no-pager -l status pve-sensors.service || true
    exit 1
  fi
fi
# From here on the Sidecar runs. Problems with the options do not undo it.
trap cleanup EXIT
trap - HUP INT TERM

SIDECAR_VERSION="$(python3 "${SIDECAR_PATH}" --version)"
CONTROL_OK=1
STILL_ON=()
if ((SIGNED)); then
  if [[ "${AUTO_UPDATE}" == "true" ]]; then
    systemctl enable --now pve-sensors-update.timer >/dev/null
  else
    systemctl disable --now pve-sensors-update.timer >/dev/null 2>&1 || true
  fi

  enable_remote_updates() {
    if ! getent passwd "${CONTROL_USER}" >/dev/null; then
      useradd --system --user-group --no-create-home --home-dir /nonexistent \
        --shell /usr/sbin/nologin "${CONTROL_USER}" || return 1
    fi
    python3 "${CONTROL_SETUP_PATH}" configure --address "${NODE_ADDRESS}" --port "${CONTROL_PORT}" \
      || return 1
    systemctl enable "${CONTROL_UNITS[@]}" >/dev/null || return 1
    systemctl restart "${CONTROL_UNITS[@]}" || return 1
    sleep 2
    systemctl is-active --quiet pve-sensors-control.service
  }

  if [[ "${REMOTE_UPDATE}" == "true" ]]; then
    enable_remote_updates || CONTROL_OK=0
  fi
  if [[ "${REMOTE_UPDATE}" != "true" || ${CONTROL_OK} -eq 0 ]]; then
    systemctl disable --now "${CONTROL_UNITS[@]}" >/dev/null 2>&1 || true
    # Never report this as off while the node still takes requests.
    for unit in "${CONTROL_UNITS[@]}"; do
      if systemctl is-active --quiet "${unit}" || systemctl is-enabled --quiet "${unit}" 2>/dev/null; then
        STILL_ON+=("${unit}")
      fi
    done
  fi
fi

echo
echo "Sidecar installed/updated successfully."
echo "Allowed IP(s): ${ALLOWED_IPS}"
echo "Listening port: 9000"
echo "Sidecar version: ${SIDECAR_VERSION}"
if ((SIGNED)); then
  echo "Automatic updates: ${AUTO_UPDATE}"
  echo "Updates from Home Assistant: ${REMOTE_UPDATE}"
fi
if ((${#STILL_ON[@]})); then
  echo
  fail "updates from Home Assistant could not be turned off. Run: systemctl disable --now ${STILL_ON[*]}"
fi
if ((CONTROL_OK == 0)); then
  echo
  fail "updates from Home Assistant could not be enabled and stay off. Monitoring is not affected."
fi
if [[ "${REMOTE_UPDATE}" == "true" ]]; then
  echo
  if [[ "${CURRENT_PORT}" == "${CONTROL_PORT}" && "${CURRENT_ADDRESS}" == "${NODE_ADDRESS}" ]]; then
    echo "An existing pairing with Home Assistant stays valid. For a new pairing code run:"
    echo "  pve-sensors-control-setup pair"
  else
    echo "Pair Home Assistant within 10 minutes: open the options of the Proxmox VE entry,"
    echo "choose the Sidecar updater and paste this one-time code:"
    echo
    python3 "${CONTROL_SETUP_PATH}" pair
    echo
    echo "New code later: pve-sensors-control-setup pair"
  fi
fi
