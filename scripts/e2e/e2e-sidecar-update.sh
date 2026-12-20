#!/usr/bin/env bash
# End-to-end test of the Sidecar auto-update on a real node (PR for #122).
#
# Uses the real updater from the feature commit. Only two constants are patched
# so it reads test manifests from the fork instead of the official repository:
#   MANIFEST_URL   -> e2e test manifest (branch e2e-sidecar-update)
#   CONFIG_PATH    -> optional test config (phase D), default unchanged
#   SIDECAR_URL_RE -> PetziAt/proxmox_sensors instead of Javisen/proxmox_sensors
# It runs in a transient unit with exactly the hardening of
# pve-sensors-update.service.
#
# Phases:
#   A  update installed Sidecar -> 1.2.0 (real feature build)  expect exit 0
#   B  update 1.2.0 -> 1.3.0 (intentionally broken build)      expect exit 1, rolled back to 1.2.0
#   C  --check against the 1.2.0 manifest                       expect exit 0, up to date
#   D  timer-style run (AUTO_UPDATE=true via a test config, no --force) against
#      the broken manifest again: expect exit 1, no reinstall, no service restart
#
# Afterwards the original Sidecar is restored and all test files are removed,
# also if the script aborts. KEEP=1 keeps Sidecar 1.2.0 installed instead.
# pve-sensors.service restarts several times: Home Assistant briefly loses the
# Sidecar (about 2 minutes in total).
set -euo pipefail

FORK_RAW="https://raw.githubusercontent.com/PetziAt/proxmox_sensors"
FEATURE_COMMIT="ea3d99bbd6349f34f313909b9e6a61fd19cb1e64"
MANIFESTS="${FORK_RAW}/e2e-sidecar-update/scripts/e2e"
UPDATER_URL="${FORK_RAW}/${FEATURE_COMMIT}/scripts/pve-sensors-update.py"

SIDECAR=/usr/local/bin/pve-sensors-api.py
SERVICE=pve-sensors.service
E2E_UPDATER=/usr/local/sbin/pve-sensors-update-e2e
STATE_DIR=/var/lib/pve-sensors-update
BACKUP_DIR="/root/pve-sensors-e2e-backup-$(date +%Y%m%d-%H%M%S)"
KEEP="${KEEP:-0}"

FAILED=0
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; FAILED=1; }
check() { if [[ "$1" == "$2" ]]; then pass "$3 ($1)"; else fail "$3: expected '$2', got '$1'"; fi; }

health_version() {
  curl -s --noproxy '*' --max-time 3 'http://127.0.0.1:9000/health?compat=1' \
    | python3 -c 'import json,sys; print(json.load(sys.stdin).get("version",""))' 2>/dev/null || true
}
file_version() { python3 "${SIDECAR}" --version 2>/dev/null || echo "?"; }

E2E_CONFIG=/run/pve-sensors-e2e.conf

run_updater() {  # $1 = manifest name (ok|broken), $2.. = updater args
  local manifest="$1"; shift
  echo "---- pve-sensors-update $* (manifest-${manifest}) ----"
  systemd-run --wait --pipe --collect --quiet \
    -p NoNewPrivileges=yes -p PrivateTmp=yes -p PrivateDevices=yes -p ProtectHome=yes \
    -p ProtectSystem=full -p ProtectKernelTunables=yes -p ProtectControlGroups=yes \
    -p "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6" \
    -p ReadWritePaths=/usr/local/bin -p StateDirectory=pve-sensors-update -p StateDirectoryMode=0700 \
    --setenv=E2E_MANIFEST_URL="${MANIFESTS}/manifest-${manifest}.json" \
    --setenv=E2E_CONFIG="${E2E_CONFIG_ACTIVE:-}" \
    /usr/bin/python3 "${E2E_UPDATER}" "$@"
}

restore() {
  local rc=$?
  echo
  echo "==== Cleanup ===="
  if [[ -f "${BACKUP_DIR}/pve-sensors-api.py" && "${KEEP}" != "1" ]]; then
    install -m 0755 "${BACKUP_DIR}/pve-sensors-api.py" "${SIDECAR}"
    systemctl reset-failed "${SERVICE}" || true
    systemctl restart "${SERVICE}"
    sleep 3
    echo "Restored original Sidecar: $(file_version), service $(systemctl is-active "${SERVICE}" || true)"
  elif [[ "${KEEP}" == "1" ]]; then
    echo "KEEP=1: Sidecar $(file_version) stays installed"
  fi
  rm -f -- "${E2E_UPDATER}" "${E2E_CONFIG}"
  rm -rf -- "${STATE_DIR}"
  rm -f -- /run/pve-sensors-update.lock
  echo "Removed test updater and ${STATE_DIR}. Backup kept in ${BACKUP_DIR}"
  if [[ ${rc} -ne 0 ]]; then
    echo "Aborted with exit code ${rc}"
  fi
}

# ---- preconditions -----------------------------------------------------------
[[ ${EUID} -eq 0 ]] || { echo "Run as root." >&2; exit 1; }
systemctl is-active --quiet "${SERVICE}" || { echo "${SERVICE} is not active, aborting." >&2; exit 1; }
for path in "${STATE_DIR}" /usr/local/sbin/pve-sensors-update "${E2E_UPDATER}"; do
  [[ ! -e "${path}" ]] || { echo "${path} exists: real updater installed? Aborting." >&2; exit 1; }
done

echo "Node: $(hostname), $(systemctl --version | head -1)"
echo "Installed Sidecar before test: $(file_version)"

mkdir -p "${BACKUP_DIR}"
cp -a "${SIDECAR}" "${BACKUP_DIR}/"
cp -a /etc/proxmox-sensors/sidecar.conf "${BACKUP_DIR}/" 2>/dev/null || true
CONF_SUM="$(sha256sum /etc/proxmox-sensors/sidecar.conf | cut -d' ' -f1)"
UNIT_SUM="$(sha256sum /etc/systemd/system/${SERVICE} | cut -d' ' -f1)"
trap restore EXIT

# ---- test updater ------------------------------------------------------------
curl -fsSL "${UPDATER_URL}" -o "${E2E_UPDATER}.tmp"
python3 - "${E2E_UPDATER}.tmp" <<'PY'
import sys
path = sys.argv[1]
s = open(path).read()
old_manifest = '''MANIFEST_URL = (
    "https://raw.githubusercontent.com/Javisen/proxmox_sensors/"
    "main/scripts/sidecar-versions.json"
)'''
old_regex = 'r"https://raw\\.githubusercontent\\.com/Javisen/proxmox_sensors/"'
old_config = 'CONFIG_PATH = "/etc/proxmox-sensors/sidecar.conf"'
assert s.count(old_manifest) == 1 and s.count(old_regex) == 1 and s.count(old_config) == 1, \
    "updater layout changed"
s = s.replace(old_config, 'CONFIG_PATH = os.environ.get("E2E_CONFIG") or "/etc/proxmox-sensors/sidecar.conf"  # E2E')
s = s.replace(old_manifest, 'MANIFEST_URL = os.environ["E2E_MANIFEST_URL"]  # E2E TEST COPY')
s = s.replace(old_regex, 'r"https://raw\\.githubusercontent\\.com/PetziAt/proxmox_sensors/"')
open(path, "w").write(s)
PY
install -m 0755 "${E2E_UPDATER}.tmp" "${E2E_UPDATER}" && rm -f "${E2E_UPDATER}.tmp"

# ---- phase A: real update -----------------------------------------------------
echo; echo "==== Phase A: update to 1.2.0 ===="
rc=0; run_updater ok --force || rc=$?
check "${rc}" 0 "A exit code"
check "$(file_version)" 1.2.0 "A installed file"
check "$(health_version)" 1.2.0 "A running service via loopback"
check "$(systemctl is-active "${SERVICE}" || true)" active "A service state"
check "$(cmp -s "${STATE_DIR}/pve-sensors-api.py.bak" "${BACKUP_DIR}/pve-sensors-api.py" && echo same)" same "A backup = original"
check "$(stat -c %a "${STATE_DIR}/pve-sensors-api.py.bak")" 600 "A backup mode"
check "$(stat -c %a "${STATE_DIR}")" 700 "A state directory mode"
check "$(stat -c %a /run/pve-sensors-update.lock)" 600 "A lock file mode"
check "$([[ -e ${STATE_DIR}/pending ]] && echo present || echo absent)" absent "A pending marker"

# ---- phase B: broken build, rollback ------------------------------------------
echo; echo "==== Phase B: broken 1.3.0, expect rollback ===="
rc=0; run_updater broken --force || rc=$?
check "${rc}" 1 "B exit code (rolled back)"
check "$(file_version)" 1.2.0 "B installed file after rollback"
check "$(health_version)" 1.2.0 "B running service via loopback"
check "$(systemctl is-active "${SERVICE}" || true)" active "B service state"
check "$([[ -e ${STATE_DIR}/pending ]] && echo present || echo absent)" absent "B pending marker"

# ---- phase C: up to date -------------------------------------------------------
echo; echo "==== Phase C: --check, expect up to date ===="
rc=0; out="$(run_updater ok --check 2>&1)" || rc=$?
echo "${out}"
check "${rc}" 0 "C exit code"
check "$(grep -c 'is up to date' <<<"${out}")" 1 "C reports up to date"

# ---- phase D: rejected release is not reinstalled ----------------------------
echo; echo "==== Phase D: timer-style run, broken release again, expect no reinstall ===="
check "$([[ -e ${STATE_DIR}/rejected ]] && echo present || echo absent)" present "D rejected record after B"
printf 'AUTO_UPDATE=true\n' > "${E2E_CONFIG}"
STARTED_BEFORE="$(systemctl show -p ActiveEnterTimestampMonotonic --value "${SERVICE}")"
rc=0; E2E_CONFIG_ACTIVE="${E2E_CONFIG}" run_updater broken || rc=$?
check "${rc}" 1 "D exit code (rejected, not installed)"
check "$(systemctl show -p ActiveEnterTimestampMonotonic --value "${SERVICE}")" "${STARTED_BEFORE}" "D service not restarted"
check "$(file_version)" 1.2.0 "D installed file unchanged"
check "$(health_version)" 1.2.0 "D running service via loopback"

# ---- untouched configuration ---------------------------------------------------
echo
check "$(sha256sum /etc/proxmox-sensors/sidecar.conf | cut -d' ' -f1)" "${CONF_SUM}" "sidecar.conf unchanged"
check "$(sha256sum /etc/systemd/system/${SERVICE} | cut -d' ' -f1)" "${UNIT_SUM}" "${SERVICE} unit unchanged"
check "$(ls /usr/local/bin/.pve-sensors-api.* 2>/dev/null | wc -l)" 0 "no temp files left"

echo
if [[ ${FAILED} -eq 0 ]]; then echo "RESULT: all checks passed"; else echo "RESULT: some checks FAILED"; fi
exit "${FAILED}"
