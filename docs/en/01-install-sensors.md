# 🌡️ Step 1: Hardware Sensors and Sidecar Setup

This guide prepares a Proxmox VE node so **Proxmox Extended Sensors V5** can read hardware information that is not exposed by the standard Proxmox API.

The hardware sidecar is used for data such as temperatures, memory information, mounted disks and SMART details. V5 also exposes a **Sidecar Status** diagnostic entity so Home Assistant can report whether these endpoints are healthy.

---

## 1. Install the required packages

Install the hardware and SMART utilities on the Proxmox host:

```bash
apt update && apt install lm-sensors smartmontools -y
```

- **lm-sensors** → CPU, motherboard, chipset, VRM, fan and other supported sensor data
- **smartmontools** → SMART information for HDD, SSD and supported NVMe devices

---

## 2. Detect hardware sensors

Run:

```bash
sensors-detect
```

Follow the wizard and enable the modules appropriate for your hardware.

> [!CAUTION]
> At the end of `sensors-detect`, read the prompt carefully. If it asks whether detected modules should be added to `/etc/modules`, make sure the required modules are saved so they also load after reboot.

---

## 3. Verify `lm-sensors`

Run:

```bash
sensors
```

You should see the sensors exposed by your hardware and kernel drivers.

If your Intel system uses `coretemp` and it has not loaded automatically, you can test it with:

```bash
modprobe coretemp
sensors
```

Do not force `coretemp` on systems that use a different hardware sensor driver.

---

## 4. Install the Sidecar

Run the following command on each PVE/PBS host where you want to install the Hardware Sidecar:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Javisen/proxmox_sensors/main/scripts/install-sidecar.sh)
```

During installation, you will be prompted to enter the IP address(es) of your Home Assistant instance(s). Multiple IP addresses can be entered separated by commas.

Only the specified IP addresses will be allowed to access the Hardware Sidecar.

> **Note:** If the Sidecar is already installed, run the same command again to update the existing installation and configure the authorized Home Assistant IP addresses.

The installer installs `lm-sensors` if it is missing and keeps the existing Sidecar configuration while updating the allowed IP list. SMART still requires `smartmontools` as described above.

### Optional updates

The installer asks two questions. Both options are **disabled by default**, and rerunning the installer suggests your previous answers:

- **Automatic updates**: the node checks for a new release once a day at a random time.
- **Updates from Home Assistant**: adds a Sidecar update entity with an install button to the node device in Home Assistant, see [below](#updates-from-home-assistant).

They need Proxmox VE 8 or PBS 3 or newer (OpenSSL 3). Both are offered as soon as the project has published its first signed release. Until then the installer sets up monitoring only.

Both use the same updater, `/usr/local/sbin/pve-sensors-update`. It:

- installs only the release described by the [official release manifest](https://github.com/Javisen/proxmox_sensors/blob/main/scripts/sidecar-update-manifest.json), which must carry a valid signature of the release key, and never downgrades. A Sidecar whose version it doesn't recognise (e.g. a development build) is left alone;
- verifies the SHA-256 of every file before it changes anything;
- updates the whole package together: the monitoring API, the updater itself, the optional HTTPS service and their systemd units. Missing or changed files are repaired;
- keeps `sidecar.conf` and `pve-sensors.service` unchanged;
- restarts the Sidecar and checks that it reports the new version and keeps running for 15 seconds without restarting. If it doesn't, all files are restored from `/var/lib/pve-sensors-update/backup/`;
- finishes or undoes an update that was interrupted (e.g. by a reboot) at the next boot or the next run, including the first installation;
- doesn't install a release again that failed on this node. Every daily run then ends with `1` until a different release is published, so the problem stays visible. `--force` and the button in Home Assistant retry it.

The monitoring API never updates itself. The update runs in the separate `pve-sensors-update.service`, which may write to `/usr/local/bin`, `/usr/local/sbin` and `/etc/systemd/system`. To check the running version after an update, the updater queries `GET /health?compat=1` from the node itself. This is the only request the Sidecar accepts from a loopback address (`127.0.0.0/8`) without listing it in `ALLOWED_IPS`. It returns only the version and capabilities and does not read sensors or disks.

Useful commands:

```bash
pve-sensors-update --check   # report the state, change nothing (exit 0 also when an update is available or pending)
pve-sensors-update --force   # update now, even if disabled; also retries a release that failed before
pve-sensors-update --resume  # only finish or undo an interrupted update
journalctl -u pve-sensors-update.service   # update log
systemctl list-timers pve-sensors-update.timer   # next scheduled run
```

Exit codes: `0` up to date, updated, or a non-release build left alone; `1` update aborted (e.g. invalid signature, checksum mismatch) or rolled back; `2` rollback failed, or files were changed by hand during an update (the next run tries again; run the installer to repair the node); `3` temporary problem such as an unreachable release source or an installer run in progress (retried on the next run, not reported as a failure). If the release source stays unreachable for 7 runs in a row, the run ends with `1` so the problem shows up in `systemctl --failed`. `--check` only inspects: its exit `0` means the check worked, not that the Sidecar is up to date. Read its output for that.

The updater keeps its state (backup, rejected releases, an interrupted update) in `/var/lib/pve-sensors-update/`, readable by root only. The installer also replaces a development build or a release that failed before, and repairs an update that could be neither finished nor undone. It keeps a newer version and only applies your settings. To install the older stable release on purpose, delete `/usr/local/bin/pve-sensors-api.py` first.

**Proxy:** systemd services don't read proxy settings from apt or `/etc/environment`. If the node reaches the internet only through a proxy, add it to the update service:

```bash
systemctl edit pve-sensors-update.service
# [Service]
# Environment=https_proxy=http://proxy.example:3128
```

To turn an option on or off later, rerun the installer.

**Trust model:** releases are signed with a private key that is not stored in the repository. The installer saves the matching public key as `/etc/proxmox-sensors/update-public.pem` on its first run. From then on the node accepts only releases signed with that key, even if the repository were compromised. Running the installer itself always means trusting the repository, like any script you run from it. If the project ever announces a new key, delete that file and run the installer again. If you don't want to trust future releases automatically, leave automatic updates disabled.

### Updates from Home Assistant

If you enable this option, the installer starts a second service, `pve-sensors-control.service`, on port 9443 (you can choose another one). It is separate from monitoring on port 9000:

- HTTPS only, with a certificate that is created on the node and renewed automatically;
- answers only the addresses in `ALLOWED_IPS`, and at least one of them must be IPv4. The service itself listens on IPv4 only;
- runs without root rights and can only request an update. The updater alone decides what is installed;
- every request is authenticated with a secret that is exchanged once during pairing.

**Pair Home Assistant:**

1. The installer prints a one-time code that starts with `pes-sidecar://`. It is valid for 10 minutes.
2. In Home Assistant, open **Settings → Devices & services → Proxmox Extended Sensors**, open the options of the PVE entry of this node and choose **Pair Sidecar updater**. In the options of a CLUSTER entry, also select the node. A code from a node with a different name is refused. If several of your nodes have the same name, for example `pve`, make sure that you select the right one.
3. Paste the code.

The node device then has a **Sidecar update** entity. It shows a running update and, if one failed, the reason. The **Sidecar Update** sensor stays as it is.

```bash
pve-sensors-control-setup pair     # new one-time code
pve-sensors-control-setup rotate   # replace the secret; Home Assistant must be paired again
systemctl status pve-sensors-control.service
```

- **Entity unavailable** or the address of the node changed: run the installer again if needed, create a new code and choose **Renew Sidecar pairing** in the options.
- **Node reinstalled:** choose **Remove Sidecar pairing** first, then pair it again.
- **Stop using it:** remove the pairing in Home Assistant and rerun the installer with `n`.

PBS nodes can use automatic updates, but have no update entity in Home Assistant.

### Optional SMART scan settings

These settings control the shared basic SMART scan behind `/smart`, `/smart-extended` and the full `/health` report. `/smart-extended` may still make additional per-disk detail requests. Home Assistant only uses `/smart` when **physical disks** is turned off in the integration. With physical disks on (the default), each disk is read on its own through `/smart-disk` and these settings don't change anything.

To change one, add the line to `/etc/proxmox-sensors/sidecar.conf` and restart the Sidecar:

```bash
systemctl restart pve-sensors.service
```

Leave a setting out to use its default. Rerunning the installer keeps these lines. A bad value is logged and the default is used instead. `journalctl -u pve-sensors.service` shows the values in use at startup.

| Setting | Default | Allowed | What it does |
|---|---|---|---|
| `SMART_CACHE_SECONDS` | `300` | `0`-`86400` | How long a scan is reused. `0` turns caching off and every request scans live. |
| `SMART_BACKGROUND_REFRESH` | `off` | `on`/`off` | `on` rescans on a timer even when nothing asks. |
| `SMART_STANDBY_PROTECT` | `on` | `on`/`off` | Leaves spun-down disks asleep instead of waking them for a scan. |
| `SMART_FORCE_READ_HOURS` | `0` | `0`-`8760` | Wakes a sleeping disk for one read if it hasn't had one in this many hours. `0` never does. |
| `SMART_SCAN_WORKERS` | `2` | `1`-`8` | How many disks a scan reads at the same time. |

**`SMART_CACHE_SECONDS`**: a full scan reads every disk, which takes ~3s per SAS disk, so a 14-disk box needs ~40s. Without a cache every request pays that, and Home Assistant gives up after 15s. With the cache, a request gets the last scan immediately while it's younger than this value. Once it's past half this age, the next request also starts a new scan in the background. Past this age, a request waits up to 10s for a fresh scan, and gets the older data if the scan takes longer. Data older than three times this value is never served. The first request after a restart gets `SMART scan in progress` if the scan doesn't finish within 10s. A failed scan is retried after this many seconds.

**`SMART_BACKGROUND_REFRESH`**: with `off`, scans only run when something requests SMART data. With `on`, the Sidecar also rescans every `SMART_CACHE_SECONDS` by itself, so answers are always ready, but disks get read on a timer whether or not anything uses the data. Only worth it for large arrays polled through `/smart`. Ignored when `SMART_CACHE_SECONDS=0`.

**`SMART_STANDBY_PROTECT`**: discovers devices with `smartctl --scan` and checks each disk's power state before reading it. The protected scan never calls `--scan-open`, whose device probing can wake disks. A disk in standby is skipped and keeps its last data, marked with `"standby": true`. A disk that doesn't respond at all shows up without SMART data, not as asleep. Turn this off only if your disks never spin down; that setting allows `--scan-open` again. Some controllers may require explicit device probing to discover all disks, so verify the inventory on your hardware.

**`SMART_FORCE_READ_HOURS`**: a disk that stays asleep is never SMART-checked, so a disk that fails while spun down isn't noticed until something wakes it (normal I/O, a ZFS scrub, or this setting). `24` gives each sleeping disk one full read per day, counted from its last successful read, or from Sidecar startup if it hasn't been read yet. Only applies when `SMART_STANDBY_PROTECT` is on, and only when a scan runs.

**`SMART_SCAN_WORKERS`**: `1` reads disks one at a time. More workers make a scan faster on boxes with lots of disks, until the controller becomes the bottleneck. On boxes with spin-down, more workers can also wake more disks at once when a scan does read them. Start with the default of `2` and compare the scan duration only on hardware where a full SMART read is acceptable.

Each disk in the scan also includes `standby`, `last_read` (Unix time of its last real read) and `data_age_seconds`.

Example for a large SAS array that never spins down and is polled through `/smart`:

```ini
SMART_BACKGROUND_REFRESH=on
SMART_STANDBY_PROTECT=off
SMART_SCAN_WORKERS=4
```

## 5. Check the Sidecar

Check the status of the Sidecar service:

```bash
systemctl status pve-sensors.service
python3 /usr/local/bin/pve-sensors-api.py --version
```

The service should be shown as `active (running)`.
The version command prints the Sidecar's own version without starting the service or reading disks. Check the **Sidecar Status** sensor's version and compatibility attributes in Home Assistant after an update.

Each PVE node also has a **Sidecar Update** sensor in the Sensors section of its existing node device, beside Sidecar Status. Its state is **No** or **Yes**, with installed and latest stable versions as attributes. It compares the installed version with the latest stable Sidecar version in the [official release manifest](https://github.com/Javisen/proxmox_sensors/blob/main/scripts/sidecar-versions.json), using the locally known stable version as a fallback when the manifest is unavailable. The last valid remote version is retained if the manifest becomes unavailable. An unversioned Sidecar is shown as **Legacy** and reports **Yes** when a stable reference is known. A newer installed version never offers a downgrade. Availability is unknown only when the installed Sidecar version cannot be determined. To update a node, run the installer above or use one of the [optional updates](#optional-updates). Compatibility warnings remain in Home Assistant Repairs independently of update availability.
---

## 6. What V5 does when the sidecar fails

A temporary sidecar failure does not force all previously valid hardware entities to disappear immediately.

V5 preserves the last valid hardware data where possible and exposes one **Sidecar Status** sensor per PVE node with the state of:

- Memory
- Mounts
- Sensors
- SMART

Typical Sidecar Status states are:

- `ok`
- `degraded`
- `error`
- `unknown`

---

## ✔ Conclusion

Once `lm-sensors`, SMART support and `pve-sensors.service` are working, Home Assistant can obtain the additional hardware information supported by your Proxmox host.

Next: [02. Proxmox User and Permissions](02-proxmox-config.md)
