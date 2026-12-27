"""One native update entity for each explicitly enrolled physical Sidecar."""

import asyncio
from datetime import timedelta
import logging
import time

from aiohttp import ClientError, ClientResponseError
from homeassistant.components.update import UpdateEntity, UpdateEntityFeature
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.event import async_track_time_interval
from .const import DOMAIN
from .sidecar_control import SidecarControlClient, request_number, sidecar_node_device
from .sidecar_owner import CONTROL_KEY, control_identity_owner
from .sidecar_releases import SidecarReleaseFeed

_LOGGER = logging.getLogger(__name__)

POLL_SECONDS = 5
# Home Assistant itself asks only every 15 minutes.
BUSY_POLL_INTERVAL = timedelta(seconds=30)
# The node may first wait 5 minutes for another updater run, then download,
# restart and check the Sidecar, and undo everything if that check fails.
INSTALL_TIMEOUT_SECONDS = 15 * 60
CONTROL_ERRORS = (ClientError, TimeoutError, ValueError)


async def async_setup_entry(hass, entry, async_add_entities):
    platform = entry.data.get("platform_type")
    if platform == "PVE":
        control = entry.data.get(CONTROL_KEY)
        if not control:
            return
        try:
            owner = control_identity_owner(hass, control["id"])
        except ValueError:
            old_id, new_id = hass.data.get(DOMAIN, {}).get(
                "_sidecar_owner_handoff", {},
            ).get(control["id"], (None, None))
            old = hass.config_entries.async_get_entry(old_id) if old_id else None
            if (new_id != entry.entry_id or old is None
                    or old.data.get("platform_type") != "SIDECAR"
                    or old.data.get("sidecar_control_id") != control["id"]):
                _LOGGER.error("Ambiguous Sidecar control identity; update entity not loaded")
                return
            try:
                owner = control_identity_owner(hass, control["id"], exclude=(old_id,))
            except ValueError:
                _LOGGER.error("Ambiguous Sidecar control identity; update entity not loaded")
                return
        except (KeyError, TypeError):
            _LOGGER.error("Invalid Sidecar control identity; update entity not loaded")
            return
        if owner is None or owner.entry_id != entry.entry_id:
            _LOGGER.error("Sidecar control belongs to another entry; update entity not loaded")
            return
        node_device = sidecar_node_device(hass, entry.entry_id)
        if node_device is None:
            _LOGGER.error("Paired PVE node device is unavailable; Sidecar update entity not loaded")
            return
        runtime = hass.data[DOMAIN]
        feed = runtime.get("_sidecar_release_feed")
        if feed is None:
            feed = SidecarReleaseFeed(hass)
            runtime["_sidecar_release_feed"] = feed
        client = SidecarControlClient(
            hass, control["host"], control["fingerprint"], control["secret"],
            port=control.get("port", 9443), ca_pem=control.get("ca_pem"),
        )
    elif platform == "SIDECAR":
        runtime = hass.data[DOMAIN][entry.entry_id]
        client, feed = runtime["client"], runtime["feed"]
        node_device = None
    else:
        return
    async_add_entities(
        [SidecarControlUpdate(entry, client, feed, node_device)],
        update_before_add=True,
    )


class SidecarControlUpdate(UpdateEntity):
    _attr_has_entity_name = True
    _attr_translation_key = "sidecar_control"
    _attr_icon = "mdi:package-up"
    _attr_supported_features = UpdateEntityFeature.INSTALL | UpdateEntityFeature.PROGRESS

    def __init__(self, entry, client, feed, node_device=None):
        self.client = client
        self.feed = feed
        control = entry.data.get(CONTROL_KEY)
        self.identity = control["id"] if control else entry.data["sidecar_control_id"]
        host = control["host"] if control else entry.data["host"]
        self._attr_unique_id = f"sidecar_control_{self.identity}_update"
        self.device_entry = node_device
        self._attr_device_info = None if node_device else {
            "identifiers": {(DOMAIN, f"sidecar_control_{self.identity}")},
            "name": f"Sidecar Update: {host}",
            "manufacturer": "Proxmox Extended Sensors",
            "model": "Sidecar Update Control",
        }
        self._attr_installed_version = None
        self._attr_available = False
        self._status = {}
        self._node_busy = False
        self._follow_until = 0
        self._installing = False
        self._problem = None

    @property
    def in_progress(self):
        return self._installing or self._node_busy

    @property
    def latest_version(self):
        latest = self.feed.latest_version
        installed = self.installed_version
        if installed and latest:
            try:
                if tuple(map(int, installed.split("."))) > tuple(map(int, latest.split("."))):
                    return installed
            except ValueError:
                pass
        return latest

    @property
    def extra_state_attributes(self):
        return {
            f"update_{key}": self._status[key]
            for key in ("status", "reason") if self._status.get(key)
        }

    async def async_added_to_hass(self):
        await super().async_added_to_hass()
        self.async_on_remove(self.feed.subscribe(self.async_write_ha_state))
        self.async_on_remove(async_track_time_interval(
            self.hass, self._async_follow_node, BUSY_POLL_INTERVAL))

    async def _async_follow_node(self, _now):
        """Show the end of an update that this entity did not start. The update may
        restart the control service, so a failed request does not end this."""
        if self._follow_until and not self._installing:
            if time.monotonic() >= self._follow_until:
                self._follow_until = 0  # one last look
            await self.async_update_ha_state(True)

    async def _async_read_status(self):
        status = await self.client.async_status()
        updated_at = status.get("updated_at")
        self._status = {
            "status": status.get("state"),
            "reason": status.get("reason"),
            "updated_at": updated_at if isinstance(updated_at, (int, float)) else 0,
            "requested": request_number(status.get("requested")),
        }
        # Both times come from the node, so its clock may differ from ours. A
        # killed updater never leaves "installing"; do not wait for it forever.
        age = self.client.server_time - self._status["updated_at"]
        self._node_busy = (self._status["status"] in ("checking", "installing")
                           and age < INSTALL_TIMEOUT_SECONDS)
        self._follow_until = (
            time.monotonic() + INSTALL_TIMEOUT_SECONDS - age if self._node_busy else 0)

    async def async_update(self):
        try:
            info = await self.client.async_info()
            if info.get("id") != self.identity or info.get("protocol") != 1:
                raise ValueError("Sidecar control identity or protocol changed")
            await self._async_read_status()
        except CONTROL_ERRORS as err:
            self._report_problem(_describe(err))
            if not self._installing:
                self._attr_available = False
                self._node_busy = False
            return
        self._report_problem(None)
        self._attr_available = True
        try:
            self._attr_installed_version = await self.client.async_monitor_version()
        except CONTROL_ERRORS:
            # The Sidecar itself is down, which an update may repair: stay
            # available. During an update it only restarts.
            if not self.in_progress:
                self._attr_installed_version = None

    def _report_problem(self, problem):
        if problem and problem != self._problem:
            _LOGGER.warning("Sidecar update control is unavailable: %s", problem)
        elif self._problem and not problem:
            _LOGGER.info("Sidecar update control is available again")
        self._problem = problem

    async def async_install(self, version, backup, **kwargs):
        self._installing = True
        self.async_write_ha_state()
        try:
            await self._async_install()
        finally:
            self._installing = False
            await self.async_update()

    async def _async_install(self):
        try:
            await self._async_read_status()
            before = self._status
            request = await self.client.async_install()
        except CONTROL_ERRORS as err:
            raise _error("sidecar_unreachable", reason=_describe(err)) from err

        started = False
        deadline = time.monotonic() + INSTALL_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            await asyncio.sleep(POLL_SECONDS)
            try:
                await self._async_read_status()
            except CONTROL_ERRORS as err:
                # An update also replaces and restarts the control service.
                _LOGGER.debug("Waiting for the Sidecar update control: %s", _describe(err))
                continue
            state = self._status["status"]
            if self._status == before:
                continue
            # A later run may already have replaced the result of this request.
            started = started or self._status["requested"] >= request
            if not started:
                continue  # the result of an earlier request or of the daily run
            if state in ("checking", "installing", "unknown", None):
                continue
            if state in ("installed", "current"):
                return
            raise _error(
                f"sidecar_update_{state}" if state in ("rolled_back", "rollback_failed")
                else "sidecar_update_failed",
                reason=self._status["reason"] or state,
            )
        raise _error("sidecar_update_timeout", minutes=str(INSTALL_TIMEOUT_SECONDS // 60))


def _describe(err):
    if isinstance(err, ClientResponseError):
        return f"HTTP {err.status}"
    return type(err).__name__


def _error(key, **placeholders):
    return HomeAssistantError(
        translation_domain=DOMAIN, translation_key=key, translation_placeholders=placeholders,
    )
