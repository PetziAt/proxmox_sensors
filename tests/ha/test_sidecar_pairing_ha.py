"""Pair and update against the real node service, in a real Home Assistant core.

python -m pytest -q tests/ha/test_sidecar_pairing_ha.py

Real: config entries, options flow, registries, the update platform, TLS and
pve-sensors-control. Replaced: the Proxmox connection and the root updater,
whose status file the tests write.
"""

import asyncio
from datetime import timedelta
import importlib.util
import json
import os
import socket
import threading
import time
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from unittest.mock import patch
import uuid

import pytest
import pytest_asyncio
from aiohttp import ClientSession
from homeassistant import config_entries, loader
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import frame
from homeassistant.setup import async_setup_component

import custom_components.proxmox_sensors as integration
from custom_components.proxmox_sensors import options_flow, sidecar_control, update
from custom_components.proxmox_sensors.const import DOMAIN
from custom_components.proxmox_sensors.logic.pve_local_identity import (
    node_device_identifier, pve_local_identity_context,
)
from custom_components.proxmox_sensors.sidecar_owner import CONTROL_KEY

ROOT = Path(__file__).parents[2]
OPTIONS = {"selected_vms": ["100"], "enable_cluster": False}


def load_script(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Node:
    """The HTTPS service of one Proxmox node on a loopback port."""

    def __init__(self, path):
        path.mkdir()
        self.setup = load_script("pve-sensors-control-setup")
        self.setup.CONTROL_DIR = str(path / "control")
        self.setup.CA_DIR = str(path / "ca")
        self.setup.RUNTIME_DIR = str(path / "run")
        self.setup.account = lambda: (os.geteuid(), os.getegid())
        (path / "run").mkdir(mode=0o700)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        self.setup.make_directory(self.setup.CA_DIR, 0o700, os.getegid())
        self.setup.configure("127.0.0.1", self.port)
        self.service = load_script("pve-sensors-control")
        for attribute, name in (("CONFIG_PATH", "control/control.json"), ("SECRET_PATH", "control/auth.key"),
                                ("SERVER_PEM_PATH", "control/server.pem"), ("CA_CERT_PATH", "control/ca.pem"),
                                ("PAIR_PATH", "run/pair.json"), ("REQUEST_PATH", "run/request"),
                                ("STATUS_PATH", "status.json"), ("MONITOR_CONFIG_PATH", "sidecar.conf")):
            setattr(self.service, attribute, str(path / name))
        self.service.REQUESTS_PER_MINUTE = 10000
        self.service.os = SimpleNamespace(**{**vars(os), "uname": lambda: SimpleNamespace(nodename=self.hostname)})
        self.hostname = "pve1.example"
        (path / "sidecar.conf").write_text('ALLOWED_IPS="127.0.0.1"\n')
        self.request = path / "run/request"
        self.status_file = path / "status.json"
        self.id = json.loads((path / "control/control.json").read_text())["id"]
        self.start()

    def start(self):
        self.server = self.service.make_server("127.0.0.1")
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    def status(self, state, age=0, **details):
        temporary = self.status_file.with_suffix(".new")
        temporary.write_text(json.dumps(
            {"state": state, "updated_at": time.time() - age, **details}))
        temporary.replace(self.status_file)


@pytest.fixture
def node(tmp_path):
    node = Node(tmp_path / "node")
    yield node
    node.stop()


@pytest_asyncio.fixture
async def hass(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    (config / "custom_components").symlink_to(ROOT / "custom_components")
    hass = HomeAssistant(str(config))
    hass.config_entries = config_entries.ConfigEntries(hass, {})
    await hass.config_entries.async_initialize()
    loader.async_setup(hass)
    frame.async_setup(hass)
    hass.config.skip_pip = True
    dr.async_setup(hass)
    await dr.async_load(hass, load_empty=True)
    await er.async_load(hass, load_empty=True)
    await async_setup_component(hass, "homeassistant", {})
    hass.data[DOMAIN] = {"_sidecar_release_feed": SimpleNamespace(
        latest_version="1.3.0", subscribe=lambda _callback: lambda: None)}
    versions = SimpleNamespace(installed="1.2.0")
    hass.versions = versions

    async def setup_entry(hass, entry):
        if entry.data["platform_type"] == "SIDECAR":
            return await integration._async_setup_sidecar_control_entry(hass, entry)
        hass.data[DOMAIN][entry.entry_id] = {}
        await hass.config_entries.async_forward_entry_setups(entry, ["update"])
        return True

    async def unload_entry(hass, entry):
        return await hass.config_entries.async_unload_platforms(entry, ["update"])

    async def monitor_version(_self):
        if versions.installed is None:
            raise TimeoutError
        return versions.installed

    async def setup(_hass, _config):
        return True

    hass.config.components.add("http")  # a dependency that is not used here
    # The shared session needs Home Assistant's network and mDNS components.
    session = ClientSession()
    with patch.object(sidecar_control, "async_get_clientsession", return_value=session), \
         patch.object(integration, "async_setup_entry", setup_entry), \
         patch.object(integration, "async_unload_entry", unload_entry), \
         patch.object(integration, "async_setup", setup), \
         patch.object(sidecar_control.SidecarControlClient, "async_monitor_version", monitor_version), \
         patch.object(update, "POLL_SECONDS", 0.02):
        yield hass
        await session.close()
        await hass.async_stop(force=True)


async def add_entry(hass, name="pve1", platform="PVE", data=None):
    entry = config_entries.ConfigEntry(
        data={"node": name, "platform_type": platform, "host": "192.0.2.20", "server_id": "default",
              "pve_local_identity_version": 1, "pve_identity_id": str(uuid.uuid4()), **(data or {})},
        discovery_keys=MappingProxyType({}), domain=DOMAIN, minor_version=1, options=dict(OPTIONS),
        source=config_entries.SOURCE_USER, subentries_data=(), title=f"Test {name}",
        unique_id=None, version=3,
    )
    hass.config_entries._entries[entry.entry_id] = entry
    if platform == "PVE":
        dr.async_get(hass).async_get_or_create(
            config_entry_id=entry.entry_id, name=name,
            identifiers={(DOMAIN, node_device_identifier(pve_local_identity_context(entry), name))})
    assert await hass.config_entries.async_setup(entry.entry_id)
    return entry


async def run_step(hass, entry, step, user_input):
    flow = await hass.config_entries.options.async_init(entry.entry_id)
    assert flow["type"] == "menu"
    form = await hass.config_entries.options.async_configure(flow["flow_id"], {"next_step_id": step})
    assert form["type"] == "form" and form["step_id"] == step
    result = await hass.config_entries.options.async_configure(flow["flow_id"], user_input)
    await hass.async_block_till_done()
    return result


async def menu(hass, entry):
    flow = await hass.config_entries.options.async_init(entry.entry_id)
    hass.config_entries.options.async_abort(flow["flow_id"])
    return flow["menu_options"]


async def pair(hass, entry, node):
    return await run_step(hass, entry, "pair_sidecar", {"enrollment": node.setup.pair()})


def update_entity(hass, node):
    entity_id = er.async_get(hass).async_get_entity_id(
        "update", DOMAIN, f"sidecar_control_{node.id}_update")
    return entity_id and hass.data["entity_components"]["update"].get_entity(entity_id)


async def install(hass, entity):
    await hass.services.async_call("update", "install", {"entity_id": entity.entity_id}, blocking=True)


async def act_as_updater(node, *states):
    """Consume the request like the node's updater and report STATES."""
    while not node.request.exists():
        await asyncio.sleep(0.01)
    number = str(node.request.stat().st_mtime_ns)
    node.request.unlink()
    for state, details in states:
        node.status(state, requested=number, **details)
        await asyncio.sleep(0.1)
    return number


@pytest.mark.asyncio
async def test_pairing_keeps_options_and_adds_one_entity_to_the_node(hass, node):
    entry = await add_entry(hass)
    node.status("current")
    assert await menu(hass, entry) == ["settings", "pair_sidecar"]
    result = await pair(hass, entry, node)
    assert result["type"] == "create_entry"
    assert dict(entry.options) == OPTIONS
    assert entry.data["host"] == "192.0.2.20"
    assert entry.data[CONTROL_KEY]["id"] == node.id
    assert len(hass.config_entries.async_entries(DOMAIN)) == 1

    entity = update_entity(hass, node)
    devices = dr.async_entries_for_config_entry(dr.async_get(hass), entry.entry_id)
    assert [entity.registry_entry.device_id] == [device.id for device in devices]
    state = hass.states.get(entity.entity_id)
    assert state.state == "on"
    assert state.attributes["installed_version"] == "1.2.0"
    assert state.attributes["latest_version"] == "1.3.0"
    assert state.attributes["update_status"] == "current"
    assert state.attributes["in_progress"] is False
    assert await menu(hass, entry) == ["settings", "renew_sidecar", "remove_sidecar"]


@pytest.mark.asyncio
async def test_renew_keeps_the_entity_and_rejects_another_sidecar(hass, node, tmp_path):
    entry = await add_entry(hass)
    await pair(hass, entry, node)
    entity_id = update_entity(hass, node).entity_id
    other = Node(tmp_path / "other")
    try:
        before = dict(entry.data)
        result = await run_step(hass, entry, "renew_sidecar", {"enrollment": other.setup.pair()})
        assert result["errors"] == {"base": "sidecar_identity_changed"}
        assert dict(entry.data) == before
    finally:
        other.stop()
    result = await run_step(hass, entry, "renew_sidecar", {"enrollment": node.setup.pair()})
    assert result["type"] == "create_entry"
    assert dict(entry.options) == OPTIONS
    assert update_entity(hass, node).entity_id == entity_id


@pytest.mark.asyncio
async def test_remove_allows_pairing_a_reinstalled_node(hass, node, tmp_path):
    entry = await add_entry(hass)
    await pair(hass, entry, node)
    result = await run_step(hass, entry, "remove_sidecar", {"confirm": False})
    assert result["type"] == "create_entry" and CONTROL_KEY in entry.data
    await run_step(hass, entry, "remove_sidecar", {"confirm": True})
    assert CONTROL_KEY not in entry.data
    assert dict(entry.options) == OPTIONS
    assert update_entity(hass, node) is None
    reinstalled = Node(tmp_path / "reinstalled")
    try:
        await pair(hass, entry, reinstalled)
        assert update_entity(hass, reinstalled) is not None
    finally:
        reinstalled.stop()


@pytest.mark.asyncio
async def test_failed_pairing_changes_nothing(hass, node):
    entry = await add_entry(hass)
    before = dict(entry.data)
    used = node.setup.pair()
    wrong_code = used.split("&code=")[0] + "&code=" + "x" * 32
    wrong_certificate = used.replace("fp=", "fp=" + "0" * 64)[:used.index("fp=") + 67] + "&code=" + "x" * 32
    for value, errors in (
        ("nonsense", {"enrollment": "invalid_enrollment"}),
        (wrong_certificate, {"base": "sidecar_pair_failed"}),
        (wrong_code, {"base": "sidecar_pair_failed"}),
    ):
        result = await run_step(hass, entry, "pair_sidecar", {"enrollment": value})
        assert result["errors"] == errors
        assert dict(entry.data) == before and dict(entry.options) == OPTIONS


@pytest.mark.asyncio
async def test_one_sidecar_cannot_be_paired_twice(hass, node):
    first, second = await add_entry(hass, "pve1"), await add_entry(hass, "pve2")
    await pair(hass, first, node)
    node.hostname = "pve2"
    result = await pair(hass, second, node)
    assert result["errors"] == {"base": "sidecar_already_paired"}
    assert CONTROL_KEY not in second.data


@pytest.mark.asyncio
async def test_code_of_another_node_is_refused_and_stays_valid(hass, node):
    first, second = await add_entry(hass, "pve1"), await add_entry(hass, "pve2")
    enrollment = node.setup.pair()
    result = await run_step(hass, second, "pair_sidecar", {"enrollment": enrollment})
    assert result["errors"] == {"base": "sidecar_wrong_node"}
    assert CONTROL_KEY not in second.data and dict(second.options) == OPTIONS
    result = await run_step(hass, first, "pair_sidecar", {"enrollment": enrollment})
    assert result["type"] == "create_entry" and first.data[CONTROL_KEY]["id"] == node.id


@pytest.mark.asyncio
async def test_cluster_entry_pairs_the_selected_node(hass, node):
    pve = await add_entry(hass)
    cluster = await add_entry(hass, "cluster", "CLUSTER")
    result = await run_step(hass, cluster, "pair_sidecar", {
        "enrollment": node.setup.pair(), "sidecar_node_entry_id": pve.entry_id})
    assert result["type"] == "create_entry"
    assert pve.data[CONTROL_KEY]["id"] == node.id
    assert CONTROL_KEY not in cluster.data
    assert dict(pve.options) == dict(cluster.options) == OPTIONS


@pytest.mark.asyncio
@pytest.mark.parametrize("platform", ["PBS", "PDM"])
async def test_other_servers_keep_their_form(hass, platform):
    entry = await add_entry(hass, platform=platform)
    flow = await hass.config_entries.options.async_init(entry.entry_id)
    assert flow["type"] == "form" and flow["step_id"] == "init"


@pytest.mark.asyncio
async def test_settings_form_of_a_cluster_still_saves(hass):
    entry = await add_entry(hass, "cluster", "CLUSTER")
    flow = await hass.config_entries.options.async_init(entry.entry_id)
    form = await hass.config_entries.options.async_configure(
        flow["flow_id"], {"next_step_id": "settings"})
    assert form["step_id"] == "init"
    result = await hass.config_entries.options.async_configure(flow["flow_id"], {"verify_ssl": True})
    assert result["type"] == "create_entry" and entry.data["verify_ssl"] is True


@pytest.mark.asyncio
async def test_install_follows_the_node_through_a_service_restart(hass, node):
    entry = await add_entry(hass)
    node.status("installed", age=60)  # result of an earlier update
    await pair(hass, entry, node)
    entity = update_entity(hass, node)
    seen = []

    async def updater():
        number = await act_as_updater(node, ("checking", {}), ("installing", {"target": "1.3.0"}))
        hass.versions.installed = None
        await hass.async_add_executor_job(node.stop)
        await asyncio.sleep(0.1)
        await entity.async_update_ha_state(True)  # the regular poll meanwhile
        seen.append(hass.states.get(entity.entity_id))
        node.status_file.unlink()  # /run is empty after a reboot
        await hass.async_add_executor_job(node.start)
        await asyncio.sleep(0.1)
        hass.versions.installed = "1.3.0"
        node.status("installed", version="1.3.0", requested=number)

    task = asyncio.create_task(updater())
    await install(hass, entity)
    await task
    assert seen[0].state == "on" and seen[0].attributes["in_progress"] is True
    state = hass.states.get(entity.entity_id)
    assert state.state == "off" and state.attributes["in_progress"] is False
    assert state.attributes["installed_version"] == "1.3.0"


@pytest.mark.asyncio
async def test_result_of_another_run_does_not_end_the_installation(hass, node):
    entry = await add_entry(hass)
    node.status("current", age=60)
    await pair(hass, entry, node)
    entity = update_entity(hass, node)
    # The daily run starts right before the click. Once Home Assistant has seen it,
    # the update entity refuses the click by itself.
    node.status("installing")

    async def runs():
        while not node.request.exists():
            await asyncio.sleep(0.01)
        node.status("installed")  # still the daily run, the request is waiting
        await asyncio.sleep(0.2)
        # an earlier request, e.g. of another Home Assistant
        node.status("installed", requested=str(node.request.stat().st_mtime_ns - 1))
        await asyncio.sleep(0.2)
        await act_as_updater(node, ("checking", {}), ("failed", {"reason": "no space"}))

    task = asyncio.create_task(runs())
    with pytest.raises(HomeAssistantError) as error:
        await install(hass, entity)
    await task
    assert error.value.translation_placeholders == {"reason": "no space"}


@pytest.mark.asyncio
async def test_end_of_an_update_started_elsewhere_is_shown_soon(hass, node):
    entry = await add_entry(hass)
    node.status("installing")
    with patch.object(update, "BUSY_POLL_INTERVAL", timedelta(seconds=0.05)):
        await pair(hass, entry, node)
        entity = update_entity(hass, node)
        assert hass.states.get(entity.entity_id).attributes["in_progress"] is True
        node.stop()  # the update restarts the control service
        await asyncio.sleep(0.2)
        assert hass.states.get(entity.entity_id).state == "unavailable"
        node.start()
        hass.versions.installed = "1.3.0"
        node.status("installed", version="1.3.0")
        for _ in range(100):
            await asyncio.sleep(0.02)
            if hass.states.get(entity.entity_id).state == "off":
                break
    state = hass.states.get(entity.entity_id)
    assert state.state == "off" and state.attributes["in_progress"] is False
    with patch.object(entity.client, "async_status") as status:  # and then it is quiet again
        await asyncio.sleep(0.2)
    status.assert_not_called()


@pytest.mark.asyncio
async def test_update_that_never_ends_is_not_followed_forever(hass, node):
    entry = await add_entry(hass)
    node.status("installing")
    with patch.object(update, "BUSY_POLL_INTERVAL", timedelta(seconds=0.05)):
        await pair(hass, entry, node)
        entity = update_entity(hass, node)
        assert entity.in_progress is True
        # The time is up since the last look, and the node still says "installing".
        node.status("installing", age=update.INSTALL_TIMEOUT_SECONDS + 5)
        entity._follow_until = time.monotonic() - 1
        for _ in range(100):
            await asyncio.sleep(0.05)
            if not entity.in_progress:
                break
        assert hass.states.get(entity.entity_id).attributes["in_progress"] is False
        with patch.object(entity.client, "async_status") as status:
            await asyncio.sleep(0.2)
        status.assert_not_called()
        with patch.object(entity, "async_update_ha_state") as refresh:  # node unreachable
            entity._follow_until = time.monotonic() - 1
            await asyncio.sleep(0.2)
        refresh.assert_called_once()


@pytest.mark.asyncio
async def test_node_is_not_followed_during_an_own_installation_or_after_unloading(hass, node):
    entry = await add_entry(hass)
    node.status("installing")
    with patch.object(update, "BUSY_POLL_INTERVAL", timedelta(seconds=0.02)):
        await pair(hass, entry, node)
        entity = update_entity(hass, node)
        await entity.async_update()
        entity._installing = True
        with patch.object(entity, "async_update_ha_state") as refresh:
            await asyncio.sleep(0.1)
            refresh.assert_not_called()
            entity._installing = False
            await asyncio.sleep(0.1)
            refresh.assert_called()
            assert await hass.config_entries.async_unload(entry.entry_id)
            refresh.reset_mock()
            await asyncio.sleep(0.1)
            refresh.assert_not_called()


@pytest.mark.asyncio
async def test_old_result_is_ignored_if_the_clock_of_the_node_was_set_back(hass, node):
    entry = await add_entry(hass)
    node.status("installed", age=60, requested=str(2 * time.time_ns()))
    await pair(hass, entry, node)
    entity = update_entity(hass, node)

    async def runs():
        while not node.request.exists():
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.2)
        await act_as_updater(node, ("checking", {}), ("failed", {"reason": "no space"}))

    task = asyncio.create_task(runs())
    with pytest.raises(HomeAssistantError):
        await install(hass, entity)
    await task


@pytest.mark.asyncio
@pytest.mark.parametrize("later", ["request", "daily run"])
async def test_result_replaced_by_a_later_run_still_ends_the_installation(hass, node, later):
    entry = await add_entry(hass)
    node.status("current", age=60)
    await pair(hass, entry, node)
    entity = update_entity(hass, node)

    async def runs():
        if later == "request":  # not even the start was seen
            number = await act_as_updater(node)
            node.status("current", requested=str(int(number) + 1))
        else:
            await act_as_updater(node, ("installing", {}))
            node.status("current")

    task = asyncio.create_task(runs())
    await asyncio.wait_for(install(hass, entity), 5)
    await task


@pytest.mark.asyncio
@pytest.mark.parametrize(("state", "details", "key", "reason"), [
    ("rolled_back", {"target": "1.3.0"}, "sidecar_update_rolled_back", "rolled_back"),
    ("rollback_failed", {"reason": "not running"}, "sidecar_update_rollback_failed", "not running"),
    ("failed", {"reason": "bad signature"}, "sidecar_update_failed", "bad signature"),
    ("rejected", {}, "sidecar_update_failed", "rejected"),
])
async def test_install_reports_why_it_failed(hass, node, state, details, key, reason):
    entry = await add_entry(hass)
    node.status("current", age=60)
    await pair(hass, entry, node)
    entity = update_entity(hass, node)
    task = asyncio.create_task(act_as_updater(node, ("checking", {}), (state, details)))
    with pytest.raises(HomeAssistantError) as error:
        await install(hass, entity)
    await task
    assert error.value.translation_key == key
    assert error.value.translation_placeholders == {"reason": reason}
    messages = json.loads((ROOT / "custom_components/proxmox_sensors/strings.json").read_text())
    messages["exceptions"][key]["message"].format(reason=reason)
    attributes = hass.states.get(entity.entity_id).attributes
    assert attributes["in_progress"] is False and attributes["update_status"] == state
    assert attributes.get("update_reason") == details.get("reason")


@pytest.mark.asyncio
async def test_install_gives_up_or_reports_an_unreachable_node(hass, node):
    entry = await add_entry(hass)
    node.status("current", age=60)
    await pair(hass, entry, node)
    entity = update_entity(hass, node)
    with patch.object(update, "INSTALL_TIMEOUT_SECONDS", 0.2):
        with pytest.raises(HomeAssistantError) as error:
            await install(hass, entity)
    assert error.value.translation_key == "sidecar_update_timeout"
    node.stop()
    with pytest.raises(HomeAssistantError) as error:
        await install(hass, entity)
    assert error.value.translation_key == "sidecar_unreachable"
    assert hass.states.get(entity.entity_id).state == "unavailable"
    node.start()


@pytest.mark.asyncio
async def test_node_progress_is_shown_but_a_stale_one_does_not_block(hass, node):
    entry = await add_entry(hass)
    node.status("installing")
    await pair(hass, entry, node)
    entity = update_entity(hass, node)
    assert hass.states.get(entity.entity_id).attributes["in_progress"] is True
    node.status("installing", age=update.INSTALL_TIMEOUT_SECONDS + 5)
    await entity.async_update_ha_state(True)
    assert hass.states.get(entity.entity_id).attributes["in_progress"] is False


@pytest.mark.asyncio
async def test_stopped_sidecar_can_still_be_repaired(hass, node):
    entry = await add_entry(hass)
    node.status("rollback_failed", reason="not running")
    hass.versions.installed = None
    await pair(hass, entry, node)
    entity = update_entity(hass, node)
    assert hass.states.get(entity.entity_id).state == "unknown"
    hass.versions.installed = "1.3.0"
    await asyncio.gather(install(hass, entity), act_as_updater(node, ("installed", {})))
    assert hass.states.get(entity.entity_id).state == "off"


@pytest.mark.asyncio
async def test_renewed_certificate_stays_trusted_and_another_ca_does_not(hass, node, tmp_path):
    entry = await add_entry(hass)
    await pair(hass, entry, node)
    entity = update_entity(hass, node)
    node.setup.RENEW_SECONDS = 31 * 24 * 3600
    assert node.setup.renew() == "Certificate renewed"
    await entity.async_update_ha_state(True)
    assert hass.states.get(entity.entity_id).state == "on"
    other = Node(tmp_path / "other")
    other.stop()
    node.service.SERVER_PEM_PATH = other.service.SERVER_PEM_PATH
    node.stop()
    node.start()
    await entity.async_update_ha_state(True)
    assert hass.states.get(entity.entity_id).state == "unavailable"


@pytest.mark.asyncio
async def test_separate_sidecar_entry_moves_into_the_node(hass, node):
    entry = await add_entry(hass)
    await pair(hass, entry, node)
    control = entry.data[CONTROL_KEY]
    await run_step(hass, entry, "remove_sidecar", {"confirm": True})
    old = await add_entry(hass, "old", "SIDECAR", {
        "host": control["host"], "sidecar_control_id": control["id"],
        "sidecar_control_port": control["port"], "sidecar_control_secret": control["secret"],
        "sidecar_control_fingerprint": control["fingerprint"],
        "sidecar_control_ca_pem": control["ca_pem"]})
    before = update_entity(hass, node).registry_entry
    assert before.config_entry_id == old.entry_id
    assert await menu(hass, entry) == ["settings", "pair_sidecar", "manage_sidecar"]
    with patch.object(options_flow, "async_migrate_legacy_owner", side_effect=HomeAssistantError):
        result = await run_step(hass, entry, "manage_sidecar", {"sidecar_entry_id": old.entry_id})
    assert result["errors"] == {"base": "sidecar_registry_conflict"}
    result = await run_step(hass, entry, "manage_sidecar", {"sidecar_entry_id": old.entry_id})
    assert result["type"] == "create_entry"
    assert entry.data[CONTROL_KEY] == control and dict(entry.options) == OPTIONS
    assert hass.config_entries.async_entries(DOMAIN) == [entry]
    after = update_entity(hass, node).registry_entry
    assert (after.id, after.entity_id) == (before.id, before.entity_id)
    assert after.config_entry_id == entry.entry_id
    assert [after.device_id] == [
        device.id for device in dr.async_entries_for_config_entry(dr.async_get(hass), entry.entry_id)]
    assert dr.async_get(hass).async_get(before.device_id) is None
    assert hass.states.get(after.entity_id).state == "on"


def test_trust_anchor_is_loaded_without_a_blocking_call(node):
    calls = []

    class Context:
        def __init__(self, _protocol):
            pass

        def load_verify_locations(self, *args, **kwargs):
            calls.append((args, kwargs))

    with patch.object(sidecar_control.ssl, "SSLContext", Context):
        sidecar_control._pinned_ca_context("pem")
    # The only form that Home Assistant's blocking call detection accepts.
    assert calls == [((), {"cadata": "pem"})]
