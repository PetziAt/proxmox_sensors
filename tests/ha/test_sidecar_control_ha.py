"""Run with the isolated Home Assistant Core review environments."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch
import uuid

import pytest

from custom_components.proxmox_sensors.sidecar_control import (
    SidecarControlClient, sidecar_node_device,
)
from custom_components.proxmox_sensors.update import SidecarControlUpdate


def enrollment(identity, port=9443):
    return f"pes-sidecar://192.0.2.10:{port}/{identity}?fp={'a' * 64}&code={'B' * 32}"


def test_node_device_resolution_uses_selected_entry_and_rejects_ambiguity():
    identity = str(uuid.uuid4())
    node_entry = SimpleNamespace(
        entry_id="selected-node", domain="proxmox_sensors",
        data={"platform_type": "PVE", "node": "node_a",
              "pve_local_identity_version": 1, "pve_identity_id": identity},
        options={},
    )
    other_entry = SimpleNamespace(
        entry_id="other-node", domain="proxmox_sensors",
        data={"platform_type": "PVE", "node": "node_a",
              "pve_local_identity_version": 1, "pve_identity_id": str(uuid.uuid4())},
        options={},
    )
    selected_device = SimpleNamespace(
        id="selected-device",
        identifiers={("proxmox_sensors", f"proxmox_node_{identity}_node_a")},
    )
    other_device = SimpleNamespace(id="other-device", identifiers=selected_device.identifiers)
    config_entries = SimpleNamespace(
        async_get_entry=lambda entry_id: node_entry if entry_id == node_entry.entry_id else other_entry,
        async_entries=lambda _domain: [node_entry, other_entry],
    )
    hass = SimpleNamespace(config_entries=config_entries)
    with patch("custom_components.proxmox_sensors.sidecar_control.dr.async_get", return_value=object()), \
         patch("custom_components.proxmox_sensors.sidecar_control.dr.async_entries_for_config_entry", return_value=[selected_device]) as entries:
        assert sidecar_node_device(hass, node_entry.entry_id) is selected_device
    entries.assert_called_once()
    assert entries.call_args.args[1] == node_entry.entry_id
    with patch("custom_components.proxmox_sensors.sidecar_control.dr.async_get", return_value=object()), \
         patch("custom_components.proxmox_sensors.sidecar_control.dr.async_entries_for_config_entry", return_value=[selected_device, other_device]):
        assert sidecar_node_device(hass, node_entry.entry_id) is None


@pytest.mark.asyncio
async def test_control_client_uses_enrolled_port_and_legacy_default():
    class Response:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return None

        def raise_for_status(self):
            return None

        content = SimpleNamespace(read=AsyncMock(side_effect=[b'{"proto', b'col":1}', b""] * 2))

    session = SimpleNamespace(request=Mock(return_value=Response()))
    with patch("custom_components.proxmox_sensors.sidecar_control.async_get_clientsession", return_value=session):
        client = SidecarControlClient(object(), "192.0.2.10", "a" * 64, port=9444)
        await client.async_info()
        assert session.request.call_args.args[1] == "https://192.0.2.10:9444/info"
        legacy = SidecarControlClient(object(), "192.0.2.10", "a" * 64)
        await legacy.async_info()
        assert session.request.call_args.args[1] == "https://192.0.2.10:9443/info"





def test_linked_update_uses_existing_node_without_changing_unique_id():
    identity = str(uuid.uuid4())
    entry = SimpleNamespace(
        entry_id="paired-control",
        data={"sidecar_control_id": identity, "host": "192.0.2.10"},
    )
    node_device = SimpleNamespace(id="existing-node-device")
    entity = SidecarControlUpdate(
        entry, object(), SimpleNamespace(latest_version="1.2.0"), node_device,
    )
    assert entity.unique_id == f"sidecar_control_{identity}_update"
    assert entity.device_entry is node_device
    assert entity.device_info is None
