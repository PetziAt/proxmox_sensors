"""Move a paired Sidecar updater into its explicitly selected PVE entry."""

import asyncio
import logging
from dataclasses import dataclass

from homeassistant.helpers import device_registry as dr, entity_registry as er

from .const import DOMAIN
from .logic.physical_registry import device_has_children
from .logic.sidecar_control import decode_secret
from .sidecar_control import device_for_entry_identifier, sidecar_node_device


_LOGGER = logging.getLogger(__name__)

CONTROL_KEY = "sidecar_control"


def control_from_legacy(entry):
    data = entry.data
    secret = data["sidecar_control_secret"]
    decode_secret(secret)
    return {
        "id": data["sidecar_control_id"],
        "host": data["host"],
        "port": data.get("sidecar_control_port", 9443),
        "fingerprint": data["sidecar_control_fingerprint"],
        "secret": secret,
        "ca_pem": data.get("sidecar_control_ca_pem"),
    }


def control_from_enrollment(enrollment, secret, ca_pem):
    decode_secret(secret)
    return {
        "id": enrollment["id"],
        "host": enrollment["host"],
        "port": enrollment["port"],
        "fingerprint": enrollment["fingerprint"],
        "secret": secret,
        "ca_pem": ca_pem,
    }


def control_identity_owner(hass, identity, *, exclude=()):
    excluded = set(exclude)
    owners = []
    for entry in hass.config_entries.async_entries(DOMAIN):
        if entry.entry_id in excluded:
            continue
        control = entry.data.get(CONTROL_KEY)
        if control is not None and not isinstance(control, dict):
            raise ValueError("Invalid Sidecar control record")
        if ((control or {}).get("id") == identity
                or entry.data.get("sidecar_control_id") == identity):
            owners.append(entry)
    if len(owners) > 1:
        raise ValueError("Duplicate physical Sidecar identity")
    return owners[0] if owners else None


@dataclass(frozen=True)
class SidecarOwnerPlan:
    pve_entry: object
    legacy_entry: object
    control: dict
    node_device_id: str
    old_device_id: str | None
    entity_id: str | None


def plan_legacy_owner_migration(hass, pve_entry, legacy_entry):
    if (pve_entry.data.get("platform_type") != "PVE"
            or legacy_entry.data.get("platform_type") != "SIDECAR"
            or pve_entry.entry_id == legacy_entry.entry_id
            or legacy_entry.data.get("sidecar_node_entry_id") not in (None, pve_entry.entry_id)
            or pve_entry.data.get(CONTROL_KEY)):
        raise ValueError("Sidecar owner or target PVE entry conflicts")
    node = sidecar_node_device(hass, pve_entry.entry_id)
    if node is None:
        raise ValueError("Existing PVE node device is unavailable or ambiguous")
    control = control_from_legacy(legacy_entry)
    if control_identity_owner(hass, control["id"], exclude=(legacy_entry.entry_id,)):
        raise ValueError("Physical Sidecar is already owned by another entry")
    entities = er.async_get(hass)
    entity_id = entities.async_get_entity_id(
        "update", DOMAIN, f"sidecar_control_{control['id']}_update",
    )
    row = entities.async_get(entity_id) if entity_id else None
    old = device_for_entry_identifier(
        hass, legacy_entry.entry_id, (DOMAIN, f"sidecar_control_{control['id']}"),
    )
    old_id = old.id if old else None
    if row and (row.config_entry_id != legacy_entry.entry_id
                or row.device_id not in (None, old_id)):
        raise ValueError("Update entity Registry ownership conflicts")
    if old:
        if (old.identifiers != {(DOMAIN, f"sidecar_control_{control['id']}")}
                or old.name_by_user is not None or old.area_id is not None
                or old.labels or old.disabled_by is not None
                or any(other.device_id == old.id and other.entity_id != entity_id
                       for other in entities.entities.values())
                or device_has_children(dr.async_get(hass), old.id)):
            raise ValueError("Old update device has conflicting Registry state")
    return SidecarOwnerPlan(
        pve_entry, legacy_entry, control, node.id, old_id, entity_id,
    )


async def _async_complete(coroutine):
    """Run COROUTINE to its end, even if the caller is cancelled meanwhile."""
    task = asyncio.ensure_future(coroutine)
    try:
        await asyncio.shield(task)
    except asyncio.CancelledError:
        await asyncio.wait([task])
        raise


async def _async_reload_entries(hass, entry_ids):
    for entry_id in entry_ids:
        try:
            await hass.config_entries.async_reload(entry_id)
        except Exception:  # the other entry has to come back all the same
            _LOGGER.exception("Could not reload config entry %s", entry_id)


async def async_migrate_legacy_owner(hass, plan):
    """Keep the old entry until the PVE update entity loads successfully."""
    pve, old = plan.pve_entry, plan.legacy_entry
    original = dict(pve.data)
    entities = er.async_get(hass)
    moved = False
    handoffs = hass.data.setdefault(DOMAIN, {}).setdefault("_sidecar_owner_handoff", {})
    try:
        if not await hass.config_entries.async_unload(old.entry_id):
            raise ValueError("Could not unload old Sidecar update entry")
        if plan_legacy_owner_migration(hass, pve, old) != plan:
            raise ValueError("Sidecar Registry changed during migration")
        handoffs[plan.control["id"]] = (old.entry_id, pve.entry_id)
        hass.config_entries.async_update_entry(
            pve, data={**original, CONTROL_KEY: plan.control},
        )
        if plan.entity_id:
            entities.async_update_entity(
                plan.entity_id,
                config_entry_id=pve.entry_id,
                device_id=plan.node_device_id,
            )
            moved = True
        if not await hass.config_entries.async_reload(pve.entry_id):
            raise ValueError("PVE update platform did not reload")
        if plan.entity_id:
            row = entities.async_get(plan.entity_id)
            if (row is None or row.config_entry_id != pve.entry_id
                    or row.device_id != plan.node_device_id):
                raise ValueError("PVE update entity Registry was not preserved")
            if row.disabled_by is None and hass.states.get(plan.entity_id) is None:
                raise ValueError("PVE update entity did not load")
        # Home Assistant would otherwise stop between removing and saving.
        await _async_complete(hass.config_entries.async_remove(old.entry_id))
    except BaseException:  # also a cancelled options flow must not leave two owners
        if hass.config_entries.async_get_entry(old.entry_id) is None:
            raise  # the old entry is gone, the PVE entry is the only owner
        # First everything that is stored and cannot be interrupted, then the reloads.
        reload = [old.entry_id]
        if moved:
            entities.async_update_entity(
                plan.entity_id,
                config_entry_id=old.entry_id,
                device_id=plan.old_device_id,
            )
        if pve.data != original:
            hass.config_entries.async_update_entry(pve, data=original)
            reload.insert(0, pve.entry_id)
        await _async_complete(_async_reload_entries(hass, reload))
        raise
    finally:
        handoffs.pop(plan.control["id"], None)
