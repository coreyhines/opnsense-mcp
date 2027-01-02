"""VLAN devices, gateways and static routes.

The three objects a routed transit needs: a tagged device on a parent
interface, a next hop, and a prefix pointed at it.

Two things here are easy to get wrong, both confirmed against the firmware
models rather than the documentation:

* Routes carry `enabled`. Gateways carry `disabled`. Opposite senses, same
  wave. The published docs also describe route toggling with a `$disabled`
  argument, which this firmware contradicts.
* `search_gateway` returns configuration and live monitoring in one row, 44
  fields deep, so reads project rather than pass through.

Because the toggle endpoints' argument sense is ambiguous across versions,
enabling and disabling is done by reading the object and writing the field
back. The state asked for is the state written, whatever the endpoint would
have done.

Applying is its own phase. `reconfigure` answers `{"status": ...}` at HTTP 200
even when configd refuses, so every apply here goes through `run_apply`, then
re-reads the resource before claiming the requested state was applied. The
apply sits outside the write's `try` so a reconfigure or verification failure
is never reported as the write having failed.
"""

from __future__ import annotations

import ipaddress
import logging
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable

from opnsense_mcp.tools.ipv6_stack import _refuse_if_truncated, _TruncatedListingError
from opnsense_mcp.utils.apply import ApplyError, run_apply
from opnsense_mcp.utils.interface_overview import overview_entries
from opnsense_mcp.utils.mvc_merge import flatten_mvc_node
from opnsense_mcp.utils.shaper_write_helpers import (
    issue_delete_confirm_token,
    validate_delete_confirm_token,
)

logger = logging.getLogger(__name__)

VLAN = {
    "search": "/api/interfaces/vlan_settings/search_item",
    "get": "/api/interfaces/vlan_settings/get_item",
    "add": "/api/interfaces/vlan_settings/add_item",
    "delete": "/api/interfaces/vlan_settings/del_item",
    "reconfigure": "/api/interfaces/vlan_settings/reconfigure",
}
GATEWAY = {
    "search": "/api/routing/settings/search_gateway",
    "get": "/api/routing/settings/get_gateway",
    "add": "/api/routing/settings/add_gateway",
    "set": "/api/routing/settings/set_gateway",
    "delete": "/api/routing/settings/del_gateway",
    "reconfigure": "/api/routing/settings/reconfigure",
}
ROUTE = {
    "search": "/api/routes/routes/searchroute",
    "get": "/api/routes/routes/getroute",
    "add": "/api/routes/routes/addroute",
    "set": "/api/routes/routes/setroute",
    "delete": "/api/routes/routes/delroute",
    "reconfigure": "/api/routes/routes/reconfigure",
}

INTERFACE_OVERVIEW = "/api/interfaces/overview/export"
ASSIGNMENT_SEARCH = "/api/interfaces/assignment/search_item"

# search_gateway mixes live monitoring into the configuration row.
_GATEWAY_CONFIG_FIELDS = (
    "uuid",
    "name",
    "interface",
    "gateway",
    "ipprotocol",
    "disabled",
    "defaultgw",
    "fargw",
    "monitor",
    "monitor_disable",
    "priority",
    "weight",
    "descr",
)


class _RoutingToolBase:
    """Shared client handling and lookups."""

    def __init__(self, client: Any) -> None:
        """Store the OPNsense client."""
        self.client = client

    def _no_client(self) -> dict[str, Any]:
        return {"status": "error", "error": "No client available"}

    async def _rows(self, endpoint: str) -> list[dict[str, Any]]:
        data = await self.client._make_request(
            "POST", endpoint, json={"current": 1, "rowCount": 5000}
        )
        return data.get("rows", []) if isinstance(data, dict) else []

    async def _apply(
        self,
        params: dict[str, Any],
        endpoint: str,
        what: str,
        verify_endpoint: str,
        verify: Callable[[list[dict[str, Any]]], bool],
    ) -> dict[str, Any]:
        """Reconfigure, re-read the resource, and report verified state.

        Called after the write's `try` has closed, never inside it: an apply
        that failed is not a write that failed, and for a delete saying so
        inverts the truth. The record is gone and the caller is told it is not,
        so the natural next move is to try again.

        A successful reconfigure only says configd accepted the request. The
        requested state must also appear on a fresh read before this reports
        ``applied: true``.
        """
        if not params.get("apply", False):
            return {"applied": False}
        try:
            await run_apply(self.client, endpoint)
        except ApplyError as exc:
            logger.warning("%s written but not applied: %s", what, exc)
            return {"applied": False, "apply_error": str(exc)}

        try:
            rows = await self._rows(verify_endpoint)
            verified = verify(rows)
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "%s reconfigure accepted but could not be verified: %s", what, exc
            )
            return {
                "applied": False,
                "verified": False,
                "verify_error": f"could not re-read {what.lower()}: {exc}",
            }
        if not verified:
            return {
                "applied": False,
                "verified": False,
                "verify_error": (
                    f"the {what.lower()} re-read did not match the requested state"
                ),
            }
        return {"applied": True, "verified": True}

    def _confirm(self, resource: str, uuid: str, confirm: Any) -> dict[str, Any] | None:
        """Return a confirmation response, or None when the token is valid."""
        if validate_delete_confirm_token(resource, uuid, str(confirm or "")):
            return None
        token = issue_delete_confirm_token(resource, uuid)
        return {
            "status": "confirmation_required",
            "uuid": uuid,
            "confirm_token": token["token"],
            "message": token["message"],
        }


class ListVlansTool(_RoutingToolBase):
    """List VLAN devices."""

    name = "list_vlans"
    description = "List 802.1Q VLAN devices"
    input_schema: dict[str, Any] = {"type": "object", "properties": {}, "required": []}

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Return each VLAN's parent, tag and device name."""
        if not self.client:
            return self._no_client()
        try:
            rows = await self._rows(VLAN["search"])
        except Exception as exc:  # noqa: BLE001
            logger.exception("Failed to list VLANs")
            return {"status": "error", "error": str(exc)}

        vlans = [
            {
                "uuid": row.get("uuid", ""),
                "parent": row.get("if", ""),
                "tag": row.get("tag", ""),
                "pcp": row.get("pcp", ""),
                "device": row.get("vlanif", ""),
                "description": row.get("descr", ""),
            }
            for row in rows
        ]
        return {"status": "success", "count": len(vlans), "vlans": vlans}


class MkVlanTool(_RoutingToolBase):
    """Create a VLAN device."""

    name = "mk_vlan"
    description = "Create an 802.1Q VLAN device on a parent interface"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "parent": {
                "type": "string",
                "description": "Parent device, for example ax0",
            },
            "tag": {"type": "number", "description": "VLAN id, 1 to 4094"},
            "pcp": {
                "type": "number",
                "description": "Priority code point",
                "optional": True,
            },
            "description": {"type": "string", "optional": True},
            "apply": {
                "type": "boolean",
                "description": "Reconfigure VLAN devices afterwards (default false)",
                "optional": True,
                "default": False,
            },
        },
        "required": ["parent", "tag"],
    }

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Create the device, or return the existing one for this parent and tag.

        An existing device is reused rather than replaced: it may already be
        assigned to an interface, and deleting it would take that with it.
        """
        params = params or {}
        if not self.client:
            return self._no_client()

        parent = (params.get("parent") or "").strip()
        tag = params.get("tag")
        if not parent or tag is None:
            return {"status": "error", "error": "parent and tag are required"}
        try:
            tag_int = int(tag)
        except (TypeError, ValueError):
            return {"status": "error", "error": f"tag {tag!r} is not a number"}
        if not 1 <= tag_int <= 4094:
            return {"status": "error", "error": "tag must be between 1 and 4094"}

        try:
            for row in await self._rows(VLAN["search"]):
                if row.get("if") == parent and str(row.get("tag")) == str(tag_int):
                    return {
                        "status": "success",
                        "created": False,
                        "uuid": row.get("uuid", ""),
                        "device": row.get("vlanif", ""),
                        "note": "This parent and tag already exist; reused, not replaced.",
                    }

            payload = {
                "if": parent,
                "tag": str(tag_int),
                "pcp": str(params.get("pcp", 0)),
                "descr": params.get("description", ""),
            }
            result = await self.client._make_request(
                "POST", VLAN["add"], call_class="write", json={"vlan": payload}
            )
        except Exception as exc:  # noqa: BLE001
            logger.exception("Failed to create VLAN")
            return {"status": "error", "error": str(exc)}

        apply_result = await self._apply(
            params,
            VLAN["reconfigure"],
            "VLAN",
            VLAN["search"],
            lambda rows: any(
                row.get("if") == parent and str(row.get("tag")) == str(tag_int)
                for row in rows
            ),
        )

        out: dict[str, Any] = {
            "status": "success",
            "created": True,
            "uuid": result.get("uuid", "") if isinstance(result, dict) else "",
            "note": (
                "Created and reconfigured, so the device exists on the system. "
                "Assigning and addressing the interface stays a UI step."
                if apply_result["applied"]
                else "Staged. Assigning and addressing the interface stays a UI step."
            ),
        }
        out.update(apply_result)
        return out


class RmVlanTool(_RoutingToolBase):
    """Delete a VLAN device."""

    name = "rm_vlan"
    description = "Delete a VLAN device; refuses while it is assigned to an interface"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "uuid": {"type": "string", "description": "VLAN uuid"},
            "confirm": {"type": "string", "optional": True},
            "apply": {
                "type": "boolean",
                "description": "Reconfigure VLAN devices afterwards (default false)",
                "optional": True,
                "default": False,
            },
        },
        "required": ["uuid"],
    }

    async def _vlan_listed(self, uuid: str) -> bool:
        """Whether a fresh, complete VLAN listing holds this uuid, or ValueError."""
        data = await self.client._make_request(
            "POST", VLAN["search"], json={"current": 1, "rowCount": 5000}
        )
        rows = data.get("rows") if isinstance(data, dict) else None
        if (
            not isinstance(rows, list)
            or data.get("total") != len(rows)
            or not all(isinstance(row, dict) and row.get("uuid") for row in rows)
        ):
            raise ValueError("the VLAN listing is incomplete or has an unknown shape")
        return any(row["uuid"] == uuid for row in rows)

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Delete the device once confirmed, unless an interface still uses it."""
        params = params or {}
        if not self.client:
            return self._no_client()
        uuid = (params.get("uuid") or "").strip()
        if not uuid:
            return {"status": "error", "error": "uuid is required"}

        pending = self._confirm("vlan", uuid, params.get("confirm"))
        if pending:
            return pending

        device = ""
        try:
            rows = await self._rows(VLAN["search"])
            row = next((r for r in rows if r.get("uuid") == uuid), None)
            if not row:
                return {"status": "error", "error": f"VLAN {uuid} not found"}

            device = (row.get("vlanif") or "").split(" ")[0]
            if not device:
                return {
                    "status": "error",
                    "error": (
                        f"VLAN {uuid} names no device, so it cannot be checked "
                        f"whether an interface uses it; not deleted"
                    ),
                }
            # The assignment model is authoritative: overview can miss a row
            # or name the device differently, and a false negative deletes an
            # assigned device, leaving a locked orphan interface. Overview
            # stays as a second check.
            assignments = await self.client._make_request(
                "POST",
                ASSIGNMENT_SEARCH,
                json={"current": 1, "rowCount": 5000},
            )
            _refuse_if_truncated(assignments, "interface assignments")
            listed = assignments.get("rows") if isinstance(assignments, dict) else None
            if not isinstance(listed, list) or not all(
                isinstance(r, dict) and "if" in r for r in listed
            ):
                return {
                    "status": "error",
                    "error": "the interface assignments could not be read",
                }
            assigned = [r.get("uuid", "") for r in listed if r["if"] == device]
            if not assigned:
                overview = await self.client._make_request("GET", INTERFACE_OVERVIEW)
                # An empty identifier is how the overview lists an unassigned
                # device. A missing or odd one proves nothing, so it refuses.
                assigned = [
                    str(entry.get("identifier") or "unknown")
                    for entry in overview_entries(overview)
                    if entry.get("device") == device and entry.get("identifier") != ""
                ]
            if assigned:
                return {
                    "status": "error",
                    "error": (
                        f"{device} is assigned to interface {', '.join(assigned)}. "
                        f"Unassign it first; deleting the device would take the "
                        f"interface with it."
                    ),
                    "assigned_to": assigned,
                }

            await self.client._make_request(
                "POST", f"{VLAN['delete']}/{uuid}", call_class="write", json={}
            )
        except _TruncatedListingError as exc:
            return {"status": "error", "error": str(exc)}
        except Exception as exc:  # noqa: BLE001
            logger.exception("Failed to delete VLAN")
            return {"status": "error", "error": str(exc)}

        # An HTTP 200 answer, even an empty one, is not proof of a delete.
        try:
            still_listed = await self._vlan_listed(uuid)
        except Exception as exc:  # noqa: BLE001
            logger.warning("VLAN delete sent but could not be verified: %s", exc)
            return {
                "status": "error",
                "uuid": uuid,
                "verified": False,
                "applied": False,
                "error": (
                    f"the delete was sent, but the VLANs could not be re-read: "
                    f"{exc}. Check list_vlans before trying again."
                ),
            }
        if still_listed:
            return {
                "status": "error",
                "uuid": uuid,
                "deleted": False,
                "applied": False,
                "error": f"the firewall still lists VLAN {uuid} after the delete",
            }

        # Apply sits outside the write try: a refused reconfigure is not a
        # failed delete. Kernel VLAN devices stay until reconfigure runs.
        # Verify against overview (device gone), not vlan search — _apply's
        # row reader is the wrong shape for GET /overview/export.
        if not params.get("apply", False):
            return {
                "status": "success",
                "uuid": uuid,
                "deleted": True,
                "applied": False,
            }
        try:
            await run_apply(self.client, VLAN["reconfigure"])
        except ApplyError as exc:
            logger.warning("VLAN written but not applied: %s", exc)
            return {
                "status": "success",
                "uuid": uuid,
                "deleted": True,
                "applied": False,
                "apply_error": str(exc),
            }

        out: dict[str, Any] = {
            "status": "success",
            "uuid": uuid,
            "deleted": True,
        }
        try:
            overview = await self.client._make_request("GET", INTERFACE_OVERVIEW)
            still_present = any(
                entry.get("device") == device for entry in overview_entries(overview)
            )
        except Exception as exc:  # noqa: BLE001
            out["applied"] = False
            out["verified"] = False
            out["verify_error"] = f"could not re-read vlan: {exc}"
            return out
        if still_present:
            out["applied"] = False
            out["verified"] = False
            out["verify_error"] = "the vlan re-read did not match the requested state"
            return out
        out["applied"] = True
        out["verified"] = True
        return out


class ListGatewaysTool(_RoutingToolBase):
    """List configured gateways."""

    name = "list_gateways"
    description = "List configured gateways, configuration fields only"
    input_schema: dict[str, Any] = {"type": "object", "properties": {}, "required": []}

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Return the configuration of each gateway.

        The rows also carry live latency and loss counters. Those belong to
        `gateway_status`, so they are dropped here rather than returned as if
        they were settings.
        """
        if not self.client:
            return self._no_client()
        try:
            rows = await self._rows(GATEWAY["search"])
        except Exception as exc:  # noqa: BLE001
            logger.exception("Failed to list gateways")
            return {"status": "error", "error": str(exc)}

        gateways = [
            {field: row.get(field, "") for field in _GATEWAY_CONFIG_FIELDS}
            for row in rows
        ]
        return {"status": "success", "count": len(gateways), "gateways": gateways}


class MkGatewayTool(_RoutingToolBase):
    """Create a gateway."""

    name = "mk_gateway"
    description = "Create a gateway on an interface"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Gateway name"},
            "interface": {"type": "string", "description": "Interface identifier"},
            "gateway": {"type": "string", "description": "Next hop address"},
            "ipprotocol": {
                "type": "string",
                "description": "inet or inet6 (default inet)",
                "optional": True,
            },
            "far_gateway": {
                "type": "boolean",
                "description": "Next hop outside the interface subnet",
                "optional": True,
            },
            "monitor_disable": {
                "type": "boolean",
                "description": "Turn off monitoring, usual for a point-to-point transit",
                "optional": True,
            },
            "description": {"type": "string", "optional": True},
            "apply": {
                "type": "boolean",
                "description": "Reconfigure routing afterwards (default false)",
                "optional": True,
                "default": False,
            },
        },
        "required": ["name", "interface", "gateway"],
    }

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Create the gateway, keyed on interface and next hop."""
        params = params or {}
        if not self.client:
            return self._no_client()

        name = (params.get("name") or "").strip()
        interface = (params.get("interface") or "").strip()
        gateway = (params.get("gateway") or "").strip()
        if not name or not interface or not gateway:
            return {
                "status": "error",
                "error": "name, interface and gateway are required",
            }
        try:
            address = ipaddress.ip_address(gateway)
        except ValueError:
            return {
                "status": "error",
                "error": f"gateway {gateway!r} is not a valid address",
            }
        if getattr(address, "scope_id", None):
            return {
                "status": "error",
                "error": (
                    f"gateway {gateway!r} carries an IPv6 scope id, which is not "
                    "valid in a persistent gateway address"
                ),
            }

        try:
            for row in await self._rows(GATEWAY["search"]):
                if row.get("interface") == interface and row.get("gateway") == gateway:
                    return {
                        "status": "success",
                        "created": False,
                        "uuid": row.get("uuid", ""),
                        "note": "A gateway with this next hop exists on that interface.",
                    }

            # The model has `disabled`, not `enabled`.
            payload = {
                "name": name,
                "interface": interface,
                "gateway": gateway,
                "ipprotocol": params.get("ipprotocol", "inet"),
                "disabled": "0",
                "fargw": "1" if params.get("far_gateway") else "0",
                "monitor_disable": "1" if params.get("monitor_disable") else "0",
                "descr": params.get("description", ""),
            }
            result = await self.client._make_request(
                "POST",
                GATEWAY["add"],
                call_class="write",
                json={"gateway_item": payload},
            )
        except Exception as exc:  # noqa: BLE001
            logger.exception("Failed to create gateway")
            return {"status": "error", "error": str(exc)}

        apply_result = await self._apply(
            params,
            GATEWAY["reconfigure"],
            "Gateway",
            GATEWAY["search"],
            lambda rows: any(
                row.get("interface") == interface and row.get("gateway") == gateway
                for row in rows
            ),
        )

        out: dict[str, Any] = {
            "status": "success",
            "created": True,
            "uuid": result.get("uuid", "") if isinstance(result, dict) else "",
            "note": (
                "Created and reconfigured." if apply_result["applied"] else "Staged."
            ),
        }
        out.update(apply_result)
        return out


class ToggleGatewayTool(_RoutingToolBase):
    """Enable or disable a gateway."""

    name = "toggle_gateway"
    description = "Enable or disable a gateway"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "uuid": {"type": "string", "description": "Gateway uuid"},
            "enabled": {"type": "boolean", "description": "Target state"},
            "apply": {
                "type": "boolean",
                "optional": True,
                "default": False,
            },
        },
        "required": ["uuid", "enabled"],
    }

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Write the target state to `disabled`, the inverse of what is asked.

        Done by read and write rather than the toggle endpoint: the endpoint's
        argument sense differs between the docs and this firmware, and a
        gateway that ends up in the opposite state to the one requested takes
        its routes with it.
        """
        params = params or {}
        if not self.client:
            return self._no_client()
        uuid = (params.get("uuid") or "").strip()
        if not uuid:
            return {"status": "error", "error": "uuid is required"}
        if params.get("enabled") is None:
            return {"status": "error", "error": "enabled is required"}

        try:
            current = await self.client._make_request("GET", f"{GATEWAY['get']}/{uuid}")
            node = current.get("gateway_item") if isinstance(current, dict) else None
            if not isinstance(node, dict):
                return {"status": "error", "error": f"gateway {uuid} not found"}

            payload = flatten_mvc_node(node)
            payload["disabled"] = "0" if params["enabled"] else "1"

            await self.client._make_request(
                "POST",
                f"{GATEWAY['set']}/{uuid}",
                call_class="write",
                json={"gateway_item": payload},
            )
        except Exception as exc:  # noqa: BLE001
            logger.exception("Failed to toggle gateway")
            return {"status": "error", "error": str(exc)}

        apply_result = await self._apply(
            params,
            GATEWAY["reconfigure"],
            "Gateway",
            GATEWAY["search"],
            lambda rows: any(
                row.get("uuid") == uuid
                and str(row.get("disabled")) == payload["disabled"]
                for row in rows
            ),
        )

        out: dict[str, Any] = {
            "status": "success",
            "uuid": uuid,
            "enabled": bool(params["enabled"]),
            "disabled_field": payload["disabled"],
        }
        out.update(apply_result)
        return out


class ListRoutesTool(_RoutingToolBase):
    """List static routes."""

    name = "list_routes"
    description = "List configured static routes"
    input_schema: dict[str, Any] = {"type": "object", "properties": {}, "required": []}

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Return each route's prefix, gateway and state."""
        if not self.client:
            return self._no_client()
        try:
            rows = await self._rows(ROUTE["search"])
        except Exception as exc:  # noqa: BLE001
            logger.exception("Failed to list routes")
            return {"status": "error", "error": str(exc)}

        routes = [
            {
                "uuid": row.get("uuid", ""),
                "network": row.get("network", ""),
                "gateway": row.get("gateway", ""),
                "enabled": row.get("enabled", ""),
                "description": row.get("descr", ""),
            }
            for row in rows
        ]
        return {"status": "success", "count": len(routes), "routes": routes}


class MkRouteTool(_RoutingToolBase):
    """Create a static route."""

    name = "mk_route"
    description = "Create a static route via a configured gateway"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "network": {
                "type": "string",
                "description": "Destination prefix, for example 172.20.2.0/24",
            },
            "gateway": {
                "type": "string",
                "description": "Gateway name, from routing(action='list_gateways')",
            },
            "description": {"type": "string", "optional": True},
            "enabled": {
                "type": "boolean",
                "description": "Target state, set explicitly rather than flipped",
                "optional": True,
            },
            "apply": {
                "type": "boolean",
                "description": "Reconfigure routes afterwards (default false)",
                "optional": True,
                "default": False,
            },
        },
        "required": ["network", "gateway"],
    }

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Create the route, keyed on prefix and gateway."""
        params = params or {}
        if not self.client:
            return self._no_client()

        network = (params.get("network") or "").strip()
        gateway = (params.get("gateway") or "").strip()
        if not network or not gateway:
            return {"status": "error", "error": "network and gateway are required"}
        try:
            ipaddress.ip_network(network, strict=False)
        except ValueError as exc:
            return {
                "status": "error",
                "error": f"network {network!r} is not a valid prefix: {exc}",
            }

        try:
            for row in await self._rows(ROUTE["search"]):
                if row.get("network") == network and row.get("gateway") == gateway:
                    return {
                        "status": "success",
                        "created": False,
                        "uuid": row.get("uuid", ""),
                        "note": "This prefix already routes via that gateway.",
                    }

            # The model has `enabled`, not `disabled`, despite the docs.
            # `enabled` is honored here: hardcoding "1" meant a route asked for
            # disabled was created live and went into effect on the next apply.
            enabled = params.get("enabled")
            payload = {
                "network": network,
                "gateway": gateway,
                "descr": params.get("description", ""),
                "enabled": "0" if enabled is False else "1",
            }
            result = await self.client._make_request(
                "POST", ROUTE["add"], call_class="write", json={"route": payload}
            )
        except Exception as exc:  # noqa: BLE001
            logger.exception("Failed to create route")
            return {"status": "error", "error": str(exc)}

        apply_result = await self._apply(
            params,
            ROUTE["reconfigure"],
            "Route",
            ROUTE["search"],
            lambda rows: any(
                row.get("network") == network and row.get("gateway") == gateway
                for row in rows
            ),
        )

        out: dict[str, Any] = {
            "status": "success",
            "created": True,
            "uuid": result.get("uuid", "") if isinstance(result, dict) else "",
            "note": (
                "Created and reconfigured." if apply_result["applied"] else "Staged."
            ),
        }
        out.update(apply_result)
        return out


class ToggleRouteTool(_RoutingToolBase):
    """Enable or disable a static route."""

    name = "toggle_route"
    description = "Enable or disable a static route"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "uuid": {"type": "string", "description": "Route uuid"},
            "enabled": {"type": "boolean", "description": "Target state"},
            "apply": {
                "type": "boolean",
                "optional": True,
                "default": False,
            },
        },
        "required": ["uuid", "enabled"],
    }

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Write the target state to `enabled`.

        Note the opposite sense to `toggle_gateway`: this model stores
        `enabled`, that one stores `disabled`.
        """
        params = params or {}
        if not self.client:
            return self._no_client()
        uuid = (params.get("uuid") or "").strip()
        if not uuid:
            return {"status": "error", "error": "uuid is required"}
        if params.get("enabled") is None:
            return {"status": "error", "error": "enabled is required"}

        try:
            current = await self.client._make_request("GET", f"{ROUTE['get']}/{uuid}")
            node = current.get("route") if isinstance(current, dict) else None
            if not isinstance(node, dict):
                return {"status": "error", "error": f"route {uuid} not found"}

            payload = flatten_mvc_node(node)
            payload["enabled"] = "1" if params["enabled"] else "0"

            await self.client._make_request(
                "POST",
                f"{ROUTE['set']}/{uuid}",
                call_class="write",
                json={"route": payload},
            )
        except Exception as exc:  # noqa: BLE001
            logger.exception("Failed to toggle route")
            return {"status": "error", "error": str(exc)}

        apply_result = await self._apply(
            params,
            ROUTE["reconfigure"],
            "Route",
            ROUTE["search"],
            lambda rows: any(
                row.get("uuid") == uuid
                and str(row.get("enabled")) == payload["enabled"]
                for row in rows
            ),
        )

        out: dict[str, Any] = {
            "status": "success",
            "uuid": uuid,
            "enabled": bool(params["enabled"]),
        }
        out.update(apply_result)
        return out


class RmRouteTool(_RoutingToolBase):
    """Delete a static route."""

    name = "rm_route"
    description = "Delete a static route; requires a confirm token from a prior call"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "uuid": {"type": "string", "description": "Route uuid"},
            "confirm": {"type": "string", "optional": True},
            "apply": {
                "type": "boolean",
                "optional": True,
                "default": False,
            },
        },
        "required": ["uuid"],
    }

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Delete once confirmed."""
        params = params or {}
        if not self.client:
            return self._no_client()
        uuid = (params.get("uuid") or "").strip()
        if not uuid:
            return {"status": "error", "error": "uuid is required"}

        pending = self._confirm("route", uuid, params.get("confirm"))
        if pending:
            return pending

        try:
            await self.client._make_request(
                "POST", f"{ROUTE['delete']}/{uuid}", call_class="write", json={}
            )
        except Exception as exc:  # noqa: BLE001
            logger.exception("Failed to delete route")
            return {"status": "error", "error": str(exc)}

        apply_result = await self._apply(
            params,
            ROUTE["reconfigure"],
            "Route",
            ROUTE["search"],
            lambda rows: all(row.get("uuid") != uuid for row in rows),
        )

        out: dict[str, Any] = {
            "status": "success",
            "uuid": uuid,
            "deleted": True,
        }
        out.update(apply_result)
        return out


class RmGatewayTool(_RoutingToolBase):
    """Delete a gateway."""

    name = "rm_gateway"
    description = "Delete a gateway; requires a confirm token"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "uuid": {"type": "string", "description": "Gateway uuid"},
            "confirm": {"type": "string", "optional": True},
            "apply": {
                "type": "boolean",
                "optional": True,
                "default": False,
            },
        },
        "required": ["uuid"],
    }

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Delete once confirmed.

        A gateway can be the default route, and every static route pointing at
        it goes with it, so the blast radius is larger than the object.
        """
        params = params or {}
        if not self.client:
            return self._no_client()
        uuid = (params.get("uuid") or "").strip()
        if not uuid:
            return {"status": "error", "error": "uuid is required"}

        if not validate_delete_confirm_token(
            "gateway", uuid, str(params.get("confirm") or "")
        ):
            token = issue_delete_confirm_token("gateway", uuid)
            return {
                "status": "confirmation_required",
                "uuid": uuid,
                "confirm_token": token["token"],
                "message": token["message"],
            }

        try:
            result = await self.client._make_request(
                "POST", f"{GATEWAY['delete']}/{uuid}", call_class="write", json={}
            )
        except Exception as exc:  # noqa: BLE001
            logger.exception("Failed to delete gateway")
            return {"status": "error", "error": str(exc)}

        # Nothing was removed, so there is nothing to apply.
        if isinstance(result, dict) and result.get("result") == "not found":
            return {
                "status": "error",
                "error": f"no gateway with uuid {uuid}; it may already be gone.",
            }

        apply_result = await self._apply(
            params,
            GATEWAY["reconfigure"],
            "Gateway",
            GATEWAY["search"],
            lambda rows: all(row.get("uuid") != uuid for row in rows),
        )

        out: dict[str, Any] = {
            "status": "success",
            "uuid": uuid,
            "deleted": True,
        }
        out.update(apply_result)
        return out
