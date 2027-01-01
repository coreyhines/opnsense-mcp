"""Interface list management tool for OPNsense."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterable

    from opnsense_mcp.utils.api import OPNsenseClient

logger = logging.getLogger(__name__)


class InterfaceNameError(ValueError):
    """An interface name that matches, but not one single device."""

    def __init__(self, message: str, devices: list[str]) -> None:
        """Keep the devices, so that a caller can show the choice."""
        super().__init__(message)
        self.devices = devices


def match_interface(name: str, entries: Iterable[dict[str, Any]]) -> str | None:
    """Find the one device that an interface name means, or None.

    An exact device name wins, then the identifier, then the description, the
    last two in any case. Nothing makes descriptions unique, and a description
    can even be another interface's device name.

    Raises:
        InterfaceNameError: If several devices match, or the match has none.

    """
    wanted = name.strip().lower()
    if not wanted:
        return None
    rows = list(entries)
    if any(row.get("device") == name for row in rows):
        return name
    for field in ("identifier", "description"):
        matches = [
            row for row in rows if str(row.get(field) or "").strip().lower() == wanted
        ]
        if not matches:
            continue
        devices = sorted({str(row.get("device") or "") for row in matches} - {""})
        if len(devices) > 1:
            raise InterfaceNameError(
                f"Interface {name!r} is the {field} of several devices: "
                f"{', '.join(devices)}. Give the device name.",
                devices,
            )
        if not devices or not all(row.get("device") for row in matches):
            raise InterfaceNameError(
                f"Interface {name!r} is known, but the interface list gives no "
                "device for it",
                devices,
            )
        return devices[0]
    return None


class InterfaceListTool:
    """Tool for getting available firewall interface names."""

    name = "interface_list"
    description = "Get available interface names for firewall rules"
    input_schema = {
        "properties": {
            "resolve": {
                "description": (
                    "Logical name or description to resolve to its device, "
                    "e.g. WAN; the result gains resolved_device"
                ),
                "optional": True,
                "type": "string",
            },
        },
        "required": [],
        "type": "object",
    }

    def __init__(self, client: OPNsenseClient | None) -> None:
        """
        Initialize the interface list tool.

        Args:
            client: OPNsense client instance for API communication.

        """
        self.client = client

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """
        Get available interface names for firewall rules.

        Args:
            params: Optional execution parameters. If 'resolve' is set, resolve that logical name.

        Returns:
            Dictionary containing interface names and descriptions, and resolved device if requested.

        Note:
            Uses /api/interfaces/overview/export as the primary source. See issue #2 for long-term refactor plan.

        """
        try:
            if not self.client:
                return {
                    "interfaces": {},
                    "status": "error",
                    "error": "No client available",
                }
            overview = await self.client._make_request(
                "GET", "/api/interfaces/overview/export"
            )
            merged: dict[str, Any] = {}
            if isinstance(overview, list):
                # If the API returns a list, convert to dict by device or identifier
                for entry in overview:
                    key = (
                        entry.get("device")
                        or entry.get("identifier")
                        or entry.get("name")
                    )
                    if key:
                        merged[key] = entry
            elif isinstance(overview, dict):
                merged = {k: v for k, v in overview.items() if isinstance(v, dict)}
            # Optionally supplement with ARP/NDP
            warning = None
            try:
                for entry in await self.client.get_interfaces():
                    if entry.get("name") and entry["name"] not in merged:
                        merged[entry["name"]] = entry
            except Exception as e:
                if not merged:
                    raise
                logger.warning("Failed to supplement with ARP/NDP: %s", e)
                warning = f"Interfaces seen only in ARP/NDP may be missing: {e}"
            result = {
                "interfaces": merged,
                "total": len(merged),
                "status": "success" if merged else "error",
                "error": None if merged else "No interfaces found",
            }
            if warning:
                result["warning"] = warning
            # If 'resolve' param is set, resolve logical name
            if params and "resolve" in params:
                result["resolved_device"] = None
                try:
                    result["resolved_device"] = match_interface(
                        params["resolve"], merged.values()
                    )
                except InterfaceNameError as exc:
                    result["status"] = "error"
                    result["error"] = str(exc)
                    result["matching_devices"] = exc.devices
            return result
        except Exception as e:
            logger.exception("Failed to get interface list")
            return {"interfaces": {}, "status": "error", "error": str(e)}
