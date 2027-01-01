"""Firewall rules management tool for OPNsense."""

import asyncio
import logging
import re
from typing import Any

from pydantic import BaseModel

from opnsense_mcp.tools.fw_groups import GROUP
from opnsense_mcp.utils.api import OPNsenseClient
from opnsense_mcp.utils.interface_overview import overview_entries
from opnsense_mcp.utils.mock_api import MockOPNsenseClient

logger = logging.getLogger(__name__)


def _parse_sequence(value: Any) -> int:
    """Coerce rule sequence to int."""
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _parse_boolish(val: Any) -> bool:
    """Parse OPNsense API 0/1 strings or booleans."""
    if isinstance(val, bool):
        return val
    return str(val).lower() in ("1", "true", "yes")


def _parse_enabled_filter(val: Any) -> bool | None:
    """Parse the `enabled` filter strictly; None when it is neither true nor false.

    `_parse_boolish` reads anything unrecognised as False, which is right for a
    row value but wrong for a filter: `enabled="maybe"` would quietly list only
    the disabled rules.
    """
    if isinstance(val, bool):
        return val
    text = str(val).strip().lower()
    if text in ("1", "true", "yes"):
        return True
    if text in ("0", "false", "no"):
        return False
    return None


def _reported_total(response: dict[str, Any], row_count: int) -> int:
    """The rule count searchRule says exists, falling back to the rows it sent."""
    try:
        return int(response.get("total"))
    except (TypeError, ValueError):
        return row_count


def _map_search_rule_row(rule: dict[str, Any]) -> dict[str, Any]:
    """Normalize searchRule API row or mock rule dict into the fw_rules output shape."""
    if isinstance(rule.get("source"), dict):
        src = rule["source"]
        dst = rule.get("destination") or {}
        return {
            "id": str(rule.get("uuid") or rule.get("id", "")),
            "sequence": _parse_sequence(rule.get("sequence")),
            "interface": str(rule.get("interface", "")),
            "direction": str(rule.get("direction", "")),
            "ipprotocol": str(rule.get("ipprotocol", "")),
            "protocol": str(rule.get("protocol", "")),
            "source": {
                "net": str(src.get("net", "")),
                "port": str(src.get("port", "")),
            },
            "destination": {
                "net": str(dst.get("net", "")),
                "port": str(dst.get("port", "")),
            },
            "source_not": _parse_boolish(rule.get("source_not")),
            "destination_not": _parse_boolish(rule.get("destination_not")),
            "action": str(rule.get("action", "")),
            "enabled": _parse_boolish(rule.get("enabled")),
            "description": str(rule.get("description") or ""),
            "gateway": str(rule.get("gateway") or ""),
            "log": _parse_boolish(rule.get("log")),
            "quick": _parse_boolish(rule.get("quick")),
        }

    return {
        "id": str(rule.get("uuid") or rule.get("id", "")),
        "sequence": _parse_sequence(rule.get("sequence")),
        "interface": str(rule.get("interface", "")),
        "direction": str(rule.get("direction", "")),
        "ipprotocol": str(rule.get("ipprotocol", "")),
        "protocol": str(rule.get("protocol", "")),
        # searchRule rows key the nets as source_net/destination_net. Reading
        # `source`/`destination` here returned "" for every rule, so the whole
        # ruleset read as any->any. The bare names stay as a fallback for rows
        # that carry them.
        "source": {
            "net": str(rule.get("source_net") or rule.get("source") or ""),
            "port": str(rule.get("source_port", "")),
        },
        "destination": {
            "net": str(rule.get("destination_net") or rule.get("destination") or ""),
            "port": str(rule.get("destination_port", "")),
        },
        "source_not": _parse_boolish(rule.get("source_not")),
        "destination_not": _parse_boolish(rule.get("destination_not")),
        "action": str(rule.get("action", "")),
        "enabled": _parse_boolish(rule.get("enabled")),
        "description": str(rule.get("description") or ""),
        "gateway": str(rule.get("gateway") or ""),
        "log": _parse_boolish(rule.get("log")),
        "quick": _parse_boolish(rule.get("quick")),
    }


class FirewallEndpoint(BaseModel):
    """Model for firewall rule endpoints."""

    net: str
    port: str


class FirewallRule(BaseModel):
    """Model for firewall rule entries."""

    id: str
    sequence: int
    interface: str
    direction: str
    ipprotocol: str
    protocol: str
    source: FirewallEndpoint
    destination: FirewallEndpoint
    source_not: bool = False
    destination_not: bool = False
    action: str
    enabled: bool
    description: str | None = None
    gateway: str | None = None
    log: bool | None = None
    quick: bool | None = None


class FwRulesTool:
    """Tool for retrieving and managing firewall rules in OPNsense."""

    name = "fw_rules"
    description = "Get firewall rules exposed by the OPNsense Firewall Automation API (Firewall → Automation). Rules that exist only under the classic Firewall → Rules UI may not appear here; see OPNsense API docs. Returns the current rule set for context and reasoning."
    input_schema = {
        "properties": {
            "action": {
                "description": "Filter by action (pass, block, reject, etc.)",
                "optional": True,
                "type": "string",
            },
            "enabled": {
                "description": "Filter by enabled status",
                "optional": True,
                "type": "boolean",
            },
            "interface": {
                "description": "Filter by interface name "
                "(supports partial matching and "
                "groups)",
                "optional": True,
                "type": "string",
            },
            "protocol": {
                "description": "Filter by protocol (tcp, udp, icmp, etc.)",
                "optional": True,
                "type": "string",
            },
        },
        "required": [],
        "type": "object",
    }

    def __init__(self, client: OPNsenseClient | MockOPNsenseClient | None) -> None:
        """
        Initialize the firewall rules tool.

        Args:
            client: OPNsense client instance for API communication.

        """
        self.client = client
        self._interface_groups_cache = None
        self._interface_aliases_cache = None

    async def _get_interface_groups(self) -> list[dict[str, Any]]:
        """
        Get interface groups from OPNsense API.

        Returns:
            List of interface group dictionaries.

        """
        if self._interface_groups_cache is not None:
            return self._interface_groups_cache

        # The group controller has search_item, not searchRule, and keys a
        # row by `ifname` with `members` as a comma string. The old call
        # 404'd and was swallowed, so group resolution never ran.
        response = await self.client._make_request(
            "POST", GROUP["search"], json={"current": 1, "rowCount": 500}
        )

        groups = []
        rows = response.get("rows", []) if isinstance(response, dict) else []
        for group in rows:
            groups.append(
                {
                    "name": str(group.get("ifname", "")),
                    "members": [
                        m.strip()
                        for m in str(group.get("members", "")).split(",")
                        if m.strip()
                    ],
                    "description": group.get("descr", ""),
                }
            )

        self._interface_groups_cache = groups
        return groups

    async def _get_interface_aliases(self) -> list[dict[str, Any]]:
        """
        Get interface aliases from OPNsense API.

        Returns:
            List of interface alias dictionaries.

        Raises:
            ValueError: If the answer lists no interfaces.

        """
        if self._interface_aliases_cache is not None:
            return self._interface_aliases_cache

        # Try to get interface aliases
        response = await self.client._make_request(
            "GET", "/api/interfaces/overview/export"
        )

        # Rules carry the identifier, so an unassigned port has nothing to match.
        aliases = [
            {
                "name": str(entry["identifier"]),
                "description": str(entry.get("description") or ""),
                "device": str(entry.get("device") or ""),
            }
            for entry in overview_entries(response)
            if entry.get("identifier")
        ]

        self._interface_aliases_cache = aliases
        return aliases

    async def _resolve_interface_name(
        self, iface_query: str, *, partial: bool = True
    ) -> list[str]:
        """
        Resolve interface name to list of actual interface names.

        An exact identifier, description, device or group name wins. Only
        without one, and when ``partial`` allows it, does part of an identifier
        match: "opt3" must not select the rules of "opt30".

        Args:
            iface_query: Interface name query string.
            partial: Whether part of an identifier may match.

        Returns:
            List of resolved interface names; empty for an unknown name.

        """
        wanted = iface_query.strip().lower()
        if not wanted:
            return []

        resolved = []

        # Fetch groups and aliases in parallel
        groups, aliases = await asyncio.gather(
            self._get_interface_groups(),
            self._get_interface_aliases(),
        )

        # Exact, not substring: on the live firewall "trustedNets" is a
        # substring of "unTrustedNets". A group's own rules belong to it too.
        for group in groups:
            if group["name"] and wanted == group["name"].lower():
                resolved.append(group["name"])
                resolved.extend(group["members"])

        # In this order: a description can be another interface's identifier.
        for field in ("device", "name", "description"):
            exact = [a["name"] for a in aliases if a[field].strip().lower() == wanted]
            if exact:
                resolved.extend(exact)
                break
        if not resolved and partial:
            resolved = [a["name"] for a in aliases if wanted in a["name"].lower()]
        return resolved

    async def _get_rules(self) -> tuple[list[dict[str, Any]], int, str | None]:
        """
        Get firewall rules via the client (POST searchRule on real API).

        Returns:
            (rules, reported_total, error_message). reported_total is the
            API's own `total`; error_message is set when the fetch fails.

        """
        if self.client is None:
            return [], 0, "No client available"
        try:
            response = await self.client.search_firewall_rules(row_count=1000)
        except Exception as e:
            logger.exception("Failed to get firewall rules")
            return [], 0, str(e)
        raw_rows = response.get("rows") if isinstance(response, dict) else None
        if not isinstance(raw_rows, list):
            return [], 0, "searchRule response carries no rows list"
        rules = [_map_search_rule_row(r) for r in raw_rows if isinstance(r, dict)]
        return rules, _reported_total(response, len(raw_rows)), None

    async def _filter_rules_by_interface(
        self, rules: list[dict[str, Any]], interface_query: str
    ) -> list[dict[str, Any]]:
        """
        Filter rules by interface name.

        Filter rules by exact interface token with group resolution.

        Args:
            rules: List of rule dictionaries to filter.
            interface_query: Interface name query string.

        Returns:
            List of filtered rule dictionaries.

        Raises:
            ValueError: If nothing on the firewall has that name. An empty list
                would say that the interface has no rules.

        """
        wanted = interface_query.strip().lower()
        if not wanted:
            return rules

        def on(names: set[str]) -> list[dict[str, Any]]:
            return [
                rule
                for rule in rules
                if names
                & {
                    name.strip().lower()
                    for name in str(rule.get("interface", "")).split(",")
                }
            ]

        named = on({wanted})
        # These are never a group, so their own rules need no lookup.
        if named and wanted in {"lan", "wan", "opt1", "opt2", "loopback", "any"}:
            return named

        # A name that a rule carries is exact, listed or not.
        # "opt1" is a whole identifier too, never a part of "opt12".
        whole = bool(named) or re.fullmatch(r"opt\d+", wanted) is not None
        resolved = await self._resolve_interface_name(
            interface_query, partial=not whole
        )
        if not resolved and not named:
            raise ValueError(
                f"{interface_query!r} is not the name of an interface, an "
                "interface group or an interface in any rule"
            )
        return on({wanted} | {name.strip().lower() for name in resolved} - {""})

    async def _filter_rules_by_action(
        self, rules: list[dict[str, Any]], action: str
    ) -> list[dict[str, Any]]:
        """
        Filter rules by action.

        Args:
            rules: List of rule dictionaries to filter.
            action: Action to filter by.

        Returns:
            List of filtered rule dictionaries.

        """
        if not action:
            return rules

        return [
            rule for rule in rules if rule.get("action", "").lower() == action.lower()
        ]

    async def _filter_rules_by_protocol(
        self, rules: list[dict[str, Any]], protocol: str
    ) -> list[dict[str, Any]]:
        """
        Filter rules by protocol.

        Args:
            rules: List of rule dictionaries to filter.
            protocol: Protocol to filter by.

        Returns:
            List of filtered rule dictionaries.

        """
        if not protocol:
            return rules

        return [
            rule
            for rule in rules
            if rule.get("protocol", "").lower() == protocol.lower()
        ]

    async def _filter_rules_by_enabled(
        self, rules: list[dict[str, Any]], enabled: bool
    ) -> list[dict[str, Any]]:
        """
        Filter rules by enabled status.

        Args:
            rules: List of rule dictionaries to filter.
            enabled: Enabled status to filter by.

        Returns:
            List of filtered rule dictionaries.

        """
        return [rule for rule in rules if rule.get("enabled", False) == enabled]

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """
        Return the current firewall rule set with optional filtering.

        Args:
            params: Optional filtering parameters including interface, action, protocol, enabled.

        Returns:
            Dictionary containing firewall rules and metadata.

        """
        # FastMCP passes every omitted optional argument as an explicit None.
        # Filters used to run on key presence, so `enabled=None` compared every
        # rule against None and returned none of them while total_all said 204
        # (#113). Dropping the nulls here means a filter runs only when given.
        params = {k: v for k, v in (params or {}).items() if v is not None}
        filters_applied = {
            "interface": params.get("interface"),
            "action": params.get("action"),
            "protocol": params.get("protocol"),
            "enabled": params.get("enabled"),
        }

        try:
            if not self.client:
                return {
                    "rules": [],
                    "total": 0,
                    "status": "error",
                    "error": "No client available",
                }

            enabled_filter: bool | None = None
            if "enabled" in params:
                enabled_filter = _parse_enabled_filter(params["enabled"])
                if enabled_filter is None:
                    return {
                        "rules": [],
                        "total": 0,
                        "status": "error",
                        "error": (
                            f"enabled must be true or false, got {params['enabled']!r}"
                        ),
                        "filters_applied": filters_applied,
                    }

            # Get all rules (same endpoint as OPNsenseClient.get_firewall_rules)
            all_rules, reported_total, fetch_error = await self._get_rules()
            if fetch_error:
                return {
                    "rules": [],
                    "total": 0,
                    "total_all": 0,
                    "status": "error",
                    "error": fetch_error,
                    "filters_applied": filters_applied,
                }

            # The firewall says rules exist and none survived the read: that is
            # a failed read, not an empty ruleset.
            if reported_total > 0 and not all_rules:
                return {
                    "rules": [],
                    "total": 0,
                    "total_all": 0,
                    "total_reported": reported_total,
                    "status": "error",
                    "error": (
                        f"searchRule reported {reported_total} rules but none "
                        "could be read"
                    ),
                    "filters_applied": filters_applied,
                }

            # Apply filters
            filtered_rules = all_rules

            # Filter by interface
            if "interface" in params:
                filtered_rules = await self._filter_rules_by_interface(
                    filtered_rules, params["interface"]
                )

            # Filter by action
            if "action" in params:
                filtered_rules = await self._filter_rules_by_action(
                    filtered_rules, params["action"]
                )

            # Filter by protocol
            if "protocol" in params:
                filtered_rules = await self._filter_rules_by_protocol(
                    filtered_rules, params["protocol"]
                )

            # Filter by enabled status
            if enabled_filter is not None:
                filtered_rules = await self._filter_rules_by_enabled(
                    filtered_rules, enabled_filter
                )

            return {
                "rules": filtered_rules,
                "total": len(filtered_rules),
                "total_all": len(all_rules),
                "total_reported": reported_total,
                # searchRule is read with rowCount=1000; past that the list is
                # partial and the caller should know.
                "truncated": len(all_rules) < reported_total,
                "status": "success",
                "filters_applied": filters_applied,
            }

        except Exception as e:
            logger.exception("Failed to get firewall rules")
            return {"rules": [], "total": 0, "status": "error", "error": str(e)}
