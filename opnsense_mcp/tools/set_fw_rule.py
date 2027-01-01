"""Firewall rule edit tool for OPNsense."""

import logging
from typing import Any

from opnsense_mcp.utils.api import OPNsenseClient
from opnsense_mcp.utils.fw_placement import check_placement, placement_warnings
from opnsense_mcp.utils.safe_log import shown_id

logger = logging.getLogger(__name__)

# Fields that can be edited on an existing rule
_EDITABLE_FIELDS = {
    "description",
    "interface",
    "direction",
    "ipprotocol",
    "protocol",
    "action",
    "enabled",
    "gateway",
    "sequence",
    "log",
    "quick",
    "source_not",
    "destination_not",
    "interfacenot",
}


class SetFwRuleTool:
    """Tool for editing fields of an existing firewall rule."""

    name = "set_fw_rule"
    description = "Edit fields of an existing firewall rule"
    input_schema = {
        "type": "object",
        "properties": {
            "rule_uuid": {
                "type": "string",
                "description": "UUID of the rule to edit (from fw_rule(action='list'))",
            },
            "description": {
                "type": "string",
                "description": "New rule description",
                "optional": True,
            },
            "interface": {
                "type": "string",
                "description": "Network interface (e.g. 'lan', 'wan', 'opt1')",
                "optional": True,
            },
            "direction": {
                "type": "string",
                "description": "'in' or 'out'",
                "optional": True,
            },
            "ipprotocol": {
                "type": "string",
                "description": "'inet' (IPv4) or 'inet6' (IPv6)",
                "optional": True,
            },
            "protocol": {
                "type": "string",
                "description": "Protocol: 'any', 'tcp', 'udp', 'icmp', etc.",
                "optional": True,
            },
            "source_net": {
                "type": "string",
                "description": "Source network/IP (e.g. 'any', '192.168.1.0/24')",
                "optional": True,
            },
            "source_port": {
                "type": "string",
                "description": "Source port or 'any'",
                "optional": True,
            },
            "destination_net": {
                "type": "string",
                "description": "Destination network/IP (e.g. 'any', '172.20.0.1')",
                "optional": True,
            },
            "destination_port": {
                "type": "string",
                "description": "Destination port or 'any'",
                "optional": True,
            },
            "sequence": {
                "type": "integer",
                "description": (
                    "Position within the rule's priority group; lower runs first. "
                    "The result's placement reports any enabled quick rule that "
                    "matches first."
                ),
                "optional": True,
            },
            "log": {
                "type": "boolean",
                "description": "Log packets matched by this rule",
                "optional": True,
            },
            "quick": {
                "type": "boolean",
                "description": "Stop evaluating further rules on a match",
                "optional": True,
            },
            "source_not": {
                "type": "boolean",
                "description": "Invert the source match",
                "optional": True,
            },
            "destination_not": {
                "type": "boolean",
                "description": "Invert the destination match",
                "optional": True,
            },
            "interfacenot": {
                "type": "boolean",
                "description": "Invert the interface match",
                "optional": True,
            },
            "action": {
                "type": "string",
                "description": "'pass', 'block', or 'reject'",
                "optional": True,
            },
            "enabled": {
                "type": "boolean",
                "description": "Enable or disable the rule",
                "optional": True,
            },
            "gateway": {
                "type": "string",
                "description": "Gateway for policy routing (optional)",
                "optional": True,
            },
            "apply": {
                "type": "boolean",
                "description": "Apply changes immediately (default: true)",
                "optional": True,
                "default": True,
            },
        },
        "required": ["rule_uuid"],
    }

    def __init__(self, client: OPNsenseClient | None) -> None:
        """
        Initialize the firewall rule edit tool.

        Args:
            client: OPNsense client instance for API communication.

        """
        self.client = client

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """
        Edit fields of an existing firewall rule.

        Args:
            params: Dict with rule_uuid and any fields to update.

        Returns:
            Dictionary containing the rule UUID and status.

        """
        if params is None:
            params = {}

        if not self.client:
            return {"status": "error", "error": "No client available"}

        rule_uuid = params.get("rule_uuid", "").strip()
        if not rule_uuid:
            return {"status": "error", "error": "rule_uuid is required"}

        # Build the update payload from provided editable fields
        rule_data: dict[str, Any] = {}
        for field in _EDITABLE_FIELDS:
            if field in params:
                rule_data[field] = params[field]

        # Pass source/destination through as flat keys. Filling the omitted half
        # with "any" would silently widen the rule; the client preserves whatever
        # the caller does not supply.
        for key in ("source_net", "source_port", "destination_net", "destination_port"):
            if key in params and params[key] is not None:
                rule_data[key] = params[key]

        if not rule_data:
            return {"status": "error", "error": "No fields to update were provided"}

        sequence = rule_data.get("sequence")
        if "sequence" in rule_data and (
            isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1
        ):
            return {"status": "error", "error": "sequence must be a positive integer"}

        apply_changes = params.get("apply", True)

        try:
            await self.client.update_firewall_rule(rule_uuid, rule_data)
        except Exception as e:
            logger.exception("Failed to edit firewall rule")
            return {"status": "error", "error": str(e)}

        # Applied as its own phase: a failed reload must not report the
        # completed update as failed.
        applied, apply_error = False, ""
        if apply_changes:
            try:
                await self.client.apply_firewall_changes()
                applied = True
            except Exception as e:  # noqa: BLE001 - surfaced as apply_error
                logger.warning(
                    "Rule %s updated but not applied: %s", shown_id(rule_uuid), e
                )
                apply_error = str(e)

        out: dict[str, Any] = {
            "uuid": rule_uuid,
            "updated_fields": list(rule_data.keys()),
            "applied": applied,
            "status": "success",
        }
        # Checked after the apply, so an alias it loaded is not reported empty.
        out["placement"] = await check_placement(self.client, rule_uuid)
        warnings = placement_warnings(out["placement"])
        if warnings:
            out["warnings"] = warnings
        if apply_error:
            out["apply_error"] = apply_error
        return out
