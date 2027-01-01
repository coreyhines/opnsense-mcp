"""Firewall rule toggle tool for OPNsense."""

import logging
from typing import Any

from opnsense_mcp.utils.api import OPNsenseClient
from opnsense_mcp.utils.safe_log import shown_id

logger = logging.getLogger(__name__)


class ToggleFwRuleTool:
    """Tool for enabling or disabling an existing firewall rule."""

    name = "toggle_fw_rule"
    description = "Enable or disable a firewall rule"
    input_schema = {
        "type": "object",
        "properties": {
            "rule_uuid": {
                "type": "string",
                "description": "UUID of the rule to toggle (from fw_rule(action='list'))",
            },
            "enabled": {
                "type": "boolean",
                "description": "True to enable the rule, False to disable it",
            },
            "apply": {
                "type": "boolean",
                "description": "Apply changes immediately (default: true)",
                "optional": True,
                "default": True,
            },
        },
        "required": ["rule_uuid", "enabled"],
    }

    def __init__(self, client: OPNsenseClient | None) -> None:
        """
        Initialize the firewall rule toggle tool.

        Args:
            client: OPNsense client instance for API communication.

        """
        self.client = client

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """
        Enable or disable a firewall rule by UUID.

        Args:
            params: Dict with rule_uuid, enabled, and optional apply.

        Returns:
            Dictionary containing the rule UUID, new enabled state, and status.

        """
        if params is None:
            params = {}

        if not self.client:
            return {"status": "error", "error": "No client available"}

        rule_uuid = params.get("rule_uuid", "").strip()
        if not rule_uuid:
            return {"status": "error", "error": "rule_uuid is required"}

        if "enabled" not in params:
            return {"status": "error", "error": "enabled is required"}

        enabled_raw = params["enabled"]
        if isinstance(enabled_raw, bool):
            enabled = enabled_raw
        elif isinstance(enabled_raw, str):
            enabled = enabled_raw.strip().lower() in ("true", "1", "yes", "on")
        elif isinstance(enabled_raw, (int, float)):
            enabled = bool(enabled_raw)
        else:
            return {"status": "error", "error": "enabled must be a bool-like value"}
        apply_changes = params.get("apply", True)

        try:
            await self.client.toggle_firewall_rule(rule_uuid, enabled)
        except Exception as e:
            logger.exception("Failed to toggle firewall rule")
            return {"status": "error", "error": str(e)}

        # Applied as its own phase: a failed reload must not report the
        # completed toggle as failed.
        applied, apply_error = False, ""
        if apply_changes:
            try:
                await self.client.apply_firewall_changes()
                applied = True
            except Exception as e:  # noqa: BLE001 - surfaced as apply_error
                logger.warning(
                    "Rule %s toggled but not applied: %s", shown_id(rule_uuid), e
                )
                apply_error = str(e)

        out: dict[str, Any] = {
            "uuid": rule_uuid,
            "enabled": enabled,
            "applied": applied,
            "status": "success",
        }
        if apply_error:
            out["apply_error"] = apply_error
        return out
