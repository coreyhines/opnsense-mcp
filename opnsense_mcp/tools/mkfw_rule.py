"""Firewall rule creation tool for OPNsense."""

import logging
from typing import Any

from pydantic import BaseModel, field_validator

from opnsense_mcp.utils.api import OPNsenseClient
from opnsense_mcp.utils.fw_placement import check_placement, placement_warnings
from opnsense_mcp.utils.safe_log import shown_id

logger = logging.getLogger(__name__)


class FirewallRuleSpec(BaseModel):
    """Specification for creating a firewall rule."""

    id: str = ""
    sequence: int = 0
    description: str
    interface: str = "lan"
    direction: str = "in"
    ipprotocol: str = "inet"
    protocol: str = "any"
    source: dict[str, str] | None = None
    destination: dict[str, str] | None = None
    action: str = "pass"
    enabled: bool = True
    gateway: str = ""
    log: bool = False

    @field_validator("sequence")
    @classmethod
    def validate_sequence(cls, v: int) -> int:
        """Reject a negative sequence; 0 leaves placement to the firewall."""
        if v < 0:
            raise ValueError("sequence must be a positive integer")
        return v

    @field_validator("action")
    @classmethod
    def validate_action(cls, v: str) -> str:
        """
        Validate the action field value.

        Args:
            v: Action value to validate.

        Returns:
            Validated action value.

        """
        allowed = ["pass", "block", "reject"]
        if v not in allowed:
            raise ValueError(f"Action must be one of {allowed}")
        return v

    @field_validator("direction")
    @classmethod
    def validate_direction(cls, v: str) -> str:
        """
        Validate the direction field value.

        Args:
            v: Direction value to validate.

        Returns:
            Validated direction value.

        """
        allowed = ["in", "out"]
        if v not in allowed:
            raise ValueError(f"Direction must be one of {allowed}")
        return v

    @field_validator("ipprotocol")
    @classmethod
    def validate_ipprotocol(cls, v: str) -> str:
        """
        Validate the IP protocol field value.

        Args:
            v: IP protocol value to validate.

        Returns:
            Validated IP protocol value.

        """
        allowed = ["inet", "inet6", "inet46"]
        if v not in allowed:
            raise ValueError(f"IP protocol must be one of {allowed}")
        return v

    def model_dump(self, **kwargs):
        """Override model_dump to handle None values for source/destination."""
        data = super().model_dump(**kwargs)

        # Set default values for source and destination if they're None
        if data.get("source") is None:
            data["source"] = {"net": "any", "port": "any"}
        if data.get("destination") is None:
            data["destination"] = {"net": "any", "port": "any"}

        return data


class MkfwRuleTool:
    """Tool for creating firewall rules in OPNsense."""

    name = "mkfw_rule"
    description = "Create firewall rules"
    input_schema = {
        "type": "object",
        "properties": {
            "description": {"type": "string"},
            "interface": {"type": "string", "default": "lan"},
            "direction": {"type": "string", "default": "in"},
            "ipprotocol": {"type": "string", "default": "inet"},
            "protocol": {"type": "string", "default": "any"},
            "source_net": {"type": "string", "default": "any"},
            "source_port": {"type": "string", "default": "any"},
            "destination_net": {"type": "string", "default": "any"},
            "destination_port": {"type": "string", "default": "any"},
            "action": {"type": "string", "default": "pass"},
            "enabled": {"type": "boolean", "default": True},
            "gateway": {"type": "string", "default": ""},
            "sequence": {
                "type": "integer",
                "description": (
                    "Position within the rule's priority group; lower runs first. "
                    "Omitted, the firewall appends the rule at the end. A rule on "
                    "several interfaces, or none, is floating and sorts ahead of "
                    "every single-interface rule. The result's placement reports "
                    "any enabled quick rule that matches first."
                ),
            },
            "log": {
                "type": "boolean",
                "default": False,
                "description": "Log packets matched by this rule",
            },
            "apply": {"type": "boolean", "default": True},
        },
        "required": ["description"],
    }

    def __init__(self, client: OPNsenseClient | None) -> None:
        """
        Initialize the firewall rule creation tool.

        Args:
            client: OPNsense client instance for API communication.

        """
        self.client = client

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """
        Create a new firewall rule and optionally apply changes.

        Args:
            params: Rule creation parameters including description, interface, etc.

        Returns:
            Dictionary containing rule creation results.

        """
        if params is None:
            params = {}

        if not self.client:
            return {"status": "error", "error": "No client available"}

        try:
            # Convert flat parameters to nested format for OPNsense API
            api_params = params.copy()
            apply_changes = bool(api_params.pop("apply", True))

            # Convert source parameters
            if "source_net" in api_params or "source_port" in api_params:
                api_params["source"] = {
                    "net": api_params.pop("source_net", "any"),
                    "port": api_params.pop("source_port", "any"),
                }

            # Convert destination parameters
            if "destination_net" in api_params or "destination_port" in api_params:
                api_params["destination"] = {
                    "net": api_params.pop("destination_net", "any"),
                    "port": api_params.pop("destination_port", "any"),
                }

            # Create rule specification
            rule_spec = FirewallRuleSpec(**api_params)

            # Create the rule using the client
            result = await self.client.add_firewall_rule(rule_spec.model_dump())
            rule_uuid = result.get("uuid")
        except Exception as e:
            logger.exception("Failed to create firewall rule")
            return {"status": "error", "error": str(e)}

        # Applied as its own phase. Inside the write's try, a failed reload
        # reported a created rule as not created and dropped its uuid, so a
        # retry made a duplicate.
        applied, apply_error = False, ""
        if apply_changes:
            try:
                await self.client.apply_firewall_changes()
                applied = True
            except Exception as e:  # noqa: BLE001 - surfaced as apply_error
                logger.warning(
                    "Rule %s created but not applied: %s", shown_id(rule_uuid), e
                )
                apply_error = str(e)

        out: dict[str, Any] = {
            "rule_uuid": rule_uuid,
            "description": rule_spec.description,
            "interface": rule_spec.interface,
            "action": rule_spec.action,
            "applied": applied,
            "status": "success",
        }
        # Checked after the apply, so an alias it loaded is not reported empty.
        if rule_uuid:
            out["placement"] = await check_placement(self.client, rule_uuid)
            warnings = placement_warnings(out["placement"])
            if warnings:
                out["warnings"] = warnings
        if apply_error:
            out["apply_error"] = apply_error
        elif not applied:
            out["note"] = (
                "Rule created but not applied. Call fw_rule action='apply' to activate."
            )
        return out
