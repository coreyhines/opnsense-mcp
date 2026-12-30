"""Traffic shaper rule read tools."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from opnsense_mcp.tools.shaper_settings import (
    SHAPER_LIST_SEARCH_SCHEMA,
    fetch_shaper_node,
    parse_shaper_search_options,
    search_shaper_rules,
    shaper_not_found_response,
)
from opnsense_mcp.utils.shaper_fields import (
    RULE_FIELDS,
    FieldRefusedError,
    create_properties,
    parse_create,
    parse_update,
    refused_field_response,
    update_properties,
)
from opnsense_mcp.utils.shaper_module import (
    CONFIRM_SCHEMA,
    confirm_delete,
    gate_reload,
)
from opnsense_mcp.utils.shaper_mutation import (
    TOGGLE_ENABLED_SCHEMA,
    capture_pre_mutation_snapshot,
    finish_mutation,
    load_pipe_queue_rule_rows,
    mutation_snapshot_for_tool,
    target_description_map,
    toggle_shaper_resource,
)
from opnsense_mcp.utils.shaper_normalize import normalize_rule
from opnsense_mcp.utils.shaper_serialize import (
    merge_flat_into_rule_api_post,
    serialize_rule_api_post,
)
from opnsense_mcp.utils.shaper_types import (
    TOOL_STATUS_CONFIRMATION_REQUIRED,
    TOOL_STATUS_ERROR,
    TOOL_STATUS_SUCCESS,
    TOOL_STATUS_WARNING,
    FlatShaperRule,
    make_tool_response,
)
from opnsense_mcp.utils.shaper_write_helpers import (
    detect_idempotent_set,
    issue_delete_confirm_token,
    next_shaper_rule_sequence,
    shaper_api_result_ok,
    strict_write_flags,
    validate_delete_confirm_token,
    warn_lan_interface,
)

if TYPE_CHECKING:
    from opnsense_mcp.utils.api import OPNsenseClient
    from opnsense_mcp.utils.mock_api import MockOPNsenseClient

logger = logging.getLogger(__name__)

ClientT = "OPNsenseClient | MockOPNsenseClient | None"


def _failed_write_response(
    result: Any, *, action: str, snapshot_id: str | None = None
) -> dict[str, Any] | None:
    """Return an error envelope when the write endpoint rejected the request."""
    payload = result if isinstance(result, dict) else {}
    ok, detail = shaper_api_result_ok(payload)
    if ok:
        return None
    msg = detail or "write rejected"
    return make_tool_response(
        status=TOOL_STATUS_ERROR,
        structured={"error": msg, "api_result": result, "applied": False},
        summary=f"**Error:** Failed to {action} — {msg}",
        snapshot_id=snapshot_id,
    )


def _filter_rules(
    rules: list[FlatShaperRule],
    *,
    enabled: bool | None,
    description: str | None,
    interface: str | None,
) -> list[FlatShaperRule]:
    """Apply optional client-side filters to rule list."""
    result = rules
    if enabled is not None:
        result = [r for r in result if r.get("enabled") is enabled]
    if description:
        needle = description.lower()
        result = [r for r in result if needle in (r.get("description") or "").lower()]
    if interface:
        iface = interface.lower()
        result = [r for r in result if (r.get("interface") or "").lower() == iface]
    return result


def _format_rules_table(rules: list[FlatShaperRule]) -> str:
    """Markdown table for rule summaries."""
    if not rules:
        return "No rules found."
    lines = [
        "| Description | IF | Dir | Proto | Target | Enabled | UUID |",
        "|-------------|-----|-----|-------|--------|---------|------|",
    ]
    for rule in rules:
        desc = rule.get("description", "")
        iface = rule.get("interface", "")
        direction = rule.get("direction", "")
        proto = rule.get("proto", "")
        target = rule.get("target_uuid", "")
        en = "yes" if rule.get("enabled") else "no"
        uuid = rule.get("uuid", "")
        lines.append(
            f"| {desc} | {iface} | {direction} | {proto} | `{target}` | {en} | `{uuid}` |"
        )
    return "\n".join(lines)


def _find_rule(
    rules: list[FlatShaperRule],
    *,
    uuid: str | None,
    description: str | None,
) -> FlatShaperRule | None:
    """Match one rule by uuid (exact) or description substring."""
    if uuid:
        for rule in rules:
            if rule.get("uuid") == uuid:
                return rule
    if description:
        needle = description.lower()
        for rule in rules:
            if needle in (rule.get("description") or "").lower():
                return rule
    return None


class ListShaperRulesTool:
    """List traffic shaper rules (flat normalized view)."""

    name = "list_shaper_rules"
    description = "List traffic shaper rules with optional filters"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "enabled": {
                "type": "boolean",
                "description": "When set, filter to enabled or disabled rules only",
            },
            "description": {
                "type": "string",
                "description": "Optional description substring filter",
            },
            "interface": {
                "type": "string",
                "description": "Optional interface name filter (e.g. wan)",
            },
            **SHAPER_LIST_SEARCH_SCHEMA,
        },
        "required": [],
    }

    def __init__(self, client: ClientT) -> None:
        """Initialize with an OPNsense API client."""
        self.client = client

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Fetch and return all rules."""
        params = params or {}
        if not self.client:
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={"error": "No client available"},
                summary="**Error:** No OPNsense client configured.",
            )

        enabled = params.get("enabled")
        if enabled is not None:
            enabled = bool(enabled)
        description = str(params.get("description") or "").strip() or None
        interface = str(params.get("interface") or "").strip() or None
        row_count, fetch_all = parse_shaper_search_options(
            row_count=params.get("row_count"),
            fetch_all=params.get("fetch_all"),
        )

        try:
            rules = await search_shaper_rules(
                self.client,
                row_count=row_count,
                fetch_all=fetch_all,
            )
            rules = _filter_rules(
                rules,
                enabled=enabled,
                description=description,
                interface=interface,
            )
        except Exception as exc:
            logger.exception("Failed to list shaper rules")
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={"error": str(exc)},
                summary=f"**Error:** Failed to list rules — {exc}",
            )

        summary = (
            f"**Traffic Shaper Rules** — {len(rules)} rule(s)\n\n"
            f"{_format_rules_table(rules)}"
        )
        return make_tool_response(
            status=TOOL_STATUS_SUCCESS,
            structured={"rules": rules, "count": len(rules)},
            summary=summary,
        )


class GetShaperRuleTool:
    """Get one traffic shaper rule by uuid or description."""

    name = "get_shaper_rule"
    description = "Get one traffic shaper rule by uuid or description substring"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "uuid": {
                "type": "string",
                "description": "Rule UUID",
            },
            "description": {
                "type": "string",
                "description": "Description substring when uuid is omitted",
            },
        },
        "required": [],
    }

    def __init__(self, client: ClientT) -> None:
        """Initialize with an OPNsense API client."""
        self.client = client

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Fetch one rule by uuid or description."""
        params = params or {}
        if not self.client:
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={"error": "No client available"},
                summary="**Error:** No OPNsense client configured.",
            )

        uuid = str(params.get("uuid") or "").strip() or None
        description = str(params.get("description") or "").strip() or None
        if not uuid and not description:
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={"error": "uuid or description required"},
                summary="**Error:** Provide `uuid` or `description` to identify a rule.",
            )

        try:
            if uuid:
                row = await fetch_shaper_node(self.client, "rule", uuid)
                if row:
                    rule = normalize_rule({**row, "uuid": row.get("uuid", uuid)})
                else:
                    rules = await search_shaper_rules(self.client)
                    rule = _find_rule(rules, uuid=uuid, description=None)
            else:
                rules = await search_shaper_rules(self.client)
                rule = _find_rule(rules, uuid=None, description=description)
        except Exception as exc:
            logger.exception("Failed to get shaper rule")
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={"error": str(exc)},
                summary=f"**Error:** Failed to get rule — {exc}",
            )

        if rule is None:
            label = uuid or description or "?"
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={
                    "error": "rule not found",
                    "uuid": uuid,
                    "description": description,
                },
                summary=f"**Error:** No rule matched `{label}`.",
            )

        desc = rule.get("description", "")
        summary = (
            f"**Rule:** {desc}\n\n"
            f"- Interface: {rule.get('interface')} ({rule.get('direction')})\n"
            f"- Proto: {rule.get('proto')}\n"
            f"- Target UUID: `{rule.get('target_uuid')}`\n"
            f"- Enabled: {rule.get('enabled')}\n"
            f"- UUID: `{rule.get('uuid')}`"
        )
        return make_tool_response(
            status=TOOL_STATUS_SUCCESS,
            structured={"rule": rule},
            summary=summary,
        )


class AddShaperRuleTool:
    name = "add_shaper_rule"
    description = "Create a traffic shaper rule"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            **create_properties(RULE_FIELDS),
            "apply": {"type": "boolean", "default": True},
            "confirm": CONFIRM_SCHEMA,
            "mutation_snapshot_id": {"type": "string"},
            "capture_snapshot": {"type": "boolean", "default": True},
        },
        "required": ["description", "interface", "target_uuid"],
    }

    def __init__(self, client: ClientT) -> None:
        self.client = client

    @strict_write_flags
    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        params = params or {}
        if not self.client:
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={"error": "No client available"},
                summary="**Error:** No OPNsense client configured.",
            )
        try:
            flat: FlatShaperRule = parse_create(RULE_FIELDS, params)  # type: ignore[assignment]
        except FieldRefusedError as exc:
            return refused_field_response(exc)
        target_uuid = flat["target_uuid"]
        hints: list[str] = []
        lan_warn = warn_lan_interface(flat.get("interface", ""))
        if lan_warn:
            hints.append(lan_warn)
        try:
            pipe_rows, queue_rows, rule_rows = await load_pipe_queue_rule_rows(
                self.client
            )
            if not flat.get("sequence"):
                flat["sequence"] = next_shaper_rule_sequence(rule_rows)
            tmap = target_description_map(queue_rows, pipe_rows)
            if target_uuid not in tmap:
                return make_tool_response(
                    status=TOOL_STATUS_ERROR,
                    structured={
                        "error": "target_uuid not found",
                        "target_uuid": target_uuid,
                    },
                    summary=f"**Error:** Target `{target_uuid}` not found.",
                )
            change, question = await gate_reload(
                self.client,
                params,
                action="add rule",
                apply=bool(params.get("apply", True)),
            )
            if question is not None:
                return question
            snapshot_id = await mutation_snapshot_for_tool(
                self.client,
                params,
                description=f"Before add rule {flat.get('description')}",
            )
            payload = serialize_rule_api_post(flat, tmap)
            result = await self.client._make_request(
                "POST", "/trafficshaper/settings/add_rule/", json=payload
            )
            rejected = _failed_write_response(
                result, action="add rule", snapshot_id=snapshot_id
            )
            if rejected is not None:
                return rejected
            rule_uuid = result.get("id") or result.get("uuid", "")
            flat["uuid"] = str(rule_uuid)
        except Exception as exc:
            logger.exception("Failed to add shaper rule")
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={"error": str(exc)},
                summary=f"**Error:** Failed to add rule — {exc}",
            )
        return await finish_mutation(
            self.client,
            module_change=change,
            snapshot_id=snapshot_id,
            apply=bool(params.get("apply", True)),
            summary=f"**Added rule** `{flat.get('description')}` (UUID `{rule_uuid}`).",
            structured={"rule": flat, "api_result": result},
            hints=hints,
        )


class SetShaperRuleTool:
    name = "set_shaper_rule"
    description = "Update a traffic shaper rule"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "uuid": {"type": "string"},
            **update_properties(RULE_FIELDS),
            "apply": {"type": "boolean", "default": True},
            "confirm": CONFIRM_SCHEMA,
            "mutation_snapshot_id": {"type": "string"},
            "capture_snapshot": {"type": "boolean", "default": True},
        },
        "required": ["uuid"],
    }

    def __init__(self, client: ClientT) -> None:
        self.client = client

    @strict_write_flags
    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        params = params or {}
        uuid = str(params.get("uuid") or "").strip()
        apply = bool(params.get("apply", True))
        if not self.client or not uuid:
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={"error": "client and uuid required"},
                summary="**Error:** Client and `uuid` required.",
            )
        try:
            changes = parse_update(RULE_FIELDS, params)
        except FieldRefusedError as exc:
            return refused_field_response(exc)
        hints: list[str] = []
        try:
            existing_gui = await fetch_shaper_node(self.client, "rule", uuid)
            if not existing_gui:
                return shaper_not_found_response("rule", uuid)
            existing = normalize_rule({**existing_gui, "uuid": uuid})
            proposed = {**existing, **changes}
            lan_warn = warn_lan_interface(str(proposed.get("interface") or ""))
            if lan_warn:
                hints.append(lan_warn)
            # ``get_rule`` hides an interface2 that was disabled since, so a clear
            # can look like no change. It is posted without comparing.
            clears_interface2 = changes.get("interface2", "") is None
            if not clears_interface2 and detect_idempotent_set(existing, proposed):
                return make_tool_response(
                    status=TOOL_STATUS_WARNING,
                    structured={"rule": existing, "idempotent": True},
                    summary="**Warning:** Rule unchanged (identical set request).",
                    hints=["No changes applied; payload matches existing config."],
                )
            pipe_rows, queue_rows, _ = await load_pipe_queue_rule_rows(self.client)
            tmap = target_description_map(queue_rows, pipe_rows)
            if proposed.get("target_uuid") and proposed["target_uuid"] not in tmap:
                return make_tool_response(
                    status=TOOL_STATUS_ERROR,
                    structured={
                        "error": "target_uuid not found",
                        "target_uuid": proposed["target_uuid"],
                    },
                    summary=f"**Error:** Target `{proposed['target_uuid']}` not found.",
                )
            change, question = await gate_reload(
                self.client,
                params,
                action="set rule",
                apply=apply,
            )
            if question is not None:
                return question
            snapshot_id = await mutation_snapshot_for_tool(
                self.client,
                params,
                description=f"Before set rule {uuid}",
            )
            payload = merge_flat_into_rule_api_post(existing_gui, proposed, tmap)
            if clears_interface2:
                payload["rule"]["interface2"] = ""
            result = await self.client._make_request(
                "POST", f"/trafficshaper/settings/set_rule/{uuid}", json=payload
            )
            rejected = _failed_write_response(
                result, action="set rule", snapshot_id=snapshot_id
            )
            if rejected is not None:
                return rejected
        except Exception as exc:
            logger.exception("Failed to set shaper rule")
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={"error": str(exc)},
                summary=f"**Error:** Failed to set rule — {exc}",
            )
        return await finish_mutation(
            self.client,
            module_change=change,
            snapshot_id=snapshot_id,
            apply=apply,
            summary=f"**Updated rule** `{proposed.get('description')}` (`{uuid}`).",
            structured={"rule": proposed, "api_result": result},
            hints=hints,
        )


class ToggleShaperRuleTool:
    name = "toggle_shaper_rule"
    description = "Toggle rule enabled state"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "uuid": {"type": "string"},
            "enabled": TOGGLE_ENABLED_SCHEMA,
            "confirm": CONFIRM_SCHEMA,
            "apply": {
                "type": "boolean",
                "default": True,
            },
        },
        "required": ["uuid"],
    }

    def __init__(self, client: ClientT) -> None:
        self.client = client

    @strict_write_flags
    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return await toggle_shaper_resource(self.client, "rule", params or {})


class DeleteShaperRuleTool:
    name = "delete_shaper_rule"
    description = "Delete a rule (confirm token required)"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "uuid": {"type": "string"},
            "confirm": {"type": "string"},
            "apply": {"type": "boolean", "default": True},
        },
        "required": ["uuid"],
    }

    def __init__(self, client: ClientT) -> None:
        self.client = client

    @strict_write_flags
    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        params = params or {}
        uuid = str(params.get("uuid") or "").strip()
        confirm = params.get("confirm")
        apply = bool(params.get("apply", True))
        if not self.client or not uuid:
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={"error": "client and uuid required"},
                summary="**Error:** Client and `uuid` required.",
            )
        change, question = await confirm_delete(
            self.client, "rule", uuid, confirm, apply=apply
        )
        if question is not None:
            return question
        try:
            snapshot_id = await capture_pre_mutation_snapshot(
                self.client, description=f"Before delete rule {uuid}"
            )
            result = await self.client._make_request(
                "POST", f"/trafficshaper/settings/del_rule/{uuid}"
            )
            rejected = _failed_write_response(
                result, action="delete rule", snapshot_id=snapshot_id
            )
            if rejected is not None:
                return rejected
        except Exception as exc:
            logger.exception("Failed to delete shaper rule")
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={"error": str(exc)},
                summary=f"**Error:** Failed to delete rule — {exc}",
            )
        return await finish_mutation(
            self.client,
            module_change=change,
            snapshot_id=snapshot_id,
            apply=apply,
            summary=f"**Deleted rule** `{uuid}`.",
            structured={"uuid": uuid, "api_result": result},
            # reconfigure removes the config object without flushing the
            # dummynet pipe, so an applied delete is checked against the
            # running shaper before it is reported as done.
            verify_kernel=True,
        )
