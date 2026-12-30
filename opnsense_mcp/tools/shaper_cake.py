"""CAKE scheduler tools for the os-cake plugin.

Every write reports ``applied`` from the plugin's status, not from the apply:
when CAKE cannot run, the plugin leaves each pipe on its own scheduler and the
reconfigure still answers ok. See ``utils/shaper_cake``.
"""

from __future__ import annotations

import functools
import logging
from collections.abc import Awaitable, Callable
from dataclasses import replace
from typing import Any

from opnsense_mcp.utils.api import APIError
from opnsense_mcp.utils.apply import ApplyError, run_apply
from opnsense_mcp.utils.mvc_merge import merge_for_set
from opnsense_mcp.utils.shaper_cake import (
    ADD_PIPE,
    CLEARABLE,
    DEL_PIPE,
    ENTRY_FIELDS,
    GENERAL_BOOLEANS,
    GENERAL_FIELDS,
    GENERAL_OPTIONS,
    GENERAL_RANGES,
    OPTIONS,
    PLUGIN_MISSING,
    PRIVILEGE_MISSING,
    SERVICE_RECONFIGURE,
    SERVICE_RETRY,
    SET_PIPE,
    SETTINGS_SET,
    CakeError,
    CakeState,
    Written,
    cake_request,
    cake_schedulers,
    cleared_values,
    entry_values,
    explain_cake_error,
    pipe_hints,
    present_entry,
    present_general,
    read_state,
    read_status,
    refuse_unsuitable_pipe,
    runtime_problems,
    subtick_needed,
    verify_runtime,
    wire_values,
)
from opnsense_mcp.utils.shaper_module import (
    CONFIRM_SCHEMA,
    NO_CHANGE,
    ModuleChange,
    confirm_change,
    confirm_delete,
    module_change,
    staged_hint,
)
from opnsense_mcp.utils.shaper_mutation import capture_pre_mutation_snapshot
from opnsense_mcp.utils.shaper_types import (
    TOOL_STATUS_CONFIRMATION_REQUIRED,
    TOOL_STATUS_ERROR,
    TOOL_STATUS_SUCCESS,
    TOOL_STATUS_WARNING,
    make_tool_response,
)
from opnsense_mcp.utils.shaper_write_helpers import (
    issue_delete_confirm_token,
    validate_delete_confirm_token,
)

logger = logging.getLogger(__name__)

Execute = Callable[[Any, dict[str, Any] | None], Awaitable[dict[str, Any]]]

SUBTICK_ON_HINT = (
    "Sub-tick release replaces the whole dummynet kernel module with "
    "dummynet-st, a beta fork. Loading it removes and rebuilds every pipe, "
    "queue and scheduler, and every shaper pipe then runs on the fork, not "
    "only those with CAKE."
)
SUBTICK_OFF_HINT = (
    "Turning sub-tick release off brings the stock dummynet module back, "
    "which removes and rebuilds every pipe, queue and scheduler."
)


def _error(message: str, code: str = "error", **extra: Any) -> dict[str, Any]:
    """Error envelope with a code to branch on."""
    return make_tool_response(
        status=TOOL_STATUS_ERROR,
        structured={"error": message, "error_code": code, "applied": False, **extra},
        summary=f"**Error:** {message}",
    )


def _enveloped(execute: Execute) -> Execute:
    """Give an ``execute`` its params dict, a client check and error envelopes."""

    @functools.wraps(execute)
    async def wrapper(
        self: Any, params: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        if not self.client:
            return _error("no OPNsense client configured")
        try:
            return await execute(self, dict(params or {}))
        except CakeError as exc:
            return _error(str(exc), exc.code)
        except APIError as exc:
            logger.exception("%s failed", self.name)
            return _error(str(exc))

    return wrapper


def _should_apply(params: dict[str, Any]) -> bool:
    """The `apply` flag, refusing anything but a boolean."""
    value = params.get("apply")
    if value is None:
        return True
    if not isinstance(value, bool):
        raise CakeError(f"apply must be true or false, not {value!r}")
    return value


def _find_entry(state: CakeState, params: dict[str, Any]) -> tuple[str, dict[str, str]]:
    """The stored entry named by ``uuid``.

    Looked up before every write: set_pipe is an upsert, so an unknown uuid
    would create an entry instead of failing.
    """
    uuid = str(params.get("uuid") or "").strip()
    if not uuid:
        raise CakeError("uuid is required")
    row = state.entries.get(uuid)
    if row is None:
        raise CakeError(f"no CAKE entry has uuid {uuid!r}", "not_found")
    return uuid, row


def _require_result(answer: Any, expected: str) -> None:
    """Raise unless a settings write answered with the expected result."""
    result = answer.get("result") if isinstance(answer, dict) else None
    if result != expected:
        raise CakeError(f"the firewall answered {answer!r}, not {expected!r}")


async def _finish(
    client: Any,
    params: dict[str, Any],
    *,
    summary: str,
    structured: dict[str, Any],
    snapshot_id: str,
    hints: list[str] | None = None,
    released: set[str] | None = None,
    check_subtick: bool = False,
    written: Written | None = None,
    change: ModuleChange = NO_CHANGE,
) -> dict[str, Any]:
    """Apply a finished write when asked, and report what the kernel runs.

    The write is already stored here, so nothing below may turn it into an
    error: a failed or unconfirmed apply is a warning with ``applied`` false.
    """
    hints = list(hints or [])
    structured = {**structured, **change.fields()}
    if not _should_apply(params):
        return make_tool_response(
            status=TOOL_STATUS_SUCCESS,
            structured={
                **structured,
                "applied": False,
                "pending_changes": True,
                "verification": "not_run",
            },
            summary=f"{summary} Stored, not applied.",
            hints=hints + staged_hint(change),
            snapshot_id=snapshot_id,
        )
    try:
        answer = await run_apply(client, SERVICE_RECONFIGURE)
    except ApplyError as exc:
        logger.warning("CAKE change stored but not applied: %s", exc)
        return make_tool_response(
            status=TOOL_STATUS_WARNING,
            structured={
                **structured,
                "applied": False,
                "pending_changes": True,
                "verification": "not_run",
                "apply_error": str(exc),
            },
            summary=f"{summary} Stored, but the apply failed: {exc}",
            hints=hints,
            snapshot_id=snapshot_id,
        )
    fields, more = await verify_runtime(
        client,
        released=released or set(),
        check_subtick=check_subtick or bool(change),
        written=written,
    )
    return make_tool_response(
        status=TOOL_STATUS_SUCCESS if fields["applied"] else TOOL_STATUS_WARNING,
        structured={
            **structured,
            "pending_changes": False,
            "reconfigure_result": answer,
            **fields,
        },
        summary=(
            f"{summary} The running shaper matches."
            if fields["applied"]
            else f"{summary} Reloaded, but not confirmed live: {fields['reason']}"
        ),
        hints=hints + more,
        snapshot_id=snapshot_id,
    )


async def _gate(
    client: Any,
    params: dict[str, Any],
    action: str,
    after: CakeState,
    hints: list[str] | None = None,
) -> tuple[ModuleChange, dict[str, Any] | None]:
    """What the reload does to the dummynet module, and the question to stop with."""
    change = await module_change(client, after)
    if not _should_apply(params):
        return change, None
    return change, confirm_change(change, params, action=action, hints=hints)


_ENTRY_PROPERTIES: dict[str, Any] = {
    "enabled": {
        "type": "boolean",
        "description": "Whether the pipe uses CAKE. Off, it uses its own scheduler",
    },
    "pipe": {
        "type": "string",
        "description": "Uuid of the shaper pipe to schedule with CAKE",
    },
    "diffserv": {
        "type": "string",
        "enum": list(OPTIONS["diffserv"]),
        "description": "How DSCP sorts packets into priority tins",
    },
    "isolation": {
        "type": "string",
        "enum": list(OPTIONS["isolation"]),
        "description": "How bandwidth is shared between hosts and flows",
    },
    "ecn": {
        "type": "boolean",
        "description": "Mark ECN capable packets instead of dropping them",
    },
    "link": {
        "type": "string",
        "enum": list(OPTIONS["link"]),
        "description": "Link type preset for the per-packet overhead",
    },
    "overhead": {
        "type": "integer",
        "minimum": -64,
        "maximum": 256,
        "description": "Bytes added per packet, overriding the link type",
    },
    "mpu": {
        "type": "integer",
        "minimum": 0,
        "maximum": 256,
        "description": "Minimum packet size in bytes, overriding the link type",
    },
    "framing": {
        "type": "string",
        "enum": list(OPTIONS["framing"]),
        "description": "Link framing, overriding the link type",
    },
    "ack_filter": {
        "type": "string",
        "enum": list(OPTIONS["ack_filter"]),
        "description": "Drop redundant TCP ACKs. Unset is off",
    },
    "wash": {
        "type": "boolean",
        "description": "Clear DSCP after classifying",
    },
    "ingress": {
        "type": "boolean",
        "description": "Charge drops to the bandwidth, for a download pipe",
    },
    "memlimit": {
        "type": "integer",
        "minimum": 1,
        "maximum": 256,
        "description": "Queue memory limit in MB. Unset is automatic",
    },
    "description": {"type": "string", "description": "Note stored on the entry"},
}

_APPLY_PROPERTY: dict[str, Any] = {
    "type": "boolean",
    "default": True,
    "description": "Reload the shaper now and check the result (default true)",
}


class CakeStatusTool:
    """Report whether CAKE is loaded and which pipes run it."""

    name = "cake_status"
    description = (
        "CAKE runtime state from the os-cake plugin: kernel module loaded and "
        "usable or why not, pipes running CAKE, plugin warnings, sub-tick module "
        "state and whether statistics are available"
    )
    input_schema: dict[str, Any] = {"type": "object", "properties": {}, "required": []}

    def __init__(self, client: Any) -> None:
        """Keep the API client."""
        self.client = client

    @_enveloped
    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Summarise service/status beside the stored entries."""
        status = await read_status(self.client)
        state = await read_state(self.client)
        subtick = status["subtick"]
        running = cake_schedulers(status)
        by_number = {p.number: p for p in state.pipes.values() if p.number}
        problems = runtime_problems(state, status, set())
        warnings = [str(w) for w in status.get("warnings") or []]

        module = None
        if subtick.get("loaded"):
            module = "dummynet-st"
        elif status.get("loaded"):
            module = "kernel built-in" if status.get("builtin") else "dn_cake"
        structured: dict[str, Any] = {
            "loaded": module is not None,
            "module": module,
            "usable": bool(status.get("usable")),
            "reason": status.get("reason") or None,
            "cake_pipes": [
                {
                    "pipe_number": number,
                    "pipe": by_number[number].uuid if number in by_number else None,
                    "description": by_number[number].description
                    if number in by_number
                    else None,
                    "config": config,
                }
                for number, config in running.items()
            ],
            "problems": problems,
            "warnings": warnings,
            "stats_available": bool(status.get("stats_available")),
            "subtick": {
                "wanted": bool(subtick.get("enabled")),
                **{
                    key: subtick.get(key)
                    for key in ("installed", "loaded", "usable", "held", "scope")
                },
                "reason": subtick.get("reason") or None,
                "release_us": subtick.get("release_us"),
                "running_release_us": subtick.get("now_release_us"),
                "keep_tag": subtick.get("keep_tag"),
                "retry_available": bool(subtick.get("retry")),
            },
        }
        numbers = ", ".join(running) or "none"
        return make_tool_response(
            status=TOOL_STATUS_SUCCESS,
            structured=structured,
            summary=(
                f"**CAKE:** module {module or 'not loaded'}, "
                f"{'usable' if structured['usable'] else 'not usable'}"
                + (f" ({structured['reason']})" if structured["reason"] else "")
                + f". Pipes running CAKE: {numbers}. "
                f"{len(problems)} problem(s), {len(warnings)} plugin warning(s)."
            ),
            hints=[p["problem"] for p in problems] + warnings,
        )


class ListCakeTool:
    """List the stored CAKE entries."""

    name = "list_cake"
    description = (
        "List the stored CAKE entries, one per shaper pipe set to use CAKE. "
        "Stored settings only; action='cake_status' says what runs"
    )
    input_schema: dict[str, Any] = {"type": "object", "properties": {}, "required": []}

    def __init__(self, client: Any) -> None:
        """Keep the API client."""
        self.client = client

    @_enveloped
    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Return every entry."""
        state = await read_state(self.client)
        entries = [present_entry(u, row, state) for u, row in state.entries.items()]
        return make_tool_response(
            status=TOOL_STATUS_SUCCESS,
            structured={"entries": entries, "count": len(entries)},
            summary=f"**CAKE entries:** {len(entries)}\n"
            + "\n".join(
                f"- `{e['uuid']}` pipe {e['pipe_number']} ({e['pipe_description']}): "
                f"{'enabled' if e['enabled'] else 'disabled'}, {e['diffserv']}, "
                f"{e['isolation']}"
                for e in entries
            ),
        )


class GetCakeTool:
    """Read one stored CAKE entry."""

    name = "get_cake"
    description = "Get one stored CAKE entry by its uuid (from action='list_cake')"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "uuid": {"type": "string", "description": "CAKE entry uuid"},
        },
        "required": ["uuid"],
    }

    def __init__(self, client: Any) -> None:
        """Keep the API client."""
        self.client = client

    @_enveloped
    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Return one entry."""
        state = await read_state(self.client)
        uuid, row = _find_entry(state, params or {})
        entry = present_entry(uuid, row, state)
        return make_tool_response(
            status=TOOL_STATUS_SUCCESS,
            structured={"entry": entry},
            summary=f"**CAKE entry** `{uuid}` on pipe {entry['pipe_number']}.",
        )


class CreateCakeTool:
    """Put a shaper pipe on CAKE."""

    name = "create_cake"
    description = (
        "Set a shaper pipe to use CAKE (applies by default). Refuses a pipe that "
        "has a mask, already has a CAKE entry, or is the direct target of an "
        "enabled rule. Omitted fields take the plugin's defaults: enabled, "
        "diffserv3, triple-isolate, ECN on"
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            **_ENTRY_PROPERTIES,
            "enabled": {**_ENTRY_PROPERTIES["enabled"], "default": True},
            "apply": _APPLY_PROPERTY,
            "confirm": CONFIRM_SCHEMA,
        },
        "required": ["pipe"],
    }

    def __init__(self, client: Any) -> None:
        """Keep the API client."""
        self.client = client

    @_enveloped
    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Check, add, apply and verify."""
        params = params or {}
        _should_apply(params)
        values = {"enabled": "1", **entry_values(params)}
        if "pipe" not in values:
            raise CakeError("pipe is required: the uuid of a shaper pipe")
        state = await read_state(self.client)
        refuse_unsuitable_pipe(state, values["pipe"])
        after = replace(state, entries={**state.entries, "new": values})
        change, question = await _gate(self.client, params, "create CAKE entry", after)
        if question is not None:
            return question
        snapshot_id = await capture_pre_mutation_snapshot(
            self.client, description=f"Before create CAKE entry on {values['pipe']}"
        )
        answer = await cake_request(
            self.client, "POST", ADD_PIPE, call_class="write", json={"pipe": values}
        )
        _require_result(answer, "saved")
        uuid = str(answer.get("uuid") or "")
        disabled = values["enabled"] == "0"
        return await _finish(
            self.client,
            params,
            summary=f"**Created CAKE entry** `{uuid}`.",
            structured={"uuid": uuid, "written": values},
            snapshot_id=snapshot_id,
            hints=pipe_hints(state, values["pipe"]),
            released={values["pipe"]} if disabled else None,
            written=Written(entries={uuid: values}),
            change=change,
        )


class UpdateCakeTool:
    """Change a CAKE entry, leaving every field not passed as it is."""

    name = "update_cake"
    description = (
        "Change a CAKE entry by uuid (applies by default). Only the fields passed "
        "change. enabled=false returns the pipe to its own scheduler. Use "
        "clear_fields to empty an optional field"
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "uuid": {"type": "string", "description": "CAKE entry uuid"},
            **_ENTRY_PROPERTIES,
            "clear_fields": {
                "type": "array",
                "items": {"type": "string", "enum": list(CLEARABLE)},
                "description": "Optional CAKE fields to empty",
            },
            "apply": _APPLY_PROPERTY,
            "confirm": CONFIRM_SCHEMA,
        },
        "required": ["uuid"],
    }

    def __init__(self, client: Any) -> None:
        """Keep the API client."""
        self.client = client

    @_enveloped
    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Check, merge over the stored entry, write, apply and verify."""
        params = params or {}
        _should_apply(params)
        changes = {**entry_values(params), **cleared_values(params)}
        if not changes:
            raise CakeError(
                f"nothing to change; pass one of {', '.join(ENTRY_FIELDS)} "
                "or clear_fields"
            )
        state = await read_state(self.client)
        uuid, stored = _find_entry(state, params)
        old_pipe = stored.get("pipe", "")
        new_pipe = changes.get("pipe", old_pipe)
        hints: list[str] = []
        if changes.get("enabled") == "1" or new_pipe != old_pipe:
            refuse_unsuitable_pipe(state, new_pipe, entry_uuid=uuid)
            hints = pipe_hints(state, new_pipe)

        after = replace(
            state, entries={**state.entries, uuid: merge_for_set(stored, changes)}
        )
        change, question = await _gate(
            self.client, params, f"update CAKE entry {uuid}", after
        )
        if question is not None:
            return question
        snapshot_id = await capture_pre_mutation_snapshot(
            self.client, description=f"Before update CAKE entry {uuid}"
        )
        # Only the changes: setBase keeps what it is not sent, and posting back
        # what was read before would undo an edit made since.
        answer = await cake_request(
            self.client,
            "POST",
            f"{SET_PIPE}/{uuid}",
            call_class="write",
            json={"pipe": changes},
        )
        _require_result(answer, "saved")
        return await _finish(
            self.client,
            params,
            summary=f"**Updated CAKE entry** `{uuid}`.",
            structured={
                "uuid": uuid,
                "written": changes,
                "previous": present_entry(uuid, stored, state),
            },
            snapshot_id=snapshot_id,
            hints=hints,
            released={old_pipe, new_pipe},
            written=Written(entries={uuid: changes}),
            change=change,
        )


class DeleteCakeTool:
    """Delete a CAKE entry (confirmation token required)."""

    name = "delete_cake"
    description = (
        "Delete a CAKE entry; its pipe returns to its own scheduler. Needs the "
        "confirm token of a first call. Applies by default"
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "uuid": {"type": "string", "description": "CAKE entry uuid"},
            "confirm": {"type": "string", "description": "Token of the first call"},
            "apply": _APPLY_PROPERTY,
        },
        "required": ["uuid"],
    }

    def __init__(self, client: Any) -> None:
        """Keep the API client."""
        self.client = client

    @_enveloped
    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Ask for confirmation, then delete, apply and verify."""
        params = params or {}
        _should_apply(params)
        state = await read_state(self.client)
        uuid, stored = _find_entry(state, params)
        previous = present_entry(uuid, stored, state)
        rest = {key: row for key, row in state.entries.items() if key != uuid}
        change, question = await confirm_delete(
            self.client,
            "CAKE entry",
            uuid,
            params.get("confirm"),
            apply=_should_apply(params),
            alter=lambda live: replace(live, entries=rest),
        )
        if question is not None:
            question["structured"]["entry"] = previous
            return question
        snapshot_id = await capture_pre_mutation_snapshot(
            self.client, description=f"Before delete CAKE entry {uuid}"
        )
        answer = await cake_request(
            self.client, "POST", f"{DEL_PIPE}/{uuid}", call_class="write"
        )
        _require_result(answer, "deleted")
        return await _finish(
            self.client,
            params,
            summary=f"**Deleted CAKE entry** `{uuid}`.",
            structured={"uuid": uuid, "previous": previous},
            snapshot_id=snapshot_id,
            released={stored.get("pipe", "")},
            change=change,
        )


class CakeSettingsTool:
    """Read the plugin's general settings."""

    name = "cake_settings"
    description = (
        "Get the general CAKE settings: sub-tick release (subtick), its interval "
        "(release_us) and scope (subtick_scope), and keep_tag"
    )
    input_schema: dict[str, Any] = {"type": "object", "properties": {}, "required": []}

    def __init__(self, client: Any) -> None:
        """Keep the API client."""
        self.client = client

    @_enveloped
    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Return the general settings."""
        settings = present_general((await read_state(self.client)).general)
        return make_tool_response(
            status=TOOL_STATUS_SUCCESS,
            structured={"settings": settings},
            summary="**CAKE settings:** "
            + ", ".join(f"{key}={value}" for key, value in settings.items()),
        )


class UpdateCakeSettingsTool:
    """Change the plugin's general settings."""

    name = "update_cake_settings"
    description = (
        "Change the general CAKE settings (applies by default). Only the fields "
        "passed change. subtick=true replaces the whole dummynet kernel module "
        "with dummynet-st, a beta fork, for every shaper pipe"
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "subtick": {
                "type": "boolean",
                "description": "Release packets between clock ticks, using "
                "dummynet-st, a beta fork of the dummynet kernel module",
            },
            "release_us": {
                "type": "integer",
                "minimum": 10,
                "maximum": 10000,
                "description": "Longest wait for release in microseconds",
            },
            "subtick_scope": {
                "type": "string",
                "enum": list(GENERAL_OPTIONS["subtick_scope"]),
                "description": "Load dummynet-st while a CAKE entry is enabled "
                "(cake) or while the shaper has any pipe (all)",
            },
            "keep_tag": {
                "type": "boolean",
                "description": "Let traffic shaped inbound skip ipfw on output",
            },
            "apply": _APPLY_PROPERTY,
            "confirm": CONFIRM_SCHEMA,
        },
        "required": [],
    }

    def __init__(self, client: Any) -> None:
        """Keep the API client."""
        self.client = client

    @_enveloped
    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Check, write, apply and verify the loaded module."""
        params = params or {}
        _should_apply(params)
        changes = wire_values(
            params,
            booleans=GENERAL_BOOLEANS,
            options=GENERAL_OPTIONS,
            ranges=GENERAL_RANGES,
        )
        if not changes:
            raise CakeError(
                f"nothing to change; pass one of {', '.join(GENERAL_FIELDS)}"
            )
        state = await read_state(self.client)
        merged = merge_for_set(state.general, changes)
        hints: list[str] = []
        if changes.get("subtick") == "1":
            hints.append(SUBTICK_ON_HINT)
        elif changes.get("subtick") == "0" and state.general.get("subtick") == "1":
            hints.append(SUBTICK_OFF_HINT)
        after = replace(state, general=merged)
        if merged.get("subtick") == "1" and not subtick_needed(after):
            hints.append(
                "Nothing needs dummynet-st yet, so the stock module stays loaded. "
                "It loads once a CAKE entry is enabled, or a pipe exists with "
                "subtick_scope all."
            )
        change, question = await _gate(
            self.client, params, "update CAKE settings", after, hints
        )
        if question is not None:
            return question
        snapshot_id = await capture_pre_mutation_snapshot(
            self.client, description="Before update CAKE settings"
        )
        # `general` alone: naming `pipes` here would write the entries too. Only the
        # changes: posting back an earlier read could turn sub-tick on again after
        # someone turned it off.
        answer = await cake_request(
            self.client,
            "POST",
            SETTINGS_SET,
            call_class="write",
            json={"cake": {"general": changes}},
        )
        _require_result(answer, "saved")
        return await _finish(
            self.client,
            params,
            summary="**Updated CAKE settings.**",
            structured={
                "written": changes,
                "settings": present_general(merged),
                "previous": present_general(state.general),
            },
            snapshot_id=snapshot_id,
            hints=hints,
            check_subtick=True,
            written=Written(general=changes),
            change=change,
        )


class CakeRetryTool:
    """Lift the crash hold on dummynet-st and reload the shaper."""

    name = "cake_retry"
    description = (
        "Let the plugin load dummynet-st again after a kernel panic or repeated "
        "unclean shutdowns made it keep the module out: clears the crash markers "
        "and reloads the shaper at once. If the module caused the crash, the "
        "firewall can crash again. Use it when action='cake_status' reports "
        "subtick.retry_available. Needs the confirm token of a first call"
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "confirm": {"type": "string", "description": "Token of the first call"},
        },
        "required": [],
    }

    def __init__(self, client: Any) -> None:
        """Keep the API client."""
        self.client = client

    @_enveloped
    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Ask for confirmation, then post the retry and verify the module."""
        confirm = str((params or {}).get("confirm") or "")
        subtick = (await read_status(self.client))["subtick"]
        # Without the hold this is a plain reload, which can also unload the fork.
        change = await module_change(
            self.client, await read_state(self.client), lift_hold=True
        )
        if not validate_delete_confirm_token("CAKE retry", "", confirm, change.kind):
            # The helper's message speaks of a delete, so only its token is used.
            token = issue_delete_confirm_token("CAKE retry", "", change.kind)["token"]
            reason = subtick.get("reason") or None
            return make_tool_response(
                status=TOOL_STATUS_CONFIRMATION_REQUIRED,
                structured={
                    **change.fields(),
                    "confirm_token": token,
                    "applied": False,
                    "held": subtick.get("held"),
                    "reason": reason,
                },
                summary="**Confirmation required.** This clears the crash markers "
                "that keep dummynet-st out"
                + (f" (because: {reason})" if reason else "")
                + " and reloads the shaper. "
                + (
                    f"In doing so, {change.effect}"
                    if change
                    else "As stored now, that does not change the module."
                )
                + " If the module caused the crash, the firewall can crash again "
                f"whenever it is loaded. Repeat the call with confirm `{token}`.",
            )
        try:
            answer = await run_apply(self.client, SERVICE_RETRY)
        except ApplyError as exc:
            explained = explain_cake_error(exc)
            if explained.code in (PLUGIN_MISSING, PRIVILEGE_MISSING):
                raise explained from exc
            return _error(
                f"the retry did not complete: {exc}. The crash hold may be lifted "
                "all the same; check action='cake_status'",
                "apply_failed",
            )
        fields, hints = await verify_runtime(
            self.client, released=set(), check_subtick=True
        )
        return make_tool_response(
            status=TOOL_STATUS_SUCCESS if fields["applied"] else TOOL_STATUS_WARNING,
            structured={"retry_result": answer, **fields},
            summary="**CAKE retry** cleared the crash markers and reloaded the "
            "shaper. "
            + (
                "The running shaper matches."
                if fields["applied"]
                else f"Not confirmed live: {fields['reason']}"
            ),
            hints=hints,
        )
