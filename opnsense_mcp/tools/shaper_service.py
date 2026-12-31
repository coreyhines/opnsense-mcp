"""Traffic shaper runtime statistics tool."""

from __future__ import annotations

import logging
import uuid
from typing import TYPE_CHECKING, Any

from opnsense_mcp.tools.shaper_settings import (
    fetch_shaper_statistics,
    search_shaper_pipes,
    search_shaper_queues,
)
from opnsense_mcp.utils.shaper_cake import (
    CAKE_NOT_INSTALLED,
    CAKE_UNREADABLE,
    cake_schedulers,
    read_view,
    verify_runtime,
)
from opnsense_mcp.utils.shaper_interpret import (
    format_statistics_summary,
    interpret_statistics,
    label_schedulers,
    store_baseline,
)
from opnsense_mcp.utils.shaper_module import (
    CONFIRM_SCHEMA,
    confirm_change,
    predict_flushreload,
    predict_reload,
)
from opnsense_mcp.utils.shaper_types import (
    TOOL_STATUS_CONFIRMATION_REQUIRED,
    TOOL_STATUS_ERROR,
    TOOL_STATUS_SUCCESS,
    TOOL_STATUS_WARNING,
    make_tool_response,
)
from opnsense_mcp.utils.shaper_write_helpers import (
    issue_delete_confirm_token,
    shaper_api_result_ok,
    strict_write_flags,
    validate_delete_confirm_token,
)

if TYPE_CHECKING:
    from opnsense_mcp.utils.api import OPNsenseClient
    from opnsense_mcp.utils.mock_api import MockOPNsenseClient

logger = logging.getLogger(__name__)

ClientT = "OPNsenseClient | MockOPNsenseClient | None"


class ShaperStatisticsTool:
    """Fetch runtime shaper statistics with interpretation and baseline compare."""

    name = "shaper_statistics"
    description = (
        "Get traffic shaper runtime statistics with structured hints; "
        "optional baseline_id compares against a prior snapshot. A pipe's "
        "running_scheduler is CAKE when the os-cake plugin says so and null when "
        "unknown: OPNsense does not report it, and template_scheduler is not it"
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "baseline_id": {
                "type": "string",
                "description": (
                    "Optional baseline id from a prior shaper(action='statistics') call "
                    "for pkts/bytes delta comparison"
                ),
            },
        },
        "required": [],
    }

    def __init__(self, client: ClientT) -> None:
        """Initialize with an OPNsense API client."""
        self.client = client

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Fetch statistics, interpret, and store a new baseline snapshot."""
        params = params or {}
        if not self.client:
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={"error": "No client available"},
                summary="**Error:** No OPNsense client configured.",
            )

        compare_baseline_id = str(params.get("baseline_id") or "").strip() or None
        new_baseline_id = str(uuid.uuid4())

        try:
            statistics = await fetch_shaper_statistics(self.client)
            # A failed read is {"status": "failed"} at HTTP 200, without items.
            if not isinstance(statistics, dict) or not isinstance(
                statistics.get("items"), list
            ):
                raise TypeError("OPNsense returned no statistics")  # noqa: TRY301
            pipes = await search_shaper_pipes(self.client)
            queues = await search_shaper_queues(self.client)
            cake = await read_view(self.client, with_state=False)
            cake_pipes = cake_schedulers(cake.status) if cake.status else {}
            interpretation = interpret_statistics(
                statistics,
                pipes=pipes,
                queues=queues,
                cake_pipes=(
                    None if cake.availability == CAKE_UNREADABLE else cake_pipes
                ),
                baseline_id=compare_baseline_id,
            )
            store_baseline(new_baseline_id, statistics)
        except Exception as exc:
            logger.exception("Failed to get shaper statistics")
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={"error": str(exc)},
                summary=f"**Error:** Failed to get statistics — {exc}",
            )

        hints = list(interpretation.hints)
        if cake.availability == CAKE_UNREADABLE:
            hints.append(f"CAKE could not be checked: {cake.reason}")
        summary = format_statistics_summary(interpretation)
        summary += (
            f"\n\nPipes running CAKE: {', '.join(cake_pipes)}. "
            if cake_pipes
            else "\n\n"
        ) + "The statistics do not say which other scheduler a pipe runs."
        if compare_baseline_id and interpretation.baseline_delta is not None:
            summary += (
                f"\n\nCompared against baseline `{compare_baseline_id}` "
                f"({len(interpretation.baseline_delta)} rule delta(s))."
            )
        summary += f"\n\nStored snapshot as baseline `{new_baseline_id}`."

        structured: dict[str, Any] = {
            "statistics": label_schedulers(statistics, cake_pipes),
            "cake_check": cake.availability,
            "verdict": interpretation.verdict,
            "rule_stats": interpretation.rule_stats,
            "baseline_delta": interpretation.baseline_delta,
            "not_checked": interpretation.not_checked,
            "stored_baseline_id": new_baseline_id,
        }

        return make_tool_response(
            status=interpretation.verdict,
            structured=structured,
            summary=summary,
            hints=hints,
            baseline_id=new_baseline_id,
        )


class ApplyShaperTool:
    """Explicit traffic shaper reconfigure (apply pending GUI changes)."""

    name = "apply_shaper"
    description = "Apply pending traffic shaper configuration via service/reconfigure"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {"confirm": CONFIRM_SCHEMA},
        "required": [],
    }

    def __init__(self, client: ClientT) -> None:
        self.client = client

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        from opnsense_mcp.utils.shaper_mutation import (
            kernel_sync_fields,
            reconfigure_shaper,
        )

        if not self.client:
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={"error": "No client"},
                summary="**Error:** No client.",
            )
        try:
            change, live = await predict_reload(self.client)
            question = confirm_change(change, params or {}, action="apply shaper")
            if question is not None:
                return question
            result = await reconfigure_shaper(self.client)
        except Exception as exc:
            logger.exception("Failed to apply shaper")
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={"error": str(exc)},
                summary=f"**Error:** {exc}",
            )
        ok, detail = shaper_api_result_ok(result)
        if not ok:
            msg = detail or "reconfigure failed"
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={
                    "reconfigure_result": result,
                    "applied": False,
                    "error": msg,
                },
                summary=f"**Error:** Traffic shaper reconfigure failed — {msg}",
            )
        structured: dict[str, Any] = {
            "reconfigure_result": result,
            "applied": True,
            **change.fields(),
            # Nothing compares their values with the running shaper.
            "not_checked": ["pipes", "queues", "rules"],
        }
        summary = "**Traffic shaper reconfigure** completed."
        hints: list[str] = []
        if change or live is not None:
            # The plugin falls back without failing the reload. This also covers
            # settings staged with apply=false.
            fields, hints = await verify_runtime(
                self.client,
                released=None,
                check_subtick=True,
            )
            structured["applied"] = fields.pop("applied")
            structured["cake_verification"] = fields
            if not structured["applied"]:
                structured["config_applied"] = True
                summary += f" CAKE is not confirmed live: {fields['reason']}"
        # A pipe deleted with apply=false stays in the kernel, as after a delete.
        sync, sync_hints = await kernel_sync_fields(self.client)
        structured |= sync
        if sync["kernel_in_sync"] is False:
            structured |= {"applied": False, "config_applied": True}
            summary += " The kernel still holds a pipe that is not in the settings."
            hints = hints + sync_hints
        return make_tool_response(
            status=TOOL_STATUS_SUCCESS
            if structured["applied"]
            else TOOL_STATUS_WARNING,
            structured=structured,
            summary=summary,
            hints=hints,
        )


class FlushReloadShaperTool:
    """Flush every ipfw rule, then reload the shaper and ipfw."""

    name = "flushreload_shaper"
    description = (
        "Flush all ipfw rules and reload the traffic shaper as last applied. "
        "Interrupts shaping briefly: traffic is unshaped until the reload "
        "ends. Staged changes need action='apply' instead. Requires a confirm "
        "token from a prior call"
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {"confirm": {"type": "string"}},
        "required": [],
    }

    def __init__(self, client: ClientT) -> None:
        """Initialize with an OPNsense API client."""
        self.client = client

    @strict_write_flags
    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Issue a token, or flush and reload when given a valid one.

        The controller runs three commands and answers with the output of the
        last only, so success says nothing about the first two. Unlike
        reconfigure it does not regenerate the config from the settings.
        """
        # Imported here, as in ApplyShaperTool: shaper_mutation imports the tools.
        from opnsense_mcp.utils.shaper_mutation import (
            loaded_pipe_fields,
            reconfigure_shaper,
        )

        params = params or {}
        if not self.client:
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={"error": "No client", "applied": False},
                summary="**Error:** No client.",
            )
        confirm = str(params.get("confirm") or "")
        change = await predict_flushreload(self.client)
        if not validate_delete_confirm_token("flushreload", "", confirm, change.kind):
            token = issue_delete_confirm_token("flushreload", "", change.kind)["token"]
            effect = f" In doing so, {change.effect}" if change else ""
            return make_tool_response(
                status=TOOL_STATUS_CONFIRMATION_REQUIRED,
                structured={
                    **change.fields(),
                    "confirm_token": token,
                    "applied": False,
                },
                summary=(
                    "**Confirmation required.** This flushes every ipfw rule and "
                    "reloads the shaper, which interrupts shaping briefly."
                    f"{effect} Call again with `confirm` = `{token}`."
                ),
            )
        try:
            result = await reconfigure_shaper(
                self.client, "/trafficshaper/service/flushreload"
            )
        except Exception as exc:
            logger.exception("Failed to flush and reload the shaper")
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={"error": str(exc), "applied": False},
                summary=(
                    f"**Error:** Flush and reload did not report success: {exc}. "
                    "The flush may have run, so check shaper(action='statistics')."
                ),
            )
        fields = await loaded_pipe_fields(self.client)
        hints = [
            "OPNsense reports only the last of the three steps (ipfw "
            "reload). shaper(action='statistics') shows what is loaded."
        ]
        # The plugin falls back here too without failing the reload.
        cake, more = await verify_runtime(
            self.client, released=None, check_subtick=bool(change)
        )
        live = cake.pop("applied")
        if change or cake.get("availability") != CAKE_NOT_INSTALLED:
            fields["cake_verification"] = cake
            if not change:
                fields.setdefault("not_checked", []).append("subtick")
            if not live:
                reasons = [fields.get("reason"), cake["reason"]]
                fields["reason"] = "; ".join(str(r) for r in reasons if r)
                fields["applied"] = False
            hints += more
        return make_tool_response(
            status=TOOL_STATUS_SUCCESS if fields["applied"] else TOOL_STATUS_WARNING,
            structured={"flushreload_result": result, **change.fields(), **fields},
            summary="**Traffic shaper flush and reload** completed."
            if fields["applied"]
            else "**Traffic shaper flush and reload** ran, but is not confirmed "
            f"live: {fields['reason']}",
            hints=hints,
        )
