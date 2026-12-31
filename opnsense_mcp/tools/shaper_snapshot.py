"""Restore traffic shaper configuration from a snapshot."""

from __future__ import annotations

import logging
import secrets
import time
from typing import TYPE_CHECKING, Any

from opnsense_mcp.utils.api import APIError
from opnsense_mcp.utils.firewall_identity import (
    OTHER,
    UNKNOWN,
    read_cards,
    snapshot_origin,
)
from opnsense_mcp.utils.shaper_cake import CakeError
from opnsense_mcp.utils.shaper_cake_restore import CakePlan, plan_cake_restore
from opnsense_mcp.utils.shaper_mutation import (
    apply_snapshot_restore,
    beside_snapshot,
    capture_pre_mutation_snapshot,
    finish_mutation,
    plan_orphan_removal,
)
from opnsense_mcp.utils.shaper_snapshot_store import SnapshotError, get_snapshot
from opnsense_mcp.utils.shaper_types import (
    TOOL_STATUS_CONFIRMATION_REQUIRED,
    TOOL_STATUS_ERROR,
    TOOL_STATUS_SUCCESS,
    TOOL_STATUS_WARNING,
    make_tool_response,
)
from opnsense_mcp.utils.shaper_write_helpers import strict_write_flags

if TYPE_CHECKING:
    from opnsense_mcp.utils.api import OPNsenseClient
    from opnsense_mcp.utils.mock_api import MockOPNsenseClient

logger = logging.getLogger(__name__)

ClientT = "OPNsenseClient | MockOPNsenseClient | None"

_ORPHAN_TOKEN_TTL_SECONDS = 300

# token -> {"snapshot_id", "targets", "expires"}. A token confirms one
# snapshot and one exact set of deletions, plus the change of dummynet module if
# there is one; it is consumed on first use.
_orphan_tokens: dict[str, dict[str, Any]] = {}


def _deletion_targets(orphans: dict[str, list[str]]) -> frozenset[tuple[str, str]]:
    """Flatten a deletion plan into ``(kind, uuid)`` pairs for comparison."""
    return frozenset(
        (kind, uid) for kind, uuids in orphans.items() for uid in uuids or []
    )


def _issue_orphan_token(snapshot_id: str, targets: frozenset[tuple[str, str]]) -> str:
    """Issue a one-time token bound to *snapshot_id* and *targets*."""
    now = time.time()
    for key in [k for k, v in _orphan_tokens.items() if v["expires"] <= now]:
        del _orphan_tokens[key]
    token = secrets.token_hex(8)
    _orphan_tokens[token] = {
        "snapshot_id": snapshot_id,
        "targets": targets,
        "expires": now + _ORPHAN_TOKEN_TTL_SECONDS,
    }
    return token


def _check_orphan_token(
    token: str, snapshot_id: str, targets: frozenset[tuple[str, str]]
) -> str:
    """Consume *token*; return ``""`` when it confirms this exact deletion.

    Otherwise return why not: ``"invalid"`` for an unknown, used or expired
    token, ``"changed"`` when it was issued for another snapshot or another
    set of uuids than the one live now.
    """
    stored = _orphan_tokens.pop(token, None)
    if stored is None or stored["expires"] <= time.time():
        return "invalid"
    if stored["snapshot_id"] != snapshot_id or stored["targets"] != targets:
        return "changed"
    return ""


def _other_firewall(snapshot_id: str) -> dict[str, Any]:
    """The refusal of a snapshot that another firewall's settings are in."""
    error = (
        f"snapshot {snapshot_id} is of another firewall: this one has none of the "
        "network cards it records"
    )
    return make_tool_response(
        status=TOOL_STATUS_ERROR,
        structured={
            "error": error,
            "error_code": "other_firewall",
            "snapshot_id": snapshot_id,
            "snapshot_origin": OTHER,
            "applied": False,
        },
        summary=(
            f"**Error:** {error}. Nothing was changed. A firewall whose cards were "
            "all replaced since counts as another one."
        ),
    )


class RestoreShaperSnapshotTool:
    """Replay a captured shaper snapshot, recreating objects deleted since."""

    name = "restore_shaper_snapshot"
    description = (
        "Restore traffic shaper config from a prior snapshot_id, recreating "
        "pipes/queues/rules/CAKE entries deleted since. Set remove_orphans=true "
        "to also delete those not in the snapshot; that returns a deletion plan "
        "and a confirm token first. CAKE's subtick and subtick_scope are "
        "reported, not restored. A restore that would make the firewall load or "
        "unload the sub-tick dummynet module also needs a confirm token"
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "snapshot_id": {"type": "string"},
            "apply": {"type": "boolean", "default": True},
            "remove_orphans": {
                "type": "boolean",
                "default": False,
                "description": "Delete live objects whose UUID is absent from the snapshot",
            },
            "confirm": {
                "type": "string",
                "description": (
                    "Token from a prior call; confirms that snapshot and that "
                    "exact deletion set and kernel module change"
                ),
            },
        },
        "required": ["snapshot_id"],
    }

    def __init__(self, client: ClientT) -> None:
        self.client = client

    async def _origin(
        self, snap: dict[str, Any]
    ) -> tuple[str, list[str], set[str] | None]:
        """Whether *snap* is of this firewall, and what to say when not known.

        Third are the network cards, or None when the snapshot records none.
        """
        cards = await read_cards(self.client) if snap.get("firewall") else None
        origin, reason = snapshot_origin(snap, cards or set())
        if origin != UNKNOWN:
            return origin, [], cards
        hints = [
            f"Which firewall snapshot {snap['snapshot_id']} came from could not be "
            f"checked: {reason}."
        ]
        return origin, hints, cards

    async def _plan(
        self,
        snap: dict[str, Any],
        *,
        remove_orphans: bool,
        confirm: str,
    ) -> tuple[dict[str, list[str]], CakePlan] | dict[str, Any]:
        """What to delete and what to do with CAKE, or the answer to stop with.

        One boolean used to authorize deleting every live object missing from
        the snapshot, with no preview. Deletes now need a token bound to the
        snapshot and the exact uuid set, and abort if that set has changed.
        """
        snapshot_id = snap["snapshot_id"]
        orphans: dict[str, list[str]] = {}
        try:
            if remove_orphans:
                orphans = await plan_orphan_removal(self.client, snap)
            cake = await plan_cake_restore(
                self.client,
                snap,
                pipe_orphans=orphans.get("pipes", []),
                remove_orphans=remove_orphans,
            )
        except CakeError as exc:
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={
                    "error": str(exc),
                    "error_code": exc.code,
                    "applied": False,
                },
                summary=f"**Error:** {exc} Nothing was changed.",
            )
        except Exception as exc:
            logger.exception("Failed to plan the restore")
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={"error": str(exc), "applied": False},
                summary=f"**Error:** Could not read live shaper objects — {exc}.",
            )
        plan = dict(orphans)
        if remove_orphans and not cake.left_alone:
            plan["cake_entries"] = cake.orphans
        targets = _deletion_targets(plan)
        delete_count = len(targets)
        if cake.module:
            targets |= {("dummynet_module", cake.module.kind)}
        if not targets:
            return orphans, cake
        module = cake.module.fields()
        if not confirm:
            token = _issue_orphan_token(snapshot_id, targets)
            effects = "."
            if delete_count:
                effects = (
                    f" deletes {delete_count} object(s) listed in `deletion_plan`."
                )
            if cake.module:
                also = " Also, when" if delete_count else ": when"
                effects = (
                    f"{effects if delete_count else ''}{also} the shaper reloads, "
                    f"{cake.module.effect}"
                )
            return make_tool_response(
                status=TOOL_STATUS_CONFIRMATION_REQUIRED,
                structured={
                    "snapshot_id": snapshot_id,
                    "deletion_plan": plan,
                    "delete_count": delete_count,
                    **module,
                    "confirm_token": token,
                    "expires_in_s": _ORPHAN_TOKEN_TTL_SECONDS,
                    "applied": False,
                },
                summary=(
                    f"**Confirmation required:** restoring `{snapshot_id}`"
                    f"{effects} Nothing was changed. Call again with `confirm` = "
                    f"`{token}`."
                ),
                hints=cake.hints(),
            )
        reason = _check_orphan_token(confirm, snapshot_id, targets)
        if not reason:
            return orphans, cake
        error = (
            "deletion set changed since confirmation"
            if reason == "changed"
            else "invalid or expired confirm token"
        )
        return make_tool_response(
            status=TOOL_STATUS_ERROR,
            structured={
                "error": error,
                "deletion_set_changed": reason == "changed",
                "deletion_plan": plan,
                **module,
                "applied": False,
            },
            summary=(
                f"**Error:** {error}; nothing was changed. Call again without "
                "`confirm` for a fresh deletion plan."
            ),
        )

    @strict_write_flags
    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        params = params or {}
        snapshot_id = str(params.get("snapshot_id") or "").strip()
        apply = bool(params.get("apply", True))
        remove_orphans = bool(params.get("remove_orphans", False))
        if not self.client or not snapshot_id:
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={"error": "client and snapshot_id required"},
                summary="**Error:** Client and snapshot_id required.",
            )
        try:
            snap = get_snapshot(snapshot_id)
        except SnapshotError as exc:
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={
                    "error": str(exc),
                    "error_code": "snapshot_damaged",
                    "snapshot_id": snapshot_id,
                    "applied": False,
                },
                summary=f"**Error:** {exc}. Nothing was changed.",
            )
        if snap is None:
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={"error": "snapshot not found", "snapshot_id": snapshot_id},
                summary=f"**Error:** Snapshot `{snapshot_id}` not found.",
            )
        origin, origin_hints, cards = await self._origin(snap)
        if origin == OTHER:
            return _other_firewall(snapshot_id)
        plan = await self._plan(
            snap,
            remove_orphans=remove_orphans,
            confirm=str(params.get("confirm") or "").strip(),
        )
        if isinstance(plan, dict):
            plan["structured"]["snapshot_origin"] = origin
            if origin_hints:
                plan["hints"] = [*origin_hints, *plan.get("hints", [])]
            return plan
        orphans, cake = plan
        if origin == UNKNOWN:
            # One lost answer must not be what lets another firewall through.
            origin, origin_hints, cards = await self._origin(snap)
            if origin == OTHER:
                return _other_firewall(snapshot_id)
        pre_restore_id = await capture_pre_mutation_snapshot(
            self.client,
            description=f"Before restore snapshot {snapshot_id}",
            cards=cards,
        )
        results: list[dict[str, Any]] = []
        try:
            results, resource_updates = await apply_snapshot_restore(
                self.client,
                snap,
                orphans=orphans,
                results=results,
                cake=cake,
            )
        except Exception as exc:
            logger.exception("Failed to restore snapshot")
            hint = (
                f" Roll back using snapshot `{pre_restore_id}`."
                if pre_restore_id
                else ""
            )
            if results:
                hint = (
                    f" {len(results)} step(s) are saved and not applied; the next "
                    "reload of the shaper makes them live. Restoring the same "
                    f"snapshot again finishes the rest.{hint}"
                )
            # A lost answer does not say whether the firewall saved that step.
            pending = True if results else None
            # cake_request() wraps the client's error.
            causes = (exc, exc.__cause__)
            if any(isinstance(cause, (APIError, TimeoutError)) for cause in causes):
                hint = f" The step that failed may be saved all the same.{hint}"
            elif not results:
                pending = False
            return make_tool_response(
                status=TOOL_STATUS_ERROR,
                structured={
                    "error": str(exc),
                    "partial_results": results,
                    "snapshot_origin": origin,
                    "applied": False,
                    "pending_changes": pending,
                    **cake.module.fields(),
                    "pre_restore_snapshot_id": pre_restore_id,
                },
                summary=f"**Error:** Restore failed — {exc}.{hint}",
                snapshot_id=pre_restore_id,
            )
        recreated = [
            {"resource": r["action"][4:], "uuid": r["uuid"], "snapshot_uuid": su}
            for r in results
            if (su := r.get("snapshot_uuid"))
        ]
        deletes = [r["action"] for r in results if r["action"].startswith("del_")]
        orphan_count = len(deletes)
        structured: dict[str, Any] = {
            "restored": resource_updates,
            "resource_updates": resource_updates,
            "recreated": recreated,
            "steps": len(results),
            "results": results,
            "restored_from": snapshot_id,
            "snapshot_origin": origin,
            "pre_restore_snapshot_id": pre_restore_id,
            "remove_orphans": remove_orphans,
            "orphans_removed": orphan_count,
            "cake": cake.report(),
        }
        summary = (
            f"**Restored snapshot** `{snapshot_id}` "
            f"({resource_updates} resource update(s)"
        )
        if recreated:
            summary += f", {len(recreated)} recreated"
        if orphan_count:
            summary += f", {orphan_count} orphan(s) removed"
        summary += ")."
        beside, not_live = await beside_snapshot(self.client, snap)
        structured |= beside
        hints = [*origin_hints, *cake.hints()]
        summary += "".join(f" {hint}" for hint in hints)
        # A delete leaves its dummynet pipe running after reconfigure, so a
        # restore that removed anything is checked against the kernel before
        # it reports applied, the same gate the single deletes use.
        return await finish_mutation(
            self.client,
            snapshot_id=pre_restore_id,
            apply=apply,
            summary=summary,
            structured=structured,
            hints=hints,
            status=TOOL_STATUS_WARNING if cake.incomplete else TOOL_STATUS_SUCCESS,
            verify_kernel=any(action != "del_cake_entry" for action in deletes),
            verify_cake=cake if cake.needs_check else None,
            module_change=cake.module,
            not_live=not_live,
        )
