"""Putting the CAKE entries of a shaper snapshot back.

Everything is decided in :func:`plan_cake_restore`, before the first write, so
that a restore which cannot finish is refused while nothing has changed.

Sub-tick is the exception to "restore puts everything back". ``subtick`` and
``subtick_scope`` decide which dummynet kernel module is loaded, and a change
of module flushes every pipe. Restore never writes these two; it reports where
they differ, and the caller changes them with update_cake_settings. Entries
and pipes can cause the same change while sub-tick is on, as dummynet-st is
only loaded while something needs it. ``CakePlan.module`` predicts that, for
the caller to confirm.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any

from opnsense_mcp.utils.shaper_cake import (
    CAKE_NOT_INSTALLED,
    CAKE_READ,
    READ_ERRORS,
    SET_PIPE,
    SETTINGS_SET,
    CakeError,
    CakeState,
    ShaperPipe,
    Written,
    cake_request,
    present_general,
    read_state,
    unavailable,
)
from opnsense_mcp.utils.shaper_cake import DEL_PIPE as DEL_ENTRY
from opnsense_mcp.utils.shaper_module import NO_CHANGE, ModuleChange, module_change
from opnsense_mcp.utils.shaper_normalize import normalize_pipe

# The general settings that decide which dummynet module is loaded.
MODULE_SETTINGS = ("subtick", "subtick_scope")


@dataclass
class CakePlan:
    """What a restore does to CAKE."""

    # Why CAKE is left alone; "" when the snapshot's entries are put back.
    left_alone: str = ""
    # CAKE as it is now; None when it could not be read.
    live: CakeState | None = None
    entries: dict[str, dict[str, str]] = field(default_factory=dict)
    general: dict[str, str] = field(default_factory=dict)
    orphans: list[str] = field(default_factory=list)
    # Entries created since the snapshot that stay.
    kept: list[str] = field(default_factory=list)
    # Sub-tick settings that differ and are not restored.
    not_restored: dict[str, dict[str, Any]] = field(default_factory=dict)
    # What the reload will do to the dummynet module.
    module: ModuleChange = NO_CHANGE
    # Filled in by restore_cake.
    written: Written = field(default_factory=Written)
    # The snapshot holds something this restore does not put back.
    incomplete: bool = False
    # Entries were captured, but CAKE exists and cannot be read now.
    unread: bool = False
    # Whether CAKE existed on either side, so that silence would mislead.
    relevant: bool = False

    @property
    def changes_general(self) -> bool:
        """Whether general settings are written."""
        return not self.left_alone and bool(self.general)

    @property
    def released(self) -> set[str]:
        """Pipes that had an entry before; the check skips those that still do."""
        entries = self.live.entries.values() if self.live else ()
        return {row.get("pipe", "") for row in entries}

    @property
    def needs_check(self) -> bool:
        """Whether the kernel has a CAKE state to compare after the reload."""
        if self.live is None:
            return self.unread or bool(self.module)
        return bool(
            self.live.entries or self.entries or self.module or self.changes_general
        )

    def report(self) -> dict[str, Any]:
        """The ``cake`` part of the restore's answer."""
        fields: dict[str, Any] = {"restored": not self.left_alone}
        if self.left_alone:
            fields["reason"] = self.left_alone
        if self.kept:
            fields["not_in_snapshot"] = self.kept
        if self.not_restored:
            fields["not_restored"] = self.not_restored
        return {**fields, **self.module.fields()}

    def hints(self) -> list[str]:
        """What the caller should know beside the report."""
        hints: list[str] = []
        if self.left_alone and self.relevant:
            hints.append(f"CAKE was left as it is: {self.left_alone}.")
        if self.not_restored:
            hints.append(
                f"{' and '.join(self.not_restored)} differ from the snapshot and "
                "were not restored, because they can replace the dummynet kernel "
                "module and flush every pipe. Change them with "
                "shaper(action='update_cake_settings') if that is wanted."
            )
        return hints


def _why_not_captured(cake: Any) -> str:
    """Why the snapshot has no CAKE data, or an empty string when it has."""
    if not isinstance(cake, dict):
        return "the snapshot is from before snapshots included CAKE"
    availability = cake.get("availability")
    if availability == CAKE_READ:
        return ""
    if availability == CAKE_NOT_INSTALLED:
        return "the os-cake plugin was not installed when the snapshot was taken"
    return (
        "CAKE could not be read when the snapshot was taken "
        f"({cake.get('reason') or 'no reason recorded'})"
    )


def _pipes_after(
    live: CakeState, snapshot: dict[str, Any], removed: list[str]
) -> dict[str, ShaperPipe]:
    """The shaper pipes as the restore leaves them, by their snapshot uuid."""
    pipes = {u: p for u, p in live.pipes.items() if u not in removed}
    for row in snapshot.get("search_pipes") or []:
        flat = normalize_pipe(row)
        uuid = flat["uuid"]
        known = live.pipes.get(uuid)
        pipes[uuid] = ShaperPipe(
            uuid=uuid,
            description=flat["description"],
            enabled=flat["enabled"],
            mask=flat["mask"] or "none",
            number=known.number if known else None,
        )
    return pipes


def _refuse_conflicts(
    plan: CakePlan, after: CakeState, pipe_orphans: list[str]
) -> None:
    """Raise when a write or delete of this restore would be refused."""
    owner: dict[str, str] = {}
    for uuid, row in after.entries.items():
        pipe = row.get("pipe", "")
        if pipe in pipe_orphans:
            raise CakeError(
                f"pipe {pipe} cannot be deleted while CAKE entry {uuid} uses it, "
                f"and CAKE is left alone because {plan.left_alone}. Delete the "
                "entry first.",
                "pipe_in_use",
            )
        # An entry whose pipe is gone reads as naming none.
        if plan.left_alone or (not pipe and not _changed(plan, uuid, row)):
            continue
        if pipe in owner:
            raise CakeError(
                f"CAKE entries {owner[pipe]} and {uuid} would both use pipe {pipe}. "
                "One was created since the snapshot: delete it, or restore with "
                "remove_orphans=true.",
                "pipe_in_use",
            )
        owner[pipe] = uuid
        if pipe not in after.pipes and _changed(plan, uuid, row):
            raise CakeError(
                f"the snapshot's CAKE entry {uuid} names a pipe that neither the "
                "snapshot nor the firewall has",
                "pipe_not_found",
            )


def _changed(plan: CakePlan, uuid: str, row: dict[str, str]) -> bool:
    """Whether the stored entry lacks any value of *row*."""
    stored = plan.live.entries.get(uuid) if plan.live else None
    return stored is None or any(stored.get(k) != v for k, v in row.items())


async def plan_cake_restore(
    client: Any,
    snapshot: dict[str, Any],
    *,
    pipe_orphans: list[str],
    remove_orphans: bool,
) -> CakePlan:
    """Decide what restoring *snapshot* does to CAKE, without writing.

    Raises:
        CakeError: the restore would fail halfway.
    """
    cake = snapshot.get("cake")
    plan = CakePlan(left_alone=_why_not_captured(cake))
    captured = {} if plan.left_alone else snapshot["cake"]
    plan.relevant = isinstance(cake, dict) and cake.get("availability") not in (
        CAKE_READ,
        CAKE_NOT_INSTALLED,
    )
    try:
        plan.live = await read_state(client)
    except READ_ERRORS as exc:
        availability, reason = unavailable(exc)
        if availability != CAKE_NOT_INSTALLED:
            plan.module = ModuleChange("unknown", reason)
        if captured:
            # Without entries there is nothing to miss once the plugin is gone.
            plan.incomplete = plan.relevant = (
                bool(captured["entries"]) or availability != CAKE_NOT_INSTALLED
            )
            plan.unread = plan.incomplete and availability != CAKE_NOT_INSTALLED
            plan.left_alone = f"CAKE cannot be read now ({reason})"
        elif availability != CAKE_NOT_INSTALLED:
            plan.relevant = True
        return plan

    live = plan.live
    after = replace(live, pipes=_pipes_after(live, snapshot, pipe_orphans))
    if captured:
        plan.entries = captured["entries"]
        extra = [uuid for uuid in live.entries if uuid not in plan.entries]
        plan.orphans, plan.kept = (extra, []) if remove_orphans else ([], extra)
        stays = {uuid: live.entries[uuid] for uuid in plan.kept}
        after.entries = {**plan.entries, **stays}
        differing = {
            name: value
            for name, value in captured["general"].items()
            if live.general.get(name) != value
        }
        shown = present_general(captured["general"]), present_general(live.general)
        plan.not_restored = {
            name: {"snapshot": shown[0][name], "current": shown[1][name]}
            for name in MODULE_SETTINGS
            if name in differing
        }
        plan.incomplete = bool(plan.not_restored)
        plan.general = {
            name: value
            for name, value in differing.items()
            if name not in MODULE_SETTINGS
        }
    else:
        plan.relevant = plan.relevant or bool(live.entries)
    _refuse_conflicts(plan, after, pipe_orphans)
    plan.module = await module_change(client, after)
    return plan


async def _write(
    client: Any, endpoint: str, expected: str, body: dict[str, Any] | None = None
) -> Any:
    """One settings write, raising unless the firewall accepted it."""
    kwargs = {} if body is None else {"json": body}
    answer = await cake_request(client, "POST", endpoint, call_class="write", **kwargs)
    if not isinstance(answer, dict) or answer.get("result") != expected:
        raise CakeError(f"{endpoint} answered {answer!r}, not {expected!r}")
    return answer


async def restore_cake(
    client: Any,
    plan: CakePlan,
    results: list[dict[str, Any]],
) -> int:
    """Carry out *plan* and return how many entries and settings were written.

    Pipes and entries keep their uuid: set_pipe creates what it does not know
    under the uuid it was sent. So the pipe an entry names is there by now.
    """
    if plan.left_alone or plan.live is None:
        return 0
    live = plan.live.entries
    for uuid in plan.orphans:
        answer = await _write(client, f"{DEL_ENTRY}/{uuid}", "deleted")
        results.append({"action": "del_cake_entry", "uuid": uuid, "result": answer})

    pending = {
        uuid: row for uuid, row in plan.entries.items() if _changed(plan, uuid, row)
    }
    changed = {
        uuid: {k: v for k, v in row.items() if live.get(uuid, {}).get(k) != v}
        for uuid, row in pending.items()
    }
    plan.written = Written(entries=changed, general=plan.general)

    # A pipe takes one entry, so entries that traded pipes block each other.
    # The one in the way is deleted and written back below.
    taken = {row.get("pipe", "") for row in pending.values()}
    for uuid, row in pending.items():
        current = live.get(uuid, {}).get("pipe")
        if current and current != row.get("pipe") and current in taken:
            answer = await _write(client, f"{DEL_ENTRY}/{uuid}", "deleted")
            results.append({"action": "free_cake_pipe", "uuid": uuid, "result": answer})

    for uuid, row in pending.items():
        answer = await _write(client, f"{SET_PIPE}/{uuid}", "saved", {"pipe": row})
        step = {"action": "set_cake_entry", "uuid": uuid, "result": answer}
        if uuid not in live:
            step = {**step, "action": "add_cake_entry", "snapshot_uuid": uuid}
        results.append(step)

    if plan.general:
        # `general` alone: naming `pipes` here would write the entries too.
        answer = await _write(
            client, SETTINGS_SET, "saved", {"cake": {"general": plan.general}}
        )
        results.append({"action": "set_cake_settings", "uuid": "", "result": answer})
    return len(pending) + bool(plan.general)
