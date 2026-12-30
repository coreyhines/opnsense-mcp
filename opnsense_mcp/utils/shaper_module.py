"""Asking before a shaper reload changes the dummynet kernel module.

With os-cake, every shaper reload runs the plugin's wrapper around dnctl. It
loads dummynet-st, a beta fork that can crash the firewall, or brings the stock
module back, whenever the stored settings call for it. Either way it first
removes every pipe, queue and scheduler. So the write that turns sub-tick on is
not the only one that can do it: the first CAKE entry, a pipe's mask, or an
unrelated rule saved after a staged change all end in the same reload.

A write asks here before it stores anything, with the confirm tokens the deletes
use. What the reload will do is predicted from the settings as the write leaves
them. When that cannot be told, it asks too.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any

from opnsense_mcp.utils.shaper_cake import (
    CAKE_NOT_INSTALLED,
    READ_ERRORS,
    CakeState,
    ShaperPipe,
    read_state,
    read_status,
    subtick_needed,
    unavailable,
)
from opnsense_mcp.utils.shaper_normalize import parse_boolish
from opnsense_mcp.utils.shaper_types import (
    TOOL_STATUS_CONFIRMATION_REQUIRED,
    make_tool_response,
)
from opnsense_mcp.utils.shaper_write_helpers import (
    issue_delete_confirm_token,
    validate_delete_confirm_token,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    Alter = Callable[[CakeState], CakeState]

_FLUSH = (
    "That removes every pipe, queue and scheduler and builds them again, so all "
    "shaped traffic can stop for a second or two."
)
_EFFECTS = {
    "load": (
        "the firewall replaces its running dummynet kernel module with "
        "dummynet-st, a beta fork that can crash the firewall. Every shaper pipe "
        f"then runs on the fork, not only those with CAKE. {_FLUSH}"
    ),
    "reload": (
        "the firewall unloads the running dummynet-st kernel module and loads the "
        "newer one that is installed. It is a beta fork of dummynet that can "
        f"crash the firewall. {_FLUSH}"
    ),
    "unload": (
        "the firewall unloads the running dummynet-st kernel module and brings "
        f"the stock dummynet module back. {_FLUSH}"
    ),
    "unknown": (
        "the firewall may replace its running dummynet kernel module, possibly "
        "with dummynet-st, a beta fork that can crash the firewall. That would "
        "remove every pipe, queue and scheduler and build them again. Whether it "
        "will could not be determined"
    ),
}


@dataclass(frozen=True)
class ModuleChange:
    """What the next shaper reload does to the dummynet kernel module.

    ``kind`` is empty for no change, or ``load``, ``reload``, ``unload`` or
    ``unknown``. In the last case ``reason`` says what could not be read.
    """

    kind: str = ""
    reason: str = ""

    def __bool__(self) -> bool:
        """Whether there is something to confirm."""
        return bool(self.kind)

    @property
    def effect(self) -> str:
        """What happens to the module and the pipes, as the end of a sentence."""
        if not self.kind:
            return ""
        text = _EFFECTS[self.kind]
        return f"{text}: {self.reason}." if self.kind == "unknown" else text

    def fields(self) -> dict[str, Any]:
        """The structured part an answer carries; empty for no change."""
        if not self.kind:
            return {}
        return {
            "dummynet_module_change": self.kind,
            "dummynet_module_effect": self.effect,
        }


NO_CHANGE = ModuleChange()

# For the write tools that need a token only when the kernel module would change.
CONFIRM_SCHEMA: dict[str, Any] = {
    "type": "string",
    "description": (
        "Token of a first call. Only asked for when the reload would change the "
        "dummynet kernel module"
    ),
}


async def module_change(
    client: Any, live: CakeState, after: CakeState | None = None
) -> ModuleChange:
    """What a reload does once *live* has become *after*.

    This follows load_dummynet() of the plugin's wrapper: it acts when the loaded
    module is not the wanted one, or is a dummynet-st that is not the one
    installed.
    """
    after = after or live
    on = parse_boolish(after.general.get("subtick"))
    try:
        subtick = (await read_status(client))["subtick"]
    except READ_ERRORS as exc:
        if on or parse_boolish(live.general.get("subtick")):
            return ModuleChange("unknown", str(exc))
        return NO_CHANGE
    loaded = bool(subtick.get("loaded"))
    # Not usable: not installed, built for another kernel, or held back after a
    # crash. The wrapper then uses the stock module, also when the fork is loaded.
    wanted = on and subtick_needed(after) and subtick.get("usable") is not False
    if wanted and not loaded:
        return ModuleChange("load")
    if wanted and subtick.get("current") is False:
        return ModuleChange("reload")
    if loaded and not wanted:
        return ModuleChange("unload")
    return NO_CHANGE


async def predict_reload(
    client: Any, alter: Alter | None = None
) -> tuple[ModuleChange, CakeState | None]:
    """What a reload does after a write, and CAKE as it is stored now.

    *alter* returns the settings as the write leaves them; without it, only what
    is already stored counts. The state is None when it could not be read.
    """
    try:
        live = await read_state(client)
    except READ_ERRORS as exc:
        # The endpoint is missing (404) only without the plugin. A 403 means it is
        # there, and its wrapper runs whatever this API user may see.
        availability, reason = unavailable(exc)
        if availability == CAKE_NOT_INSTALLED:
            return NO_CHANGE, None
        return ModuleChange("unknown", reason), None
    return await module_change(client, live, alter(live) if alter else live), live


def confirm_change(
    change: ModuleChange,
    params: dict[str, Any],
    *,
    action: str,
    hints: list[str] | None = None,
) -> dict[str, Any] | None:
    """Ask for a confirm token, or None when there is nothing left to ask.

    The token covers one call: this action with these fields and this change.
    """
    if not change:
        return None
    request = {k: v for k, v in params.items() if k != "confirm" and v is not None}
    text = json.dumps([change.kind, request], sort_keys=True, default=str)
    call = hashlib.sha256(text.encode()).hexdigest()
    if validate_delete_confirm_token(action, call, str(params.get("confirm") or "")):
        return None
    # The helper's message speaks of a delete, so only its token is used.
    token = issue_delete_confirm_token(action, call)["token"]
    return make_tool_response(
        status=TOOL_STATUS_CONFIRMATION_REQUIRED,
        structured={**change.fields(), "confirm_token": token, "applied": False},
        summary=(
            f"**Confirmation required.** Nothing was changed. If you go on, "
            f"{change.effect} Repeat the same call with `confirm` = `{token}`."
        ),
        hints=hints,
    )


async def gate_reload(
    client: Any,
    params: dict[str, Any],
    *,
    action: str,
    apply: bool,
    alter: Alter | None = None,
) -> tuple[ModuleChange, dict[str, Any] | None]:
    """The change a write's reload makes, and the answer to stop with, if any.

    With ``apply`` false nothing is reloaded, so nothing is asked: the later
    apply asks. The change is still returned, for the answer to mention.
    """
    if not apply and alter is None:
        return NO_CHANGE, None
    change, _live = await predict_reload(client, alter)
    return change, confirm_change(change, params, action=action) if apply else None


async def confirm_delete(
    client: Any,
    resource: str,
    uuid: str,
    confirm: Any,
    *,
    apply: bool,
    alter: Alter | None = None,
) -> tuple[ModuleChange, dict[str, Any] | None]:
    """Ask for the token every delete needs, naming a change of module.

    The change is part of what is confirmed: a token given for a plain delete does
    not cover a change that came up since.
    """
    change, _live = await predict_reload(client, alter)
    asked = change if apply else NO_CHANGE
    if validate_delete_confirm_token(resource, uuid, str(confirm or ""), asked.kind):
        return change, None
    token = issue_delete_confirm_token(resource, uuid, asked.kind)
    effect = f" With this delete, {asked.effect}" if asked else ""
    return change, make_tool_response(
        status=TOOL_STATUS_CONFIRMATION_REQUIRED,
        structured={
            **asked.fields(),
            "confirm_token": token["token"],
            "applied": False,
        },
        summary=f"**Confirmation required.** {token['message']}{effect}",
    )


def staged_hint(change: ModuleChange) -> list[str]:
    """What to say when a write that changes the module was only stored."""
    if not change:
        return []
    return [
        f"Not applied yet. At the next reload of the shaper, {change.effect} "
        "shaper(action='apply') asks for a confirm token first. An Apply in the "
        "GUI or a reboot does not."
    ]


def with_pipe(uuid: str, *, enabled: bool | None, mask: str | None = None) -> Alter:
    """A write that creates pipe *uuid*, or changes it.

    ``enabled`` None flips the pipe; ``mask`` None leaves its mask alone.
    """

    def alter(live: CakeState) -> CakeState:
        pipe = live.pipes.get(uuid) or ShaperPipe(uuid, "", False, "none", None)
        pipe = replace(
            pipe,
            enabled=not pipe.enabled if enabled is None else enabled,
            mask=pipe.mask if mask is None else mask or "none",
        )
        return replace(live, pipes={**live.pipes, uuid: pipe})

    return alter


def without_pipe(uuid: str) -> Alter:
    """A write that deletes pipe *uuid*."""

    def alter(live: CakeState) -> CakeState:
        pipes = {key: pipe for key, pipe in live.pipes.items() if key != uuid}
        return replace(live, pipes=pipes)

    return alter
