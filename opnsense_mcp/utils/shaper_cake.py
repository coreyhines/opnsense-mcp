"""Reading, checking and verifying the CAKE scheduler of the os-cake plugin.

os-cake (github.com/pletch/opnsense-cake) keeps its own model beside the
traffic shaper: a CAKE entry points at a shaper pipe by uuid, and a wrapper
around dnctl switches that pipe to CAKE when the shaper is reloaded.

The wrapper falls back without failing. With the kernel module missing, built
for another kernel, or refusing the rules, every pipe keeps its own scheduler
and ``service/reconfigure`` still answers ``{"status": "ok"}``. So whether a
change is live is read from ``service/status`` here, never from the apply.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any

from opnsense_mcp.utils.api import APIError
from opnsense_mcp.utils.mvc_merge import flatten_mvc_node
from opnsense_mcp.utils.shaper_normalize import parse_boolish

logger = logging.getLogger(__name__)

SETTINGS_GET = "/cake/settings/get"
SETTINGS_SET = "/cake/settings/set"
ADD_PIPE = "/cake/settings/add_pipe"
SET_PIPE = "/cake/settings/set_pipe"
DEL_PIPE = "/cake/settings/del_pipe"
SERVICE_STATUS = "/cake/service/status"
SERVICE_RECONFIGURE = "/cake/service/reconfigure"
SERVICE_RETRY = "/cake/service/retry"

# Options and ranges of the plugin's Cake.xml, model version 1.4.0.
OPTIONS: dict[str, tuple[str, ...]] = {
    "diffserv": ("besteffort", "diffserv3", "diffserv4", "diffserv8", "precedence"),
    "isolation": (
        "triple-isolate",
        "dual-srchost",
        "dual-dsthost",
        "flows",
        "hosts",
        "srchost",
        "dsthost",
        "flowblind",
    ),
    "link": (
        "ethernet",
        "docsis",
        "pppoe-ptm",
        "bridged-ptm",
        "pppoe-vcmux",
        "pppoe-llcsnap",
        "pppoa-vcmux",
        "pppoa-llc",
        "bridged-vcmux",
        "bridged-llcsnap",
        "ipoa-vcmux",
        "ipoa-llcsnap",
        "conservative",
    ),
    "framing": ("noatm", "atm", "ptm"),
    "ack_filter": ("ack-filter", "ack-filter-aggressive"),
}
RANGES: dict[str, tuple[int, int]] = {
    "overhead": (-64, 256),
    "mpu": (0, 256),
    "memlimit": (1, 256),
}
BOOLEANS: tuple[str, ...] = ("enabled", "ecn", "wash", "ingress")
CLEARABLE: tuple[str, ...] = (
    "link",
    "overhead",
    "mpu",
    "framing",
    "ack_filter",
    "memlimit",
)
ENTRY_FIELDS: tuple[str, ...] = (
    *BOOLEANS,
    "pipe",
    *OPTIONS,
    *RANGES,
    "description",
)

# What each link type stands for: overhead, mpu and framing. From cake_presets[]
# of the plugin's dnctl patch (ipfw-cake.patch, os-cake 1.5.20); 0 where the patch
# leaves the mpu alone. dnctl prints only these numbers, never the name.
LINK_PRESETS: dict[str, tuple[int, int, str]] = {
    "ethernet": (38, 84, "noatm"),
    "docsis": (18, 64, "noatm"),
    "pppoe-ptm": (30, 0, "ptm"),
    "bridged-ptm": (22, 0, "ptm"),
    "pppoe-vcmux": (32, 0, "atm"),
    "pppoe-llcsnap": (40, 0, "atm"),
    "pppoa-vcmux": (10, 0, "atm"),
    "pppoa-llc": (14, 0, "atm"),
    "bridged-vcmux": (24, 0, "atm"),
    "bridged-llcsnap": (32, 0, "atm"),
    "ipoa-vcmux": (8, 0, "atm"),
    "ipoa-llcsnap": (16, 0, "atm"),
    "conservative": (48, 0, "atm"),
}
# Entry fields with a counterpart in dnctl's CAKE line.
KERNEL_FIELDS: tuple[str, ...] = tuple(
    name for name in (*BOOLEANS, *OPTIONS, *RANGES) if name != "enabled"
)

GENERAL_OPTIONS: dict[str, tuple[str, ...]] = {"subtick_scope": ("cake", "all")}
GENERAL_RANGES: dict[str, tuple[int, int]] = {"release_us": (10, 10000)}
GENERAL_BOOLEANS: tuple[str, ...] = ("subtick", "keep_tag")
GENERAL_FIELDS: tuple[str, ...] = (
    *GENERAL_BOOLEANS,
    *GENERAL_OPTIONS,
    *GENERAL_RANGES,
)

PLUGIN_MISSING = "plugin_missing"
PRIVILEGE_MISSING = "privilege_missing"

# How far CAKE could be read; see CakeView and the `cake` part of a snapshot.
CAKE_READ = "read"
CAKE_NOT_INSTALLED = "not_installed"
CAKE_UNREADABLE = "unreadable"


class CakeError(Exception):
    """A CAKE request that was refused, or an answer that cannot be used.

    ``code`` is stable for callers to branch on; the message is for people.
    """

    def __init__(self, message: str, code: str = "error") -> None:
        """Keep the code beside the message."""
        super().__init__(message)
        self.code = code


def http_status(exc: BaseException) -> int | None:
    """HTTP status behind a client error, or None.

    The client wraps ``requests.HTTPError`` in ``RequestError`` and run_apply
    wraps that in ``ApplyError``, so the response sits down the cause chain.
    The "HTTP nnn" message prefix covers an error with no response attached.
    """
    current: BaseException | None = exc
    while current is not None:
        code = getattr(getattr(current, "response", None), "status_code", None)
        if isinstance(code, int):
            return code
        if isinstance(current, APIError):
            match = re.match(r"HTTP (\d{3})\b", str(current))
            if match:
                return int(match.group(1))
        current = current.__cause__
    return None


def explain_cake_error(exc: BaseException) -> CakeError:
    """Turn a failed /api/cake call into an error that says what to do."""
    status = http_status(exc)
    if status == 404:
        return CakeError(
            "the firewall has no CAKE API (HTTP 404): the os-cake plugin is not "
            "installed. The other shaper actions do not need it.",
            PLUGIN_MISSING,
        )
    if status == 403:
        return CakeError(
            "the API user may not use the CAKE API (HTTP 403): give it the "
            "'Firewall: Shaper: CAKE' privilege. 'Firewall: Shaper' does not "
            "include it.",
            PRIVILEGE_MISSING,
        )
    return CakeError(str(exc))


async def cake_request(client: Any, method: str, endpoint: str, **kwargs: Any) -> Any:
    """One /api/cake call, with 404 and 403 explained."""
    try:
        return await client._make_request(method, endpoint, **kwargs)
    except APIError as exc:
        raise explain_cake_error(exc) from exc


# What a read that must not raise turns into "unreadable". ValueError is a field
# that has no flat form.
READ_ERRORS = (APIError, CakeError, TimeoutError, ValueError)


@dataclass
class ShaperPipe:
    """What the CAKE checks need to know about one shaper pipe."""

    uuid: str
    description: str
    enabled: bool
    mask: str
    # dummynet's pipe number, which is also the scheduler number in the status.
    number: str | None


@dataclass
class CakeState:
    """The stored CAKE settings beside the shaper objects they refer to."""

    general: dict[str, str]
    entries: dict[str, dict[str, str]]
    pipes: dict[str, ShaperPipe]
    rules: list[dict[str, str]] = field(default_factory=list)
    queues: list[dict[str, str]] = field(default_factory=list)

    def enabled_entries(self) -> list[dict[str, str]]:
        """Stored entries that ask for CAKE."""
        return [e for e in self.entries.values() if parse_boolish(e.get("enabled"))]


def _array_rows(tree: Any, section: str, item: str) -> dict[str, dict[str, str]]:
    """Rows of an MVC ArrayField in a settings/get tree, flattened, by uuid.

    An empty ArrayField is ``[]`` in PHP's JSON. Any other shape raises: read
    as "no rows", it would pass every check that looks for a conflict.
    """
    container = tree.get(section) if isinstance(tree, dict) else None
    rows = container.get(item) if isinstance(container, dict) else None
    if rows == []:
        return {}
    if not isinstance(rows, dict) or not all(
        isinstance(node, dict) for node in rows.values()
    ):
        raise CakeError(f"settings/get answered without {section}.{item}")
    return {uuid: flatten_mvc_node(node) for uuid, node in rows.items()}


async def _kernel_numbers(client: Any) -> dict[str, str]:
    """Pipe uuid to dummynet pipe number, from search_pipes."""
    answer = await client._make_request(
        "POST",
        "/trafficshaper/settings/search_pipes",
        json={"current": 1, "rowCount": -1},
    )
    rows = answer.get("rows") if isinstance(answer, dict) else None
    numbers: dict[str, str] = {}
    for row in rows or []:
        number = str(row.get("number") or "")
        if row.get("uuid") and number.isdigit():
            numbers[str(row["uuid"])] = str(int(number))
    return numbers


async def read_settings(
    client: Any,
) -> tuple[dict[str, str], dict[str, dict[str, str]]]:
    """The general settings, and every stored field of each entry by uuid."""
    answer = await cake_request(client, "GET", SETTINGS_GET)
    cake = answer.get("cake") if isinstance(answer, dict) else None
    if not isinstance(cake, dict) or not isinstance(cake.get("general"), dict):
        raise CakeError("cake/settings/get answered without the CAKE settings")
    return flatten_mvc_node(cake["general"]), _array_rows(cake, "pipes", "pipe")


async def read_state(client: Any) -> CakeState:
    """Read the CAKE settings and the shaper objects they depend on.

    settings/get is used over the search endpoints for everything but the
    number, because it carries option keys rather than display labels.
    """
    general, entries = await read_settings(client)
    shaper = await client._make_request("GET", "/trafficshaper/settings/get")
    ts = shaper.get("ts") if isinstance(shaper, dict) else None
    numbers = await _kernel_numbers(client)
    pipes = {
        uuid: ShaperPipe(
            uuid=uuid,
            description=row.get("description", ""),
            enabled=parse_boolish(row.get("enabled")),
            mask=row.get("mask") or "none",
            number=numbers.get(uuid),
        )
        for uuid, row in _array_rows(ts, "pipes", "pipe").items()
    }
    return CakeState(
        general=general,
        entries=entries,
        pipes=pipes,
        rules=list(_array_rows(ts, "rules", "rule").values()),
        queues=list(_array_rows(ts, "queues", "queue").values()),
    )


def _int_or_none(value: Any) -> int | None:
    """An optional integer field; empty is None."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def present_entry(uuid: str, row: dict[str, str], state: CakeState) -> dict[str, Any]:
    """One stored entry with native types; an unset optional field is None."""
    pipe = state.pipes.get(row.get("pipe", ""))
    entry: dict[str, Any] = {
        "uuid": uuid,
        "pipe": row.get("pipe") or None,
        "pipe_number": pipe.number if pipe else None,
        "pipe_description": pipe.description if pipe else None,
        "description": row.get("description", ""),
    }
    entry.update({name: parse_boolish(row.get(name)) for name in BOOLEANS})
    entry.update({name: row.get(name) or None for name in OPTIONS})
    entry.update({name: _int_or_none(row.get(name)) for name in RANGES})
    return entry


def present_general(general: dict[str, str]) -> dict[str, Any]:
    """The plugin's general settings with native types."""
    return {
        "subtick": parse_boolish(general.get("subtick")),
        "release_us": _int_or_none(general.get("release_us")),
        "subtick_scope": general.get("subtick_scope") or None,
        "keep_tag": parse_boolish(general.get("keep_tag")),
    }


def wire_values(
    params: dict[str, Any],
    *,
    booleans: tuple[str, ...],
    options: dict[str, tuple[str, ...]],
    ranges: dict[str, tuple[int, int]],
    texts: tuple[str, ...] = (),
) -> dict[str, str]:
    """Check the fields the caller passed and render them for a POST.

    Types are checked, not coerced: ``bool("false")`` is True, which would
    enable what the caller asked to disable.
    """
    values: dict[str, str] = {}
    for name in booleans:
        value = params.get(name)
        if value is None:
            continue
        if not isinstance(value, bool):
            raise CakeError(f"{name} must be true or false, not {value!r}")
        values[name] = "1" if value else "0"
    for name, allowed in options.items():
        value = params.get(name)
        if value is None:
            continue
        if value not in allowed:
            raise CakeError(f"{name} must be one of {', '.join(allowed)}")
        values[name] = value
    for name, (low, high) in ranges.items():
        value = params.get(name)
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, int):
            raise CakeError(f"{name} must be an integer, not {value!r}")
        if not low <= value <= high:
            raise CakeError(f"{name} must be between {low} and {high}")
        values[name] = str(value)
    for name in texts:
        value = params.get(name)
        if value is not None:
            values[name] = str(value).strip()
    return values


def entry_values(params: dict[str, Any]) -> dict[str, str]:
    """Checked POST values of the CAKE entry fields in *params*."""
    values = wire_values(
        params,
        booleans=BOOLEANS,
        options=OPTIONS,
        ranges=RANGES,
        texts=("pipe", "description"),
    )
    if values.get("pipe") == "":
        raise CakeError("pipe must be the uuid of a shaper pipe")
    return values


def cleared_values(params: dict[str, Any]) -> dict[str, str]:
    """POST values that empty the optional fields named in ``clear_fields``."""
    names = params.get("clear_fields") or []
    if not isinstance(names, list):
        raise CakeError("clear_fields must be a list of field names")
    unknown = [str(name) for name in names if name not in CLEARABLE]
    if unknown:
        raise CakeError(
            f"cannot clear {', '.join(unknown)}; only {', '.join(CLEARABLE)}"
        )
    both = [name for name in names if params.get(name) is not None]
    if both:
        raise CakeError(f"{', '.join(both)} is both set and in clear_fields")
    return dict.fromkeys(names, "")


def _pipe_label(pipe: ShaperPipe) -> str:
    """The pipe as messages name it."""
    return f"pipe {pipe.number or pipe.uuid} ({pipe.description})"


def pipe_obstacles(state: CakeState, pipe: ShaperPipe) -> list[CakeError]:
    """What keeps CAKE from running on *pipe*, or from seeing its traffic."""
    label = _pipe_label(pipe)
    obstacles: list[CakeError] = []
    if pipe.mask != "none":
        obstacles.append(
            CakeError(
                f"{label} has mask {pipe.mask}, and the plugin skips a masked pipe. "
                "Set its mask to none; CAKE isolates hosts by itself.",
                "pipe_masked",
            )
        )
    # The plugin reads a rule without an enabled value as enabled.
    direct = [
        rule.get("description") or f"sequence {rule.get('sequence') or '?'}"
        for rule in state.rules
        if parse_boolish(rule.get("enabled") or "1") and rule.get("target") == pipe.uuid
    ]
    if direct:
        obstacles.append(
            CakeError(
                f"{label} is the direct target of shaper rule(s) {', '.join(direct)}. "
                "Their traffic goes through the pipe's FIFO and CAKE never sees it. "
                "Point them at a queue on the pipe first.",
                "rule_targets_pipe",
            )
        )
    return obstacles


def refuse_unsuitable_pipe(
    state: CakeState, pipe_uuid: str, *, entry_uuid: str | None = None
) -> None:
    """Raise when CAKE would not run on this pipe, or would see no traffic."""
    pipe = state.pipes.get(pipe_uuid)
    if pipe is None:
        raise CakeError(f"no shaper pipe has uuid {pipe_uuid!r}", "pipe_not_found")
    for uuid, row in state.entries.items():
        if uuid != entry_uuid and row.get("pipe") == pipe_uuid:
            raise CakeError(
                f"{_pipe_label(pipe)} already has CAKE entry {uuid}", "pipe_in_use"
            )
    for obstacle in pipe_obstacles(state, pipe):
        raise obstacle


def pipe_hints(state: CakeState, pipe_uuid: str) -> list[str]:
    """What keeps an otherwise suitable pipe from doing anything with CAKE."""
    hints: list[str] = []
    pipe = state.pipes.get(pipe_uuid)
    if pipe is not None and not pipe.enabled:
        hints.append("The shaper pipe is disabled, so nothing runs on it yet.")
    if not any(
        parse_boolish(q.get("enabled")) and q.get("pipe") == pipe_uuid
        for q in state.queues
    ):
        hints.append(
            "The pipe has no enabled queue. CAKE only sees traffic that a rule "
            "sends to a queue on the pipe."
        )
    return hints


async def read_status(client: Any) -> dict[str, Any]:
    """Read service/status, or raise when it says nothing about the kernel.

    The controller answers ``{"status": "failed"}`` at HTTP 200 when the
    status script gave no JSON. The script hashes kernel modules, hence the
    longer timeout class.
    """
    answer = await cake_request(client, "GET", SERVICE_STATUS, call_class="write")
    if (
        not isinstance(answer, dict)
        or answer.get("status") != "ok"
        or not isinstance(answer.get("schedulers"), list)
        or not isinstance(answer.get("subtick"), dict)
    ):
        raise CakeError("the plugin could not read the CAKE status", "status_failed")
    return answer


@dataclass
class CakeView:
    """CAKE as far as it could be read, for tools that also work without it.

    ``availability`` is ``read``, ``not_installed`` or ``unreadable``. In the
    last case ``reason`` says why, and ``state`` may still hold the settings
    when only the kernel status is missing.
    """

    availability: str
    reason: str = ""
    state: CakeState | None = None
    status: dict[str, Any] | None = None


def unavailable(exc: Exception) -> tuple[str, str]:
    """The availability and reason behind a failed CAKE read."""
    missing = isinstance(exc, CakeError) and exc.code == PLUGIN_MISSING
    return (CAKE_NOT_INSTALLED if missing else CAKE_UNREADABLE), str(exc)


async def read_view(client: Any, *, with_state: bool = True) -> CakeView:
    """Read CAKE without raising, keeping "not installed" and "unreadable" apart."""
    state = None
    try:
        if with_state:
            state = await read_state(client)
        return CakeView(CAKE_READ, "", state, await read_status(client))
    except READ_ERRORS as exc:
        return CakeView(*unavailable(exc), state)


def cake_schedulers(status: dict[str, Any]) -> dict[str, str]:
    """dnctl's CAKE line by kernel pipe number, for the pipes running CAKE."""
    return {
        str(item.get("sched")): str(item.get("config") or "")
        for item in status["schedulers"]
        if isinstance(item, dict)
    }


def config_differences(row: dict[str, str], config: str) -> list[str]:
    """Stored fields that dnctl's CAKE line contradicts.

    The line is ``CAKE <diffserv> <isolation> target ... ECN|NoECN [wash]
    [ack-filter[-aggressive]] [ingress] [memlimit nK] [overhead n mpu n
    framing]``. A link type is printed as the numbers it stands for, so a
    difference is reported under the field that decided the number.
    """
    words = config.split()
    if len(words) < 3:
        return ["config"]

    def after(word: str, offset: int = 1) -> str:
        at = words.index(word) + offset if word in words else len(words)
        return words[at] if at < len(words) else ""

    memlimit = _int_or_none(row.get("memlimit"))
    # The wrapper lowers a larger limit, which models before 1.3.3 allowed.
    limit = f"{min(memlimit, RANGES['memlimit'][1]) * 1024}K" if memlimit else ""
    shown = {
        "diffserv": words[1],
        "isolation": words[2],
        "ecn": "1" if "ECN" in words else "0",
        "wash": "1" if "wash" in words else "0",
        "ingress": "1" if "ingress" in words else "0",
        "ack_filter": next((w for w in words if w in OPTIONS["ack_filter"]), ""),
    }
    differing = [name for name, value in shown.items() if row.get(name, "") != value]
    if after("memlimit") != limit:
        differing.append("memlimit")

    preset = LINK_PRESETS.get(row.get("link", ""), (0, 0, "noatm"))
    # The overhead clause is left out when it would change nothing.
    running = (
        (after("overhead"), after("overhead", 3), after("overhead", 4))
        if "overhead" in words
        else ("0", "0", "noatm")
    )
    for name, default, value in zip(
        ("overhead", "mpu", "framing"), preset, running, strict=True
    ):
        if (row.get(name) or str(default)) != value:
            differing.append(name)
    return differing


def runtime_problems(
    state: CakeState,
    status: dict[str, Any],
    released: set[str],
    off: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Where the kernel disagrees with the stored entries; empty when it agrees.

    *released* holds the uuids of pipes that a delete, a disable or a move
    took off CAKE. A pipe in *off* need not run, so its entry may be idle.
    """
    running = cake_schedulers(status)
    problems: list[dict[str, Any]] = []
    wanted: set[str] = set()

    def report(pipe_uuid: str, problem: str, **extra: Any) -> None:
        pipe = state.pipes.get(pipe_uuid)
        problems.append(
            {
                "pipe": pipe_uuid or None,
                "pipe_number": pipe.number if pipe else None,
                "problem": problem,
                **extra,
            }
        )

    for row in state.enabled_entries():
        pipe_uuid = row.get("pipe", "")
        wanted.add(pipe_uuid)
        pipe = state.pipes.get(pipe_uuid)
        if pipe is None:
            report(pipe_uuid, "the shaper pipe no longer exists")
        elif pipe.number is None:
            report(pipe_uuid, "the pipe's kernel number is unknown")
        elif pipe.number not in running:
            if off and pipe_uuid in off:
                continue
            why = ""
            if not pipe.enabled:
                why = ": the shaper pipe is disabled"
            elif status.get("reason"):
                why = f": {status['reason']}"
            report(pipe_uuid, f"the pipe is not scheduled by CAKE{why}")
        else:
            differing = config_differences(row, running[pipe.number])
            if differing:
                report(
                    pipe_uuid,
                    f"CAKE runs with other values for {', '.join(differing)}: "
                    f"{running[pipe.number]}",
                    fields=differing,
                )

    for pipe_uuid in sorted(released - wanted):
        pipe = state.pipes.get(pipe_uuid)
        # A pipe that is gone from the shaper has no number left to look up.
        if pipe is None:
            continue
        if pipe.number is None:
            report(pipe_uuid, "the pipe's kernel number is unknown")
        elif pipe.number in running:
            report(pipe_uuid, "the pipe is still scheduled by CAKE")
    return problems


def subtick_needed(state: CakeState) -> bool:
    """Whether the wrapper has a pipe to load dummynet-st for."""
    cake = any(
        (pipe := state.pipes.get(row.get("pipe", ""))) is not None
        and pipe.mask == "none"
        for row in state.enabled_entries()
    )
    everywhere = state.general.get("subtick_scope") == "all"
    return cake or (everywhere and any(p.enabled for p in state.pipes.values()))


def subtick_problems(state: CakeState, status: dict[str, Any]) -> list[dict[str, Any]]:
    """Where the loaded dummynet disagrees with the sub-tick settings."""
    subtick = status["subtick"]
    wanted = parse_boolish(state.general.get("subtick")) and subtick_needed(state)
    if not wanted:
        if subtick.get("loaded") is not False:
            return [{"problem": "dummynet-st is still the loaded dummynet"}]
        return []
    if subtick.get("loaded") is not True:
        reason = subtick.get("reason") or "it did not load"
        return [{"problem": f"dummynet-st is not in use: {reason}"}]

    problems: list[dict[str, Any]] = []
    if subtick.get("current") is False:
        problems.append({"problem": "the loaded dummynet-st is not the one installed"})
    interval = _int_or_none(state.general.get("release_us"))
    # The kernel reports the clock tick when the interval is that long or longer.
    hz = status.get("hz")
    if interval is not None and isinstance(hz, int) and hz > 0:
        interval = min(interval, 1_000_000 // hz)
    if subtick.get("now_release_us") != interval:
        problems.append(
            {
                "problem": f"the release interval is {subtick.get('now_release_us')} "
                f"us, not {interval}"
            }
        )
    keep_tag = subtick.get("keep_tag") or {}
    wanted_tag = parse_boolish(state.general.get("keep_tag"))
    if bool(keep_tag.get("on")) != wanted_tag:
        blockers = "; ".join(keep_tag.get("blockers") or [])
        problems.append(
            {
                "problem": f"keep_tag is {'not ' if wanted_tag else 'still '}in effect"
                + (f": {blockers}" if blockers else "")
            }
        )
    return problems


@dataclass
class Written:
    """What a write stored, to look for in the running shaper afterwards."""

    # Entry uuid to the fields written on it.
    entries: dict[str, dict[str, str]] = field(default_factory=dict)
    general: dict[str, str] = field(default_factory=dict)


def _stored_problems(state: CakeState, written: Written) -> list[dict[str, Any]]:
    """Written values that are no longer what the firewall has stored."""
    problems: list[dict[str, Any]] = []
    for uuid, values in written.entries.items():
        row = state.entries.get(uuid)
        if row is None:
            problems.append({"problem": f"CAKE entry {uuid} is not stored"})
            continue
        names = [n for n, v in values.items() if row.get(n, "") != v]
        if names:
            problems.append(
                {
                    "problem": f"CAKE entry {uuid} is stored with other values for "
                    f"{', '.join(names)}",
                    "fields": names,
                }
            )
    names = [n for n, v in written.general.items() if state.general.get(n) != v]
    if names:
        problems.append(
            {
                "problem": f"the settings are stored with other values for "
                f"{', '.join(names)}",
                "fields": names,
            }
        )
    return problems


def _not_checked(
    state: CakeState, status: dict[str, Any], written: Written
) -> tuple[list[str], list[str]]:
    """Written fields the kernel has nothing to compare with, and why."""
    names: list[str] = []
    reasons: list[str] = []
    for uuid, values in written.entries.items():
        row = state.entries.get(uuid, {})
        fields = [name for name in KERNEL_FIELDS if name in values]
        if fields and not parse_boolish(row.get("enabled")):
            names += [name for name in fields if name not in names]
            reasons.append(f"CAKE entry {uuid} is disabled")
    fields = [name for name in ("release_us", "keep_tag") if name in written.general]
    if fields and status["subtick"].get("loaded") is not True:
        names += fields
        reasons.append("dummynet-st is not loaded")
    return names, reasons


async def verify_runtime(
    client: Any,
    *,
    released: set[str] | None,
    check_subtick: bool,
    written: Written | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Compare the running shaper with the stored settings after an apply.

    ``applied`` is true only when everything in *written* was read back and
    matched. A field the kernel shows nothing for is named in ``not_checked``.

    *released* are pipes that must be off CAKE unless an enabled entry names them.
    None is for a write that is not about CAKE: then it is every pipe, and an entry
    on a disabled pipe is not expected to run.
    """
    state = None
    try:
        state = await read_state(client)
        return _compare_runtime(
            state,
            await read_status(client),
            released=released,
            check_subtick=check_subtick,
            written=written or Written(),
        )
    except Exception as exc:  # noqa: BLE001
        # The write is done, so a damaged answer must not hide it either. Only
        # settings that are missing mean that there is no plugin.
        logger.warning("CAKE apply could not be verified: %s", exc)
        return {
            "applied": False,
            "verification": "unverified",
            "availability": unavailable(exc)[0] if state is None else CAKE_UNREADABLE,
            "reason": f"the running state could not be read: {exc}",
        }, ["Check it with action='cake_status'; the change may be live."]


def _compare_runtime(
    state: CakeState,
    status: dict[str, Any],
    *,
    released: set[str] | None,
    check_subtick: bool,
    written: Written,
) -> tuple[dict[str, Any], list[str]]:
    """The comparison of :func:`verify_runtime`, on what was read."""
    problems = _stored_problems(state, written)
    off: set[str] = set()
    if released is None:
        released = set(state.pipes)
        off = {uuid for uuid, pipe in state.pipes.items() if not pipe.enabled}
        off -= {state.entries.get(u, {}).get("pipe", "") for u in written.entries}
    problems += runtime_problems(state, status, released, off)
    if check_subtick:
        problems += subtick_problems(state, status)
    not_checked, reasons = _not_checked(state, status, written)
    warnings = [str(w) for w in status.get("warnings") or []]
    verification = "confirmed"
    if problems:
        verification = "mismatch"
    elif not_checked:
        verification = "partial"
    fields: dict[str, Any] = {
        "applied": verification == "confirmed",
        "verification": verification,
        "not_checked": not_checked,
        "plugin_warnings": warnings,
    }
    if problems:
        fields["problems"] = problems
        fields["reason"] = "; ".join(p["problem"] for p in problems)
    elif not_checked:
        fields["reason"] = (
            f"{', '.join(not_checked)} stored, but not in the running shaper to "
            f"compare: {'; '.join(reasons)}"
        )
    return fields, warnings
