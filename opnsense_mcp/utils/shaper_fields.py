"""The writable fields of a shaper pipe, queue and rule, and their checks.

Ranges, option lists and which fields are required come from OPNsense's
``TrafficShaper.xml`` (26.7.11); ``tests/test_shaper_all_fields.py`` compares
the tables below with it. Names are the ones reads report, and
``shaper_serialize`` maps them to the model's own.

An update posts only what the caller changes, and OPNsense keeps the stored
value of a field that is not posted. Emptying a field therefore needs an
explicit blank, which is what ``clear`` sends.

No I/O; no OPNsense API calls.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any

from opnsense_mcp.utils.shaper_types import (
    PIPE_SCHEDULERS,
    TOOL_STATUS_ERROR,
    make_tool_response,
)

if TYPE_CHECKING:
    from collections.abc import Mapping


@dataclass(frozen=True)
class ShaperField:
    """What one field accepts.

    ``kind`` is ``integer``, ``boolean``, ``option`` (one of ``options``),
    ``options`` (comma-joined), ``networks`` (comma-joined, judged by
    OPNsense), ``port`` or ``text``.
    """

    kind: str
    description: str
    required: bool = False  # the model refuses a blank
    minimum: int | None = None
    maximum: int | None = None
    options: tuple[str, ...] = ()
    default: Any = None  # used on create when the caller omits the field
    assigned: bool = False  # the tool picks a value on create when omitted
    blank: str | None = None  # how reads report the field when it is empty

    @property
    def valid(self) -> str:
        """The accepted values, for a refusal and for the schema text."""
        if self.kind == "integer":
            if self.maximum is None:
                return f"{self.minimum} or more"
            return f"{self.minimum}-{self.maximum}"
        if self.options:
            names = ", ".join(self.options)
            return names if self.required else f"{names} or blank"
        if self.kind == "boolean":
            return "true or false"
        if self.kind == "port":
            return "any, 1-65535, a range such as 1024-65535, or a service name"
        return "a value that is not blank" if self.required else "text"


class FieldRefusedError(ValueError):
    """The caller gave a field a value OPNsense would refuse."""

    def __init__(self, field: str, value: Any, message: str) -> None:
        """Keep the field and value for the structured answer."""
        super().__init__(message)
        self.field = field
        self.value = value


def _integer(lowest: int, highest: int | None, text: str, **extra: Any) -> ShaperField:
    """An integer field with the model's range."""
    return ShaperField("integer", text, minimum=lowest, maximum=highest, **extra)


def _flag(text: str, *, default: bool = False) -> ShaperField:
    """A boolean field; the model requires every one of them."""
    return ShaperField("boolean", text, required=True, default=default)


_MASK = ShaperField(
    "option",
    "Give each source or destination address its own flow",
    required=True,
    options=("none", "src-ip", "dst-ip", "src-ip6", "dst-ip6"),
    default="none",
)
_BUCKETS = _integer(1, 65535, "Hash table size for masked flows")
_ENABLED = _flag("Whether the record is active", default=True)

# The active queue management fields a pipe and a queue share.
_AQM: dict[str, ShaperField] = {
    "codel_enable": _flag("CoDel; cannot be combined with pie_enable"),
    "codel_target_ms": _integer(1, 10000, "CoDel target delay in ms"),
    "codel_interval_ms": _integer(1, 10000, "CoDel interval in ms"),
    "codel_ecn_enable": _flag("Mark packets with ECN instead of dropping them"),
    "pie_enable": _flag("PIE; cannot be combined with codel_enable"),
}

PIPE_FIELDS: dict[str, ShaperField] = {
    "description": ShaperField("text", "Name of the pipe", required=True),
    "enabled": _ENABLED,
    "bandwidth": _integer(1, None, "Rate, in bandwidth_metric units", required=True),
    "bandwidth_metric": ShaperField(
        "option",
        "Unit of bandwidth, per second",
        required=True,
        options=("bit", "Kbit", "Mbit", "Gbit"),
        default="Mbit",
    ),
    "queue_size": _integer(2, 100, "Queue length in slots"),
    "mask": _MASK,
    "buckets": _BUCKETS,
    "scheduler": ShaperField(
        "option",
        "Blank is Weighted Fair Queueing; rr is Deficit Round Robin",
        options=tuple(sorted(PIPE_SCHEDULERS - {""})),
        default="fq_codel",
        blank="",
    ),
    **_AQM,
    "codel_ecn_enable": replace(_AQM["codel_ecn_enable"], default=True),
    "fqcodel_quantum": _integer(1, 65535, "FQ-CoDel quantum in bytes"),
    "fqcodel_limit": _integer(1, 65535, "FQ-CoDel queue limit in packets"),
    "fqcodel_flows": _integer(1, 65535, "FQ-CoDel number of flow queues"),
    "delay_ms": _integer(1, 3000, "Added propagation delay in ms"),
}

QUEUE_FIELDS: dict[str, ShaperField] = {
    "description": ShaperField("text", "Name of the queue", required=True),
    "enabled": _ENABLED,
    "pipe_uuid": ShaperField("text", "Pipe the queue feeds", required=True),
    "weight": _integer(
        1, 100, "Share of the pipe against its other queues", required=True, default=100
    ),
    "mask": _MASK,
    "buckets": _BUCKETS,
    **_AQM,
}

_NETWORKS = "any, or comma-separated addresses and networks"

RULE_FIELDS: dict[str, ShaperField] = {
    "description": ShaperField("text", "Name of the rule", default="", blank=""),
    "enabled": _ENABLED,
    "sequence": _integer(
        1,
        1000000,
        "Rule order; auto-assigned when omitted on create",
        required=True,
        assigned=True,
    ),
    "interface": ShaperField("text", "Interface name, e.g. wan", required=True),
    "interface2": ShaperField("text", "Second interface the packet must pass"),
    "proto": ShaperField(
        "option",
        "Protocol; tcp_ack is ACK packets only, tcp_ack_not all others",
        required=True,
        options=(
            "ip",
            "ip4",
            "ip6",
            "udp",
            "tcp",
            "tcp_ack",
            "tcp_ack_not",
            "icmp",
            "ipv6-icmp",
            "igmp",
            "esp",
            "ah",
            "gre",
        ),
        default="ip",
    ),
    "iplen": _integer(2, 65535, "Largest packet length to match, in bytes"),
    "source": ShaperField("networks", _NETWORKS, required=True, default="any"),
    "source_not": _flag("Match every source except the given one"),
    "source_port": ShaperField("port", "Source port", required=True, default="any"),
    "destination": ShaperField("networks", _NETWORKS, required=True, default="any"),
    "destination_not": _flag("Match every destination except the given one"),
    "destination_port": ShaperField(
        "port", "Destination port", required=True, default="any"
    ),
    "dscp": ShaperField(
        "options",
        "Comma-separated DSCP classes to match",
        options=(
            *("be", "ef"),
            *(f"af{high}{low}" for high in range(1, 5) for low in range(1, 4)),
            *(f"cs{number}" for number in range(1, 8)),
        ),
    ),
    "direction": ShaperField(
        "option",
        "Blank matches both directions",
        options=("in", "out"),
        default="in",
        blank="",
    ),
    "target_uuid": ShaperField(
        "text", "Pipe or queue the rule sends to", required=True
    ),
}


def clearable_fields(fields: Mapping[str, ShaperField]) -> list[str]:
    """The fields that can be emptied: those the model does not require."""
    return [name for name, spec in fields.items() if not spec.required]


def _property(spec: ShaperField) -> dict[str, Any]:
    """The JSON schema property for one field."""
    kinds = {"integer": "integer", "boolean": "boolean"}
    prop: dict[str, Any] = {"type": kinds.get(spec.kind, "string")}
    if spec.kind == "option":
        prop["enum"] = [*([] if spec.required else [""]), *spec.options]
    if spec.kind in {"integer", "port", "options"}:
        prop["description"] = f"{spec.description} ({spec.valid})"
    else:
        prop["description"] = spec.description
    return prop


def create_properties(fields: Mapping[str, ShaperField]) -> dict[str, Any]:
    """Schema properties for a create action, each stating its default."""
    return {
        name: _property(spec)
        | ({} if spec.default is None else {"default": spec.default})
        for name, spec in fields.items()
    }


def update_properties(fields: Mapping[str, ShaperField]) -> dict[str, Any]:
    """Schema properties for an update action, with ``clear``.

    ``clear`` has no enum: the group advertises one description for pipes,
    queues and rules, whose lists differ. A refusal names the valid ones.
    """
    return {name: _property(spec) for name, spec in fields.items()} | {
        "clear": {
            "type": "array",
            "items": {"type": "string"},
            "description": (
                "Names of optional fields to reset to their default (blank)"
            ),
        }
    }


def _parse_integer(value: Any) -> int | None:
    """Read a whole number, or ``None``. A boolean's text is not one."""
    if isinstance(value, float) and value.is_integer():
        return int(value)
    text = str(value).strip()
    return int(text) if re.fullmatch(r"-?[0-9]{1,18}", text) else None


def _parse_text(spec: ShaperField, value: Any) -> str | None:
    """Read a string field, or ``None`` when it is not acceptable."""
    if isinstance(value, bool) or not isinstance(value, str | int):
        return None
    text = str(value)
    if spec.kind == "text":
        return text
    if spec.kind == "option":
        return text if not text or text in spec.options else None
    if spec.kind == "port":
        text = text.strip()
        ports = re.fullmatch(r"(-?[0-9]+)(?:-([0-9]+))?", text)
        if ports is None:
            return text
        first, last = ports[1], ports[2] or ports[1]
        # int() raises on thousands of digits, so length is checked first.
        if max(len(first), len(last)) > 5:
            return None
        return text if 1 <= int(first) <= int(last) <= 65535 else None
    parts = [part.strip() for part in text.split(",") if part.strip()]
    if spec.kind == "options":
        if not set(parts) <= set(spec.options):
            return None
        # The order the model reports them in, so the same set reads as equal.
        parts = [option for option in spec.options if option in parts]
    return ",".join(parts)


def _parse(name: str, spec: ShaperField, value: Any) -> Any:
    """Return *value* in the form reads use, or raise ``FieldRefusedError``."""
    parsed: Any
    if spec.kind == "integer":
        parsed = _parse_integer(value)
        if parsed is not None and (
            parsed < (spec.minimum or 0)
            or (spec.maximum is not None and parsed > spec.maximum)
        ):
            parsed = None
    elif spec.kind == "boolean":
        parsed = {"1": True, "true": True, "0": False, "false": False}.get(
            str(value).strip().lower()
        )
    else:
        parsed = _parse_text(spec, value)
        if parsed is not None and not parsed.strip():
            if not spec.required:
                return spec.blank
            parsed = None
    if parsed is None:
        raise FieldRefusedError(
            name, value, f"invalid {name} {value!r}; valid: {spec.valid}"
        )
    return parsed


def _parse_given(
    fields: Mapping[str, ShaperField], params: Mapping[str, Any]
) -> dict[str, Any]:
    """Check every field the caller gave. ``None`` counts as omitted."""
    return {
        name: _parse(name, spec, params[name])
        for name, spec in fields.items()
        if params.get(name) is not None
    }


def parse_create(
    fields: Mapping[str, ShaperField], params: Mapping[str, Any]
) -> dict[str, Any]:
    """Build a whole flat record from *params* and the defaults."""
    given = _parse_given(fields, params)
    for name, spec in fields.items():
        if name in given:
            continue
        if spec.required and spec.default is None and not spec.assigned:
            raise FieldRefusedError(name, None, f"{name} required")
        given[name] = spec.default
    refuse_codel_with_pie(given)
    return given


def parse_update(
    fields: Mapping[str, ShaperField], params: Mapping[str, Any]
) -> dict[str, Any]:
    """Return only the changes: the given fields plus the cleared ones."""
    changes = _parse_given(fields, params)
    clear = params.get("clear")
    if clear is None:
        return changes
    clearable = clearable_fields(fields)
    if not isinstance(clear, list | tuple):
        raise FieldRefusedError(
            "clear", clear, f"clear must be a list of field names, not {clear!r}"
        )
    for name in clear:
        if name not in clearable:
            spec = fields.get(name) if isinstance(name, str) else None
            why = "is required, so set a value instead" if spec else "is not a field"
            raise FieldRefusedError(
                "clear",
                clear,
                f"cannot clear {name!r}: it {why}; clearable: {', '.join(clearable)}",
            )
        if params.get(name) is not None:
            raise FieldRefusedError("clear", clear, f"{name} is both set and cleared")
        changes[name] = fields[name].blank
    return changes


def refuse_codel_with_pie(flat: Mapping[str, Any]) -> None:
    """Refuse a record with both on, as the model does.

    Call it with the merged record: turning PIE on is only wrong when the
    stored record already has CoDel on and the update leaves it on.
    """
    if flat.get("codel_enable") and flat.get("pie_enable"):
        raise FieldRefusedError(
            "pie_enable",
            True,
            "codel_enable and pie_enable cannot both be true; set one to false",
        )


def refused_field_response(exc: FieldRefusedError) -> dict[str, Any]:
    """The error envelope for a refused field. Nothing was written."""
    return make_tool_response(
        status=TOOL_STATUS_ERROR,
        structured={
            "error": str(exc),
            "field": exc.field,
            exc.field: exc.value,
            "applied": False,
        },
        summary=f"**Error:** {exc}.",
    )
