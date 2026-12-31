"""Shared types, constants, and helpers for the traffic shaper feature.

All buckets (normalize, serialize, audit, MCP tools) import from here.
No I/O; no OPNsense API calls.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from opnsense_mcp.utils.shaper_snapshot_store import snapshot_notes

# ---------------------------------------------------------------------------
# Status constants
# ---------------------------------------------------------------------------

TOOL_STATUS_SUCCESS = "success"
TOOL_STATUS_ERROR = "error"
TOOL_STATUS_WARNING = "warning"
TOOL_STATUS_CRITICAL = "critical"
# Every other group signals a needed confirmation in `status`. The shaper
# delete tools signalled it as an error carrying `structured.error =
# "confirmation_required"`, so one surface had two ways to say the same thing.
TOOL_STATUS_CONFIRMATION_REQUIRED = "confirmation_required"

# What an audit or an interpretation can conclude: a severity. These stay four,
# because no audit result is ever "confirmation_required".
_SEVERITY_STATUSES: frozenset[str] = frozenset(
    {
        TOOL_STATUS_SUCCESS,
        TOOL_STATUS_ERROR,
        TOOL_STATUS_WARNING,
        TOOL_STATUS_CRITICAL,
    }
)

# What a tool response may set. Wider than the severities, because a response
# also has to be able to say "I need a confirmation token first".
_VALID_STATUSES: frozenset[str] = _SEVERITY_STATUSES | {
    TOOL_STATUS_CONFIRMATION_REQUIRED
}

AUDIT_FINDING_SEVERITIES: frozenset[str] = frozenset({"error", "warning", "info"})

AUDIT_RESULT_STATUSES: frozenset[str] = _SEVERITY_STATUSES

INTERPRETATION_VERDICTS: frozenset[str] = _SEVERITY_STATUSES

# ---------------------------------------------------------------------------
# Scheduler constants
# ---------------------------------------------------------------------------

# The model's option list. Blank is Weighted Fair Queueing and ``rr`` is Deficit
# Round Robin. CoDel and PIE are the codel_enable/pie_enable flags on a pipe or
# queue, not schedulers.
PIPE_SCHEDULERS: frozenset[str] = frozenset(
    {"fifo", "rr", "qfq", "fq_codel", "fq_pie", ""}
)

# ---------------------------------------------------------------------------
# Interface constants
# ---------------------------------------------------------------------------

DEFAULT_WAN_INTERFACES: frozenset[str] = frozenset({"wan"})

# ---------------------------------------------------------------------------
# Audit code constants
# ---------------------------------------------------------------------------

AUDIT_CODES: dict[str, str] = {
    "PIPES_MISSING": "Download or upload pipe missing or disabled",
    "SCHEDULER_NOT_FQCODEL": "WAN pipe scheduler is not FQ-CoDel",
    "PIPE_NOT_IN_RUNTIME": "Enabled pipe is configured but absent from runtime statistics",
    "STATISTICS_UNAVAILABLE": "Runtime statistics unreadable; config-vs-kernel checks skipped",
    "IPV6_MISSING": "IPv4 is shaped but IPv6 is not, for WAN in/out",
    "BW_ISP_RATE": "Pipe bandwidth exceeds 85–95% of reference ISP rate",
    "BW_EXCEEDS_LINE_RATE": "Pipe bandwidth exceeds WAN interface physical line rate",
    "ECN_DISABLED": "ECN not enabled on FQ-CoDel pipe",
    "LAN_SHAPING": "Shaper rule targets a LAN interface (discouraged)",
    "QUEUE_WRONG_PIPE": "Queue linked to unexpected or missing pipe",
    "RULE_TARGETS_PIPE": "Rule targets a pipe directly instead of a queue",
    "GLOBAL_DISABLED": "Global traffic shaper is disabled",
    "CAKE_UNCHECKED": "CAKE could not be checked",
    "CAKE_NOT_LIVE": "The running shaper does not match an enabled CAKE entry",
    "CAKE_PIPE_MASKED": "CAKE entry on a pipe with a mask",
    "CAKE_PIPE_DISABLED": "CAKE entry on a disabled pipe",
    "CAKE_RULE_BYPASS": "Rule sends traffic past CAKE",
    "RULE_PKTS_ZERO": "Rule has zero packets while WAN traffic is expected",
}

# ---------------------------------------------------------------------------
# Flat agent-view TypedDicts
# ---------------------------------------------------------------------------

# TypedDicts are intentionally not imported via typing_extensions — Python
# 3.12 stdlib typing is sufficient.

from typing import TypedDict  # noqa: E402


class FlatShaperPipe(TypedDict, total=False):
    """Flat representation of one OPNsense traffic shaper pipe."""

    uuid: str
    number: str  # ipfw pipe number, assigned by OPNsense
    queue_size: int | None  # slots, 2-100; None is the dummynet default
    description: str
    enabled: bool
    bandwidth: int
    bandwidth_metric: str  # bit|Kbit|Mbit|Gbit
    scheduler: str  # fq_codel|fifo|fq_pie|qfq|rr|""
    mask: str
    buckets: int | None
    codel_enable: bool
    codel_target_ms: int | None
    codel_interval_ms: int | None
    codel_ecn_enable: bool
    fqcodel_quantum: int | None
    fqcodel_limit: int | None
    fqcodel_flows: int | None
    pie_enable: bool
    delay_ms: int | None


class FlatShaperQueue(TypedDict, total=False):
    """Flat representation of one OPNsense traffic shaper queue."""

    uuid: str
    description: str
    enabled: bool
    pipe_uuid: str
    weight: int
    mask: str
    buckets: int | None
    codel_enable: bool
    codel_target_ms: int | None
    codel_interval_ms: int | None
    codel_ecn_enable: bool
    pie_enable: bool


class FlatShaperRule(TypedDict, total=False):
    """Flat representation of one OPNsense traffic shaper rule."""

    uuid: str
    description: str
    enabled: bool
    interface: str
    interface2: str | None
    direction: str  # in|out|"" (both)
    proto: str  # ip|ip6|tcp|udp|…
    iplen: int | None
    source: str
    source_not: bool
    source_port: str | None
    destination: str
    destination_not: bool
    destination_port: str | None
    dscp: str | None
    target_uuid: str
    sequence: int


# ---------------------------------------------------------------------------
# Tool response contract
# ---------------------------------------------------------------------------


class ShaperToolResponse(TypedDict, total=False):
    """Standard envelope returned by every shaper MCP tool."""

    status: str
    structured: dict[str, Any]
    summary: str
    hints: list[str]
    snapshot_id: str
    snapshot_persisted: bool
    baseline_id: str
    confirm_token: str


def make_tool_response(
    *,
    status: str,
    structured: dict[str, Any],
    summary: str,
    hints: list[str] | None = None,
    snapshot_id: str | None = None,
    baseline_id: str | None = None,
) -> ShaperToolResponse:
    """Build a validated :class:`ShaperToolResponse` dict.

    Raises :exc:`ValueError` when *status* is not one of the allowed values.
    """
    if status not in _VALID_STATUSES:
        msg = f"Invalid status {status!r}; must be one of {sorted(_VALID_STATUSES)}"
        raise ValueError(msg)

    resp: ShaperToolResponse = {
        "status": status,
        "structured": structured,
        "summary": summary,
        "hints": hints if hints is not None else [],
    }
    if snapshot_id is not None:
        resp["snapshot_id"] = snapshot_id
        # Here rather than in each tool, so no answer hands out an id without
        # saying that it will not survive a restart.
        persisted, notes = snapshot_notes(snapshot_id)
        if persisted is not None:
            resp["snapshot_persisted"] = persisted
            resp["hints"] = [*resp["hints"], *notes]
    if baseline_id is not None:
        resp["baseline_id"] = baseline_id
    # Every other tool of this server returns its token at the top level, and
    # callers look for it there. It also stays in `structured`.
    if token := structured.get("confirm_token"):
        resp["confirm_token"] = token
    return resp


# ---------------------------------------------------------------------------
# Audit types
# ---------------------------------------------------------------------------


@dataclass
class AuditFinding:
    """A single finding from an audit check."""

    severity: str  # error|warning|info
    code: str
    message: str


@dataclass
class AuditResult:
    """Aggregated result of running the full audit checklist."""

    findings: list[AuditFinding]
    score: int
    status: str  # success|warning|error|critical
    summary_lines: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Interpretation types
# ---------------------------------------------------------------------------


@dataclass
class InterpretationResult:
    """Structured output from parsing shaper statistics."""

    verdict: str  # success|warning|error|critical
    hints: list[str]
    rule_stats: dict[str, Any] | None  # None when the rules could not be read
    baseline_delta: dict[str, Any] | None = None
    not_checked: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------


def is_valid_scheduler(name: str) -> bool:
    """Return True if *name* is a recognised pipe scheduler key (including ``""``)."""
    return name in PIPE_SCHEDULERS


def is_valid_audit_severity(severity: str) -> bool:
    """Return True if *severity* is a recognised audit finding level."""
    return severity in AUDIT_FINDING_SEVERITIES


def is_valid_audit_status(status: str) -> bool:
    """Return True if *status* is a recognised aggregated audit result status."""
    return status in AUDIT_RESULT_STATUSES


def is_valid_interpretation_verdict(verdict: str) -> bool:
    """Return True if *verdict* is a recognised statistics interpretation verdict."""
    return verdict in INTERPRETATION_VERDICTS
