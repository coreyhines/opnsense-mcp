"""Statistics interpretation for the traffic shaper feature (bucket 2a).

Pure functions — no I/O, no OPNsense API calls.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from opnsense_mcp.utils.shaper_types import (
    TOOL_STATUS_SUCCESS,
    TOOL_STATUS_WARNING,
    InterpretationResult,
)

if TYPE_CHECKING:
    from collections.abc import Collection

_HIGH_LOAD_PKTS = 100_000
_QUEUE_FLOWS_WARN = 10
_BW_MISMATCH_RATIO = 0.05

# ---------------------------------------------------------------------------
# Module-level baseline store (session-scoped; not thread-safe by design)
# ---------------------------------------------------------------------------

_BASELINE_STORE: dict[str, Any] = {}


def store_baseline(baseline_id: str, statistics: dict[str, Any]) -> None:
    """Persist a statistics snapshot under *baseline_id* for later delta compare."""
    _BASELINE_STORE[baseline_id] = statistics


def get_baseline(baseline_id: str) -> dict[str, Any] | None:
    """Return the stored statistics for *baseline_id*, or None if not found."""
    return _BASELINE_STORE.get(baseline_id)


def clear_baselines() -> None:
    """Remove all stored baselines (use in test teardown)."""
    _BASELINE_STORE.clear()


# ---------------------------------------------------------------------------
# Which scheduler runs
# ---------------------------------------------------------------------------


def label_schedulers(
    statistics: dict[str, Any], cake_pipes: Collection[str]
) -> dict[str, Any]:
    """Return *statistics* without passing the template scheduler off as running.

    ``dummynet_stats.py`` reads a pipe's ``scheduler`` block from ``dnctl pipe
    show``, which prints the pipe's own template flowset and the FIFO behind
    it. The configured scheduler is in ``dnctl sched show``; the script reads
    that as well, but ``statisticsAction`` drops it. So the block says FIFO on
    an FQ-CoDel pipe too. It is renamed to ``template_scheduler``, and
    ``running_scheduler`` is ``CAKE`` for the pipe numbers in *cake_pipes*, or
    None for "the API does not say".
    """
    items = statistics.get("items") if isinstance(statistics, dict) else None
    if not isinstance(items, list):
        return statistics
    labelled = []
    for item in items:
        if isinstance(item, dict) and item.get("type") == "pipe":
            item = dict(item)
            if "scheduler" in item:
                item["template_scheduler"] = item.pop("scheduler")
            number = _pipe_number(item)
            item["running_scheduler"] = "CAKE" if number in cake_pipes else None
        labelled.append(item)
    return {**statistics, "items": labelled}


def _pipe_number(pipe_item: dict[str, Any]) -> str:
    """Return the ipfw pipe number from a statistics pipe item."""
    for key in ("pipe", "id", "number"):
        number = _number(pipe_item.get(key))
        if number:
            return number
    return ""


def _number(value: Any) -> str:
    """A dummynet number as text. dnctl pads a pipe's to five digits, not others."""
    return str(value or "").strip().lstrip("0")


# ---------------------------------------------------------------------------
# Statistics parsing helpers
# ---------------------------------------------------------------------------


def _of_type(items: list[Any], kind: str) -> list[dict[str, Any]]:
    return [i for i in items if isinstance(i, dict) and i.get("type") == kind]


def _metric_to_mbit(value: float, metric: str) -> float:
    """Convert a bandwidth scalar to Mbit/s using OPNsense metric suffix."""
    key = metric.lower().replace("/s", "").strip()
    if key.startswith("g"):
        return value * 1000.0
    if key.startswith("k"):
        return value / 1000.0
    return value


def _parse_bandwidth_mbit(value: Any) -> float | None:
    """Parse runtime statistics ``bw`` values (int or human-readable string)."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if not text:
        return None
    match = re.match(r"^(\d+(?:\.\d+)?)\s*(Kbit|Mbit|Gbit)", text, flags=re.IGNORECASE)
    if match:
        amount = float(match.group(1))
        return _metric_to_mbit(amount, match.group(2))
    try:
        return float(text)
    except ValueError:
        return None


def _config_bandwidth_mbit(pipe: dict[str, Any]) -> float | None:
    """Return configured pipe bandwidth in Mbit/s."""
    bandwidth = pipe.get("bandwidth")
    if bandwidth is None:
        return None
    metric = str(pipe.get("bandwidth_metric") or "Mbit")
    return _metric_to_mbit(float(bandwidth), metric)


# Schedulers that keep a dummynet queue per flow of a flowset (DN_MULTIQUEUE in
# the kernel). Only on these do a queue's flow list and queue_params describe its
# traffic; the others hold the packets themselves. OPNsense writes "wf2q+" when
# no scheduler is chosen.
_MULTIQUEUE_SCHEDULERS = frozenset({"wf2q+", "rr", "qfq"})
_CAKE = "cake"

_DROPS_NOT_CHECKED = (
    "Drops: OPNsense leaves out dnctl's drop column. drop_pkt and drop_bytes of "
    "a flow are the packets and bytes waiting at that moment."
)


def _ecn_from_params(params: Any) -> bool | None:
    """ECN as dnctl prints it in a flowset's ``queue_params``; None if unreadable."""
    words = str(params or "").split()
    if "ECN" in words:
        return True
    if "NoECN" in words or words == ["droptail"]:
        return False
    return None


def _read_rules(
    items: list[Any],
) -> tuple[dict[str, dict[str, Any]] | None, list[str]]:
    """Rule counters by uuid, and what about the answer could not be read.

    ``statisticsAction`` lists the ipfw rules inside the queue they feed, or in
    a pipe's template queue when they feed the pipe itself. A rule with a second
    interface and no direction is two ipfw rules with one uuid, so counters are
    added up. The result is None when no queue carried a rule list at all.
    """
    problems: list[str] = []
    stats: dict[str, dict[str, Any]] = {}
    partial: set[str] = set()
    listed = False
    without_uuid = 0
    for item in _of_type(items, "queue"):
        rules = item.get("rules")
        if not isinstance(rules, list):
            problems.append(f"queue item {item.get('id')} has no rule list")
            continue
        listed = True
        for rule in rules:
            if not isinstance(rule, dict) or not all(
                isinstance(rule.get(key), int) for key in ("pkts", "bytes")
            ):
                problems.append(f"a rule of queue item {item.get('id')} has no counts")
                if isinstance(rule, dict):
                    partial.add(str(rule.get("rule_uuid")))
                continue
            uuid = rule.get("rule_uuid")
            if not uuid or not isinstance(uuid, str):
                without_uuid += 1
                continue
            entry = stats.setdefault(
                uuid,
                {
                    "pkts": 0,
                    "bytes": 0,
                    "description": rule.get("description") or "",
                    "accessed": "",
                },
            )
            entry["pkts"] += rule["pkts"]
            entry["bytes"] += rule["bytes"]
            entry["accessed"] = max(entry["accessed"], str(rule.get("accessed") or ""))
    # Half of a rule's counters would pass for all of them.
    for uuid in partial & stats.keys():
        del stats[uuid]
    if without_uuid:
        problems.append(f"{without_uuid} ipfw rule(s) name no OPNsense rule")
    if items and not listed and not problems:
        problems.append("no queue items, which is where OPNsense lists the rules")
    return (stats if listed or not items else None), problems


def _counters_reset(
    rule_stats: dict[str, Any],
    prior_stats: dict[str, Any],
    *,
    complete: bool,
    prior_complete: bool,
) -> bool:
    """Whether ipfw was reloaded since the baseline, as far as this shows.

    An apply flushes ipfw, so the counters of all rules restart together: one
    that went back speaks for all. So does a rule that came or went, as only a
    reload does that, but not if the answer that lacks it was not *complete* and may
    hold it unread. Once every counter is past its baseline again,
    a restart no longer shows.
    """
    added = rule_stats.keys() - prior_stats.keys()
    removed = prior_stats.keys() - rule_stats.keys()
    if (added and prior_complete) or (removed and complete):
        return True
    return any(
        rule_stats[uuid][key] < prior_stats[uuid][key]
        for uuid in rule_stats.keys() & prior_stats.keys()
        for key in ("pkts", "bytes")
    )


def _compute_baseline_delta(
    rule_stats: dict[str, Any], prior_stats: dict[str, Any], *, reset: bool
) -> dict[str, Any]:
    """Counter growth per rule in both answers; no numbers after a *reset*."""
    if reset:
        unknown = {"pkts_delta": None, "bytes_delta": None, "counters_reset": True}
        return {uuid: dict(unknown) for uuid in rule_stats if uuid in prior_stats}
    return {
        uuid: {
            "pkts_delta": current["pkts"] - prior_stats[uuid]["pkts"],
            "bytes_delta": current["bytes"] - prior_stats[uuid]["bytes"],
        }
        for uuid, current in rule_stats.items()
        if uuid in prior_stats
    }


# ---------------------------------------------------------------------------
# Main interpretation function
# ---------------------------------------------------------------------------


def interpret_statistics(
    statistics: dict[str, Any],
    *,
    pipes: list[dict[str, Any]] | None = None,
    queues: list[dict[str, Any]] | None = None,
    cake_pipes: Collection[str] | None = (),
    baseline_id: str | None = None,
) -> InterpretationResult:
    """Parse *statistics* from OPNsense service/statistics and return structured hints.

    The shape follows ``statisticsAction`` and ``dummynet_stats.py`` of OPNsense
    26.7.11. An answer that differs gives a ``STATISTICS_SHAPE`` hint and a
    warning, and a check without its data is named in ``not_checked``.

    Args:
        statistics: Raw API response ``{"status": "ok", "items": [...]}``.
        pipes: Flat config pipes, for the scheduler, ECN and bandwidth checks.
        queues: Flat config queues, for the ECN check.
        cake_pipes: Numbers of the pipes that run CAKE; None when unknown.
        baseline_id: If provided, look up a prior baseline snapshot and compute
                     per-rule pkts/bytes deltas.

    Returns:
        :class:`~opnsense_mcp.utils.shaper_types.InterpretationResult` with
        verdict, hints, rule_stats, not_checked and optional baseline_delta.
    """
    items: list[Any] = statistics.get("items") or []
    runtime_pipes = _of_type(items, "pipe")
    runtime_queues = _of_type(items, "queue")
    rule_stats, problems = _read_rules(items)

    hints: list[str] = []
    warnings: list[str] = []
    not_checked: list[str] = [_DROPS_NOT_CHECKED] if items else []
    config_by_uuid = {p["uuid"]: p for p in pipes or [] if p.get("uuid")}
    queue_config = {q["uuid"]: q for q in queues or [] if q.get("uuid")}
    pipe_by_number = {_pipe_number(rp): rp for rp in runtime_pipes}

    def scheduler_of(number: str) -> str | None:
        """What handles the pipe's queues; None when that cannot be told."""
        if cake_pipes is None:
            return None
        if number in cake_pipes:
            return _CAKE
        uuid = str(pipe_by_number.get(number, {}).get("uuid") or "")
        config = config_by_uuid.get(uuid)
        if config is None:
            return None
        return str(config.get("scheduler") or "wf2q+").lower()

    if not items:
        text = "[NO_PIPES_RUNNING] The running shaper holds no pipe, so no counters."
        enabled = any(p.get("enabled") for p in pipes or [])
        (warnings if enabled else hints).append(text)

    elif rule_stats == {} and not problems:
        warnings.append(
            "[NO_RULES_RUNNING] No ipfw rule feeds a pipe or queue, so nothing is "
            "shaped."
        )

    # --- Droptail under load, and active flows, per queue ---
    for queue in runtime_queues:
        template = bool(queue.get("template"))
        number = _number(queue.get("pipe" if template else "sched_nr"))
        if template:
            # Rules that feed a pipe directly use its template flowset and the
            # FIFO behind it, whatever scheduler the pipe has.
            owner = pipe_by_number.get(number, {})
            desc = f"{owner.get('description') or number} (rules straight to the pipe)"
            scheduler: str | None = "fifo"
            readable = True
        else:
            desc = queue.get("description") or queue.get("uuid") or queue.get("id")
            scheduler = scheduler_of(number)
            readable = scheduler in _MULTIQUEUE_SCHEDULERS

        rules = queue.get("rules")
        pkts = sum(
            r["pkts"]
            for r in (rules if isinstance(rules, list) else [])
            if isinstance(r, dict) and isinstance(r.get("pkts"), int)
        )
        params = str(queue.get("queue_params") or "")
        if pkts >= _HIGH_LOAD_PKTS:
            # A "fifo" pipe queues in an internal flowset that is not shown.
            if (readable and not params) or (
                not readable and scheduler in {None, "fifo"}
            ):
                not_checked.append(f"Droptail under load: {desc}.")
            elif readable and params == "droptail":
                warnings.append(
                    f"[PIPE_DROPTAIL_LOAD] {desc}: droptail queue with "
                    f"{pkts:,} rule pkts since the last apply — run a bufferbloat test or "
                    "reduce the bandwidth target."
                )

        flows = queue.get("flows")
        if not isinstance(flows, list):
            problems.append(f"queue item {queue.get('id')} has no flow list")
        elif len(flows) >= _QUEUE_FLOWS_WARN:
            warnings.append(
                f"[QUEUE_FLOWS_ACTIVE] {desc}: {len(flows)} flow queue(s) share "
                "this queue's bandwidth, idle ones the kernel still holds included."
            )
        elif not flows and pkts and (template or not readable):
            # The kernel lists no flows of a queue under these schedulers, and
            # OPNsense's parser reads the flows of the first pipe only.
            not_checked.append(f"Active flows: OPNsense lists none for {desc}.")

    # --- ECN runtime vs config ---
    def check_ecn(desc: str, params: Any) -> None:
        ecn = _ecn_from_params(params)
        if ecn is None:
            not_checked.append(f"ECN: {desc} shows no readable queue parameters.")
        elif not ecn:
            warnings.append(
                f"[ECN_RUNTIME_OFF] {desc}: ECN enabled in config but runtime "
                f"statistics show `{params}`."
            )

    for rp in runtime_pipes:
        config = config_by_uuid.get(str(rp.get("uuid") or ""))
        if config is None or not config.get("codel_ecn_enable"):
            continue
        scheduler = scheduler_of(_pipe_number(rp))
        desc = config.get("description") or rp["uuid"]
        if scheduler == _CAKE:
            continue
        if scheduler is None:
            not_checked.append(f"ECN: the scheduler of {desc} is unknown.")
        elif scheduler in {"fq_codel", "fq_pie"}:
            not_checked.append(f"ECN: OPNsense does not report it for {desc}.")
        elif config.get("codel_enable"):
            flowset = rp.get("flowset")
            check_ecn(
                desc, flowset.get("queue_params") if isinstance(flowset, dict) else ""
            )
    for queue in runtime_queues:
        config = queue_config.get(str(queue.get("uuid") or ""))
        if not (
            config and config.get("codel_enable") and config.get("codel_ecn_enable")
        ):
            continue
        desc = config.get("description") or queue["uuid"]
        if scheduler_of(_number(queue.get("sched_nr"))) in _MULTIQUEUE_SCHEDULERS:
            check_ecn(desc, queue.get("queue_params"))
        else:
            not_checked.append(
                f"ECN: {desc} has CoDel, but its pipe's scheduler is unknown or "
                "does not use a queue's CoDel."
            )

    # --- Config bandwidth vs statistics display ---
    for rp in runtime_pipes:
        config = config_by_uuid.get(str(rp.get("uuid") or ""))
        if config is None:
            continue
        config_mbit = _config_bandwidth_mbit(config)
        stats_mbit = _parse_bandwidth_mbit(rp.get("bw"))
        if config_mbit is None or stats_mbit is None or config_mbit <= 0:
            continue
        if abs(config_mbit - stats_mbit) / config_mbit <= _BW_MISMATCH_RATIO:
            continue
        warnings.append(
            f"[PIPE_BW_MISMATCH] {config.get('description') or rp['uuid']}: config "
            f"bandwidth {config_mbit:g} Mbit/s vs statistics {stats_mbit:g} Mbit/s — "
            "verify apply/reconfigure or pipe rewrite."
        )

    # --- Zero-pkts rules check ---
    for uuid, stats in (rule_stats or {}).items():
        if stats["pkts"] == 0:
            warnings.append(
                f"[RULE_PKTS_ZERO] '{stats['description'] or uuid}': zero pkts "
                "since the last apply — rule may not match traffic (check "
                "proto/direction/interface), or an earlier rule takes it."
            )

    # --- Baseline delta ---
    baseline_delta: dict[str, Any] | None = None
    if baseline_id is not None:
        prior = get_baseline(baseline_id)
        if prior is None:
            hints.append(
                f"[BASELINE_NOT_FOUND] No baseline {baseline_id}: baselines are "
                "lost when this server restarts."
            )
        else:
            prior_stats, prior_problems = _read_rules(prior.get("items") or [])
            complete = not problems
            problems += [f"in the baseline, {text}" for text in prior_problems]
            if rule_stats is not None and prior_stats is not None:
                reset = _counters_reset(
                    rule_stats,
                    prior_stats,
                    complete=complete,
                    prior_complete=not prior_problems,
                )
                baseline_delta = _compute_baseline_delta(
                    rule_stats, prior_stats, reset=reset
                )
                if reset:
                    hints.append(
                        "[COUNTERS_RESET] The rules were reloaded since the "
                        "baseline, so there are no differences. rule_stats counts "
                        "from the last reload."
                    )

    if problems:
        warnings.append(
            "[STATISTICS_SHAPE] Part of the answer could not be read, so counters "
            f"and findings are incomplete: {'; '.join(problems)}."
        )

    return InterpretationResult(
        verdict=TOOL_STATUS_WARNING if warnings else TOOL_STATUS_SUCCESS,
        hints=warnings + hints,
        rule_stats=rule_stats,
        baseline_delta=baseline_delta,
        not_checked=not_checked,
    )


# ---------------------------------------------------------------------------
# Summary formatter
# ---------------------------------------------------------------------------


def format_statistics_summary(interpretation: InterpretationResult) -> str:
    """Return a human-readable Markdown summary of *interpretation*.

    Intended for the ``summary`` field of a :class:`ShaperToolResponse`.
    """
    verdict = interpretation.verdict.upper()
    lines = [f"**Shaper Statistics** — verdict: {verdict}"]

    if interpretation.rule_stats is None:
        lines += ["", "Rule counters could not be read."]
    elif interpretation.rule_stats:
        lines += ["", "| Rule | Pkts | Bytes |", "|------|------|-------|"]
        lines += [
            f"| {r['description'] or uuid} | {r['pkts']:,} | {r['bytes']:,} |"
            for uuid, r in interpretation.rule_stats.items()
        ]

    for title, entries in (
        ("Findings", interpretation.hints),
        ("Not checked", interpretation.not_checked),
    ):
        if entries:
            lines += ["", f"**{title}:**", *(f"- {entry}" for entry in entries)]

    return "\n".join(lines)
