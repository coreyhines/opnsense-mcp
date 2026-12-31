"""Tests for opnsense_mcp/utils/shaper_interpret.py.

The answer is ``shaper_statistics.json``, derived from the OPNsense 26.7.11
source; see the README beside it.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from opnsense_mcp.utils.shaper_interpret import (
    clear_baselines,
    format_statistics_summary,
    get_baseline,
    interpret_statistics,
    label_schedulers,
    store_baseline,
)

FIXTURE = Path(__file__).parent / "fixtures/opnsense-26.7.11/shaper_statistics.json"


def uid(number: int) -> str:
    """The fixture's uuids: 1x pipes, 2x queues, 3x rules."""
    return f"{number:08d}-0000-4000-8000-000000000000"


@pytest.fixture
def stats() -> dict[str, Any]:
    return json.loads(FIXTURE.read_text())


@pytest.fixture
def pipes() -> list[dict[str, Any]]:
    """The config behind the fixture, as normalize_pipe returns it."""

    def pipe(number: int, description: str, bandwidth: int, **more: Any) -> dict:
        return {
            "uuid": uid(number),
            "description": description,
            "enabled": True,
            "bandwidth": bandwidth,
            "bandwidth_metric": "Mbit",
            "scheduler": "",
            "codel_enable": False,
            "codel_ecn_enable": False,
            **more,
        }

    return [
        pipe(11, "Download pipe", 850, scheduler="fq_codel", codel_ecn_enable=True),
        pipe(12, "Upload pipe", 34, codel_enable=True, codel_ecn_enable=True),
        pipe(13, "Lab pipe", 500, bandwidth_metric="Kbit"),
    ]


QUEUES = [
    {
        "uuid": uid(22),
        "description": "Upload queue",
        "codel_enable": True,
        "codel_ecn_enable": True,
    }
]


@pytest.fixture(autouse=True)
def reset_baselines():
    clear_baselines()
    yield
    clear_baselines()


def item(stats: dict[str, Any], description: str) -> dict[str, Any]:
    return next(i for i in stats["items"] if i.get("description") == description)


def template(stats: dict[str, Any], pipe: int) -> dict[str, Any]:
    return next(
        i for i in stats["items"] if i.get("template") and i.get("pipe") == pipe
    )


def found(result: Any, code: str) -> list[str]:
    return [hint for hint in result.hints if hint.startswith(f"[{code}]")]


# --- rule counters ------------------------------------------------------------


def test_rule_stats_come_from_inside_the_queue_items(stats: dict) -> None:
    result = interpret_statistics(stats)

    assert {k: v["pkts"] for k, v in result.rule_stats.items()} == {
        uid(31): 3_200_000,
        uid(32): 0,
        uid(33): 2500,
        uid(34): 250_000,
        uid(35): 120_000,
    }
    assert found(result, "STATISTICS_SHAPE") == []


def test_two_ipfw_rules_of_one_opnsense_rule_are_added_up(stats: dict) -> None:
    """A rule with a second interface and no direction."""
    assert interpret_statistics(stats).rule_stats[uid(33)] == {
        "pkts": 2500,
        "bytes": 1_540_000,
        "description": "Upload",
        "accessed": "2026-07-01T10:01:00",
    }


def test_half_of_a_rule_is_not_passed_off_as_all_of_it(stats: dict) -> None:
    del item(stats, "Upload queue")["rules"][1]["pkts"]
    result = interpret_statistics(stats)
    assert uid(33) not in result.rule_stats
    assert len(found(result, "STATISTICS_SHAPE")) == 1


def test_a_rule_without_packets_is_found(stats: dict) -> None:
    result = interpret_statistics(stats)

    (hint,) = found(result, "RULE_PKTS_ZERO")
    assert "Download IPv6" in hint
    assert result.verdict == "warning"


# --- baseline -----------------------------------------------------------------


def test_baseline_roundtrip(stats: dict) -> None:
    store_baseline("a", stats)
    assert get_baseline("a") == stats
    clear_baselines()
    assert get_baseline("a") is None


def test_baseline_delta(stats: dict) -> None:
    store_baseline("a", copy.deepcopy(stats))
    rule = item(stats, "Upload queue")["rules"][0]
    rule["pkts"] += 500
    rule["bytes"] += 200_000

    result = interpret_statistics(stats, baseline_id="a")

    assert result.baseline_delta[uid(33)] == {"pkts_delta": 500, "bytes_delta": 200_000}
    # A rule that never counted is no sign of a restart.
    assert result.baseline_delta[uid(32)] == {"pkts_delta": 0, "bytes_delta": 0}
    assert found(result, "COUNTERS_RESET") == []


RESET = {"pkts_delta": None, "bytes_delta": None, "counters_reset": True}


def _one_counter_went_back(stats: dict) -> None:
    item(stats, "Download queue")["rules"][0].update(pkts=5, bytes=300)


def _a_rule_was_added(stats: dict) -> None:
    rules = item(stats, "Guest queue")["rules"]
    rules.append({**rules[0], "rule_uuid": uid(39)})


def _a_rule_was_removed(stats: dict) -> None:
    item(stats, "Guest queue")["rules"].clear()


@pytest.mark.parametrize(
    "change", [_one_counter_went_back, _a_rule_was_added, _a_rule_was_removed]
)
def test_an_apply_restarts_the_counters_of_all_rules(stats: dict, change: Any) -> None:
    """A rule above its baseline again would else show a wrong growth."""
    store_baseline("a", copy.deepcopy(stats))
    change(stats)
    item(stats, "Upload queue")["rules"][0]["pkts"] += 490

    result = interpret_statistics(stats, baseline_id="a")

    assert result.baseline_delta[uid(33)] == RESET
    assert all(entry == RESET for entry in result.baseline_delta.values())
    assert uid(39) not in result.baseline_delta
    assert len(found(result, "COUNTERS_RESET")) == 1


@pytest.mark.parametrize("unreadable", ["baseline", "current"])
def test_an_unreadable_rule_is_no_sign_of_a_restart(
    stats: dict, unreadable: str
) -> None:
    prior = copy.deepcopy(stats)
    broken = prior if unreadable == "baseline" else stats
    item(broken, "Guest queue")["rules"][0]["pkts"] = None
    store_baseline("a", prior)

    result = interpret_statistics(stats, baseline_id="a")

    assert result.baseline_delta[uid(33)] == {"pkts_delta": 0, "bytes_delta": 0}
    assert found(result, "COUNTERS_RESET") == []


def test_a_new_rule_shows_a_restart_beside_an_unreadable_one(stats: dict) -> None:
    store_baseline("a", copy.deepcopy(stats))
    _a_rule_was_added(stats)
    item(stats, "Download queue")["rules"][0]["pkts"] = None
    result = interpret_statistics(stats, baseline_id="a")
    assert result.baseline_delta[uid(33)] == RESET


def test_a_missing_rule_shows_a_restart_beside_an_unreadable_baseline(
    stats: dict,
) -> None:
    prior = copy.deepcopy(stats)
    item(prior, "Download queue")["rules"][0]["pkts"] = None
    store_baseline("a", prior)
    _a_rule_was_removed(stats)
    result = interpret_statistics(stats, baseline_id="a")
    assert result.baseline_delta[uid(33)] == RESET


def test_an_unreadable_part_of_the_baseline_is_said(stats: dict) -> None:
    """Else a rule that could not be counted then looks like new traffic."""
    prior = copy.deepcopy(stats)
    item(prior, "Upload queue")["rules"][0]["pkts"] = None
    store_baseline("a", prior)
    result = interpret_statistics(stats, baseline_id="a")
    (hint,) = found(result, "STATISTICS_SHAPE")
    assert "in the baseline" in hint

    _drop_rule_lists(prior)
    store_baseline("a", prior)
    assert interpret_statistics(stats, baseline_id="a").baseline_delta is None


def test_an_unknown_baseline_is_said(stats: dict) -> None:
    result = interpret_statistics(stats, baseline_id="gone")
    assert result.baseline_delta is None
    assert len(found(result, "BASELINE_NOT_FOUND")) == 1


# --- droptail -----------------------------------------------------------------


def test_droptail_under_load(stats: dict, pipes: list) -> None:
    """A loaded WF2Q+ queue, and a pipe that a rule feeds directly."""
    hints = found(interpret_statistics(stats, pipes=pipes), "PIPE_DROPTAIL_LOAD")

    assert len(hints) == 2
    assert any("Guest queue" in hint for hint in hints)
    assert any("Lab pipe" in hint for hint in hints)


@pytest.mark.parametrize("scheduler", ["fq_codel", "fq_pie"])
def test_droptail_says_nothing_on_a_fair_queueing_pipe(
    stats: dict, pipes: list, scheduler: str
) -> None:
    """dnctl prints droptail for the queues of an FQ-CoDel pipe too."""
    pipes[0]["scheduler"] = scheduler
    queue = item(stats, "Download queue")
    assert queue["queue_params"] == "droptail"
    assert queue["rules"][0]["pkts"] > 100_000

    result = interpret_statistics(stats, pipes=pipes)

    assert not any("Download" in h for h in found(result, "PIPE_DROPTAIL_LOAD"))


def test_a_low_pipe_number_is_matched_to_its_queues(stats: dict, pipes: list) -> None:
    """dnctl prints pipe 42 as 00042 and the queue's sched_nr as 42."""
    item(stats, "Upload pipe")["pipe"] = "00042"
    item(stats, "Guest queue")["sched_nr"] = "42"
    hints = found(interpret_statistics(stats, pipes=pipes), "PIPE_DROPTAIL_LOAD")
    assert any("Guest queue" in hint for hint in hints)

    labelled = label_schedulers(stats, {"42"})
    assert item(labelled, "Upload pipe")["running_scheduler"] == "CAKE"


def test_droptail_on_a_cake_pipe(stats: dict, pipes: list) -> None:
    running = interpret_statistics(stats, pipes=pipes, cake_pipes={"10001"})
    assert not any("Guest" in h for h in found(running, "PIPE_DROPTAIL_LOAD"))

    unknown = interpret_statistics(stats, pipes=pipes, cake_pipes=None)
    assert not any("Guest" in h for h in found(unknown, "PIPE_DROPTAIL_LOAD"))
    assert "Droptail under load: Guest queue." in unknown.not_checked


def test_droptail_below_the_load_is_no_finding(stats: dict, pipes: list) -> None:
    item(stats, "Guest queue")["rules"][0]["pkts"] = 99_999
    template(stats, 10002)["rules"][0]["pkts"] = 99_999
    result = interpret_statistics(stats, pipes=pipes)
    assert found(result, "PIPE_DROPTAIL_LOAD") == []


# --- flows --------------------------------------------------------------------


def test_active_flows_are_counted_from_the_list(stats: dict, pipes: list) -> None:
    (hint,) = found(interpret_statistics(stats, pipes=pipes), "QUEUE_FLOWS_ACTIVE")
    assert "Guest queue: 12 flow" in hint

    del item(stats, "Guest queue")["flows"][9:]
    result = interpret_statistics(stats, pipes=pipes)
    assert found(result, "QUEUE_FLOWS_ACTIVE") == []


def test_no_flow_list_under_fq_codel_is_not_no_flows(stats: dict, pipes: list) -> None:
    not_checked = interpret_statistics(stats, pipes=pipes).not_checked
    assert "Active flows: OPNsense lists none for Download queue." in not_checked
    assert not any("flows" in n and "Guest" in n for n in not_checked)


def test_packets_waiting_are_not_reported_as_drops(stats: dict, pipes: list) -> None:
    """OPNsense names the queue length drop_pkt and leaves the drops out."""
    assert template(stats, 10002)["flows"][0]["drop_pkt"] == 3
    result = interpret_statistics(stats, pipes=pipes)
    assert not any("DROPS" in hint for hint in result.hints)
    assert any(note.startswith("Drops:") for note in result.not_checked)


# --- ECN ----------------------------------------------------------------------


def test_ecn_as_configured(stats: dict, pipes: list) -> None:
    result = interpret_statistics(stats, pipes=pipes, queues=QUEUES)
    assert found(result, "ECN_RUNTIME_OFF") == []
    assert not any("ECN: Upload" in note for note in result.not_checked)


def test_ecn_with_cake_unreadable_blames_the_scheduler(
    stats: dict, pipes: list
) -> None:
    """The value is in the answer; what is unknown is whether it is used."""
    item(stats, "Upload pipe")["flowset"]["queue_params"] = (
        "AQM CoDel target 5ms interval 100ms NoECN"
    )
    result = interpret_statistics(stats, pipes=pipes, cake_pipes=None)
    assert found(result, "ECN_RUNTIME_OFF") == []
    assert "ECN: the scheduler of Upload pipe is unknown." in result.not_checked


@pytest.mark.parametrize("codel", [True, False])
def test_ecn_of_fq_pie_is_named_as_not_checked(
    stats: dict, pipes: list, codel: bool
) -> None:
    """dnctl prints it with the scheduler, which OPNsense leaves out."""
    pipes[1].update(scheduler="fq_pie", codel_enable=codel)
    item(stats, "Upload pipe")["flowset"]["queue_params"] = "droptail"
    result = interpret_statistics(stats, pipes=pipes)
    assert found(result, "ECN_RUNTIME_OFF") == []
    assert "ECN: OPNsense does not report it for Upload pipe." in result.not_checked


def test_codel_of_a_queue_under_fair_queueing_is_not_judged(
    stats: dict, pipes: list
) -> None:
    """FQ-CoDel ignores its queues' own CoDel, so their ECN says nothing."""
    pipes[1].update(scheduler="fq_codel")
    item(stats, "Upload queue")["queue_params"] = "droptail"
    result = interpret_statistics(stats, pipes=pipes, queues=QUEUES)
    assert found(result, "ECN_RUNTIME_OFF") == []
    assert any(n.startswith("ECN: Upload queue") for n in result.not_checked)


@pytest.mark.parametrize(
    "params", ["AQM CoDel target 5ms interval 100ms NoECN", "droptail"]
)
def test_ecn_off_in_the_running_shaper(stats: dict, pipes: list, params: str) -> None:
    item(stats, "Upload pipe")["flowset"]["queue_params"] = params
    item(stats, "Upload queue")["queue_params"] = params

    hints = found(
        interpret_statistics(stats, pipes=pipes, queues=QUEUES), "ECN_RUNTIME_OFF"
    )

    assert len(hints) == 2
    assert any("Upload pipe" in hint for hint in hints)
    assert any("Upload queue" in hint for hint in hints)


def test_ecn_of_fq_codel_is_named_as_not_checked(stats: dict, pipes: list) -> None:
    result = interpret_statistics(stats, pipes=pipes)
    assert found(result, "ECN_RUNTIME_OFF") == []
    note = "ECN: OPNsense does not report it for Download pipe."
    assert note in result.not_checked

    cake = interpret_statistics(stats, pipes=pipes, cake_pipes={"10000"})
    assert note not in cake.not_checked


def test_unreadable_queue_params_are_named(stats: dict, pipes: list) -> None:
    del item(stats, "Upload pipe")["flowset"]
    result = interpret_statistics(stats, pipes=pipes)
    assert any(n.startswith("ECN: Upload pipe") for n in result.not_checked)


# --- bandwidth ----------------------------------------------------------------


def test_bandwidth_mismatch(stats: dict, pipes: list) -> None:
    assert found(interpret_statistics(stats, pipes=pipes), "PIPE_BW_MISMATCH") == []
    item(stats, "Upload pipe")["bw"] = "1..2 Mbit/s"
    pipes[0]["bandwidth"] = 1000
    result = interpret_statistics(stats, pipes=pipes)
    assert len(found(result, "PIPE_BW_MISMATCH")) == 1


# --- an answer that differs from the source -----------------------------------


def _drop_rule_lists(stats: dict) -> None:
    for entry in stats["items"]:
        del entry["rules"]


def _rules_as_items(stats: dict) -> None:
    """The shape the old fixtures made up."""
    stats["items"] = [
        {"type": "rule", "rule_uuid": uid(31), "pkts": 5, "bytes": 5, "accessed": ""}
    ]


@pytest.mark.parametrize("change", [_drop_rule_lists, _rules_as_items])
def test_unreadable_rules_are_null_and_a_warning(stats: dict, change: Any) -> None:
    change(stats)
    result = interpret_statistics(stats)

    assert result.rule_stats is None
    assert result.verdict == "warning"
    assert len(found(result, "STATISTICS_SHAPE")) == 1
    assert "could not be read" in format_statistics_summary(result)


@pytest.mark.parametrize(
    "change",
    [
        lambda s: item(s, "Guest queue").update(flows=12),
        lambda s: item(s, "Guest queue").update(rules="x"),
        lambda s: item(s, "Guest queue")["rules"][0].update(pkts="250000"),
        lambda s: item(s, "Guest queue")["rules"][0].update(rule_uuid=None),
        lambda s: item(s, "Guest queue")["rules"][0].update(rule_uuid=["x"]),
    ],
)
def test_a_part_that_differs_leaves_the_rest_and_warns(
    stats: dict, change: Any
) -> None:
    change(stats)
    result = interpret_statistics(stats)

    assert result.rule_stats[uid(31)]["pkts"] == 3_200_000
    assert len(found(result, "STATISTICS_SHAPE")) == 1


def test_no_running_pipe_is_said(pipes: list) -> None:
    """statisticsAction sends no items when dummynet holds no pipe."""
    empty = {"status": "ok", "items": []}

    result = interpret_statistics(empty, pipes=pipes)
    assert len(found(result, "NO_PIPES_RUNNING")) == 1
    assert result.verdict == "warning"

    off = interpret_statistics(empty, pipes=[])
    assert len(found(off, "NO_PIPES_RUNNING")) == 1
    assert off.verdict == "success"


def test_pipes_without_any_rule_are_said(stats: dict) -> None:
    for entry in stats["items"]:
        entry["rules"] = []
    result = interpret_statistics(stats)
    assert len(found(result, "NO_RULES_RUNNING")) == 1
    assert result.verdict == "warning"


# --- the scheduler block ------------------------------------------------------


@pytest.mark.parametrize("sched_type", ["FIFO", "FQ_CODEL", ""])
def test_the_template_scheduler_changes_nothing(
    stats: dict, pipes: list, sched_type: str
) -> None:
    """It says FIFO on an FQ-CoDel pipe too, so no verdict may rest on it."""
    before = interpret_statistics(copy.deepcopy(stats), pipes=pipes)
    for entry in stats["items"]:
        if entry["type"] == "pipe":
            entry["scheduler"] = {"sched_type": sched_type}
    assert interpret_statistics(stats, pipes=pipes) == before


def test_label_schedulers_renames_the_template_and_marks_cake(stats: dict) -> None:
    before = copy.deepcopy(stats)
    labelled = label_schedulers(stats, {"10001"})

    assert before == stats, "the baseline shares this object"
    running = {
        i["pipe"]: i["running_scheduler"]
        for i in labelled["items"]
        if i["type"] == "pipe"
    }
    assert running == {"10000": None, "10001": "CAKE", "10002": None}
    for new, old in zip(labelled["items"], stats["items"], strict=True):
        if old["type"] == "pipe":
            assert "scheduler" not in new
            assert new["template_scheduler"]["sched_type"] == "FIFO"
        else:
            assert new == old


@pytest.mark.parametrize("answer", [{"status": "failed"}, [], {"items": None}])
def test_label_schedulers_passes_an_answer_without_items(answer: object) -> None:
    assert label_schedulers(answer, set()) == answer  # type: ignore[arg-type]


# --- summary ------------------------------------------------------------------


def test_summary_lists_rules_findings_and_gaps(stats: dict, pipes: list) -> None:
    summary = format_statistics_summary(interpret_statistics(stats, pipes=pipes))
    assert "| Download | 3,200,000 | 2,500,000,000 |" in summary
    assert "**Findings:**" in summary
    assert "**Not checked:**" in summary
