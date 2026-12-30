"""Tests for opnsense_mcp/utils/shaper_audit_rules.py — bucket 2b."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

import pytest

from opnsense_mcp.utils.shaper_audit_rules import (
    explain_shaper_config,
    format_audit_summary,
    run_audit,
)
from opnsense_mcp.utils.shaper_normalize import (
    normalize_pipe,
    normalize_queue,
    normalize_rule,
)
from opnsense_mcp.utils.shaper_types import AuditResult

FIXTURES = Path(__file__).parent / "fixtures" / "shaper"


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def load_fixture_models() -> tuple[list, list, list, dict]:
    pipes = [normalize_pipe(row) for row in load("search_pipes.json")["rows"]]
    queues = [normalize_queue(row) for row in load("search_queues.json")["rows"]]
    rules = [normalize_rule(row) for row in load("search_rules.json")["rows"]]
    statistics = load("statistics.json")
    return pipes, queues, rules, statistics


# ---------------------------------------------------------------------------
# Fixture baseline audit
# ---------------------------------------------------------------------------


def _codes(audit: AuditResult, code: str) -> list:
    return [f for f in audit.findings if f.code == code]


def test_fixture_statistics_hold_every_enabled_pipe() -> None:
    """Baseline: the captured config and statistics agree, so nothing is absent."""
    pipes, queues, rules, statistics = load_fixture_models()
    audit = run_audit(pipes=pipes, queues=queues, rules=rules, statistics=statistics)
    assert _codes(audit, "PIPE_NOT_IN_RUNTIME") == []
    assert _codes(audit, "STATISTICS_UNAVAILABLE") == []


def test_enabled_pipe_absent_from_runtime_is_an_error() -> None:
    """The drift check skipped these, so unshaped traffic audited as healthy."""
    pipes, queues, rules, statistics = load_fixture_models()
    stats = deepcopy(statistics)
    dropped = next(i for i in stats["items"] if i.get("type") == "pipe")
    stats["items"].remove(dropped)

    audit = run_audit(pipes=pipes, queues=queues, rules=rules, statistics=stats)

    absent = _codes(audit, "PIPE_NOT_IN_RUNTIME")
    assert len(absent) == 1
    assert absent[0].severity == "error"


def test_disabled_pipe_absent_from_runtime_is_not_flagged() -> None:
    pipes, queues, rules, statistics = load_fixture_models()
    stats = deepcopy(statistics)
    dropped = next(i for i in stats["items"] if i.get("type") == "pipe")
    stats["items"].remove(dropped)
    pipes = [
        {**p, "enabled": False} if p.get("uuid") == dropped["uuid"] else p
        for p in pipes
    ]

    audit = run_audit(pipes=pipes, queues=queues, rules=rules, statistics=stats)

    assert _codes(audit, "PIPE_NOT_IN_RUNTIME") == []


def test_statistics_without_items_is_unavailable_not_absent() -> None:
    """No items list means the kernel state is unknown, not that it is empty."""
    pipes, queues, rules, _ = load_fixture_models()

    audit = run_audit(
        pipes=pipes, queues=queues, rules=rules, statistics={"status": "failed"}
    )

    assert _codes(audit, "PIPE_NOT_IN_RUNTIME") == []
    unavailable = _codes(audit, "STATISTICS_UNAVAILABLE")
    assert len(unavailable) == 1
    assert unavailable[0].severity == "info"


def test_run_audit_fixture_pipes_present_no_pipes_missing():
    pipes, queues, rules, _ = load_fixture_models()
    audit = run_audit(pipes=pipes, queues=queues, rules=rules)
    missing = [f for f in audit.findings if f.code == "PIPES_MISSING"]
    assert missing == []


def test_run_audit_fixture_rules_target_queues_not_pipes():
    pipes, queues, rules, _ = load_fixture_models()
    audit = run_audit(pipes=pipes, queues=queues, rules=rules)
    bad = [f for f in audit.findings if f.code == "RULE_TARGETS_PIPE"]
    assert bad == []


def test_run_audit_fixture_queues_linked_to_correct_pipes():
    pipes, queues, rules, _ = load_fixture_models()
    audit = run_audit(pipes=pipes, queues=queues, rules=rules)
    wrong = [f for f in audit.findings if f.code == "QUEUE_WRONG_PIPE"]
    assert wrong == []


# ---------------------------------------------------------------------------
# The statistics do not show the running scheduler
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("sched_type", ["FIFO", "FQ_CODEL", "WF2Q+", ""])
def test_the_template_scheduler_changes_nothing(sched_type: str) -> None:
    """It said FIFO for every pipe of a real firewall, FQ-CoDel ones included."""
    pipes, queues, rules, statistics = load_fixture_models()
    without = run_audit(pipes=pipes, queues=queues, rules=rules, statistics=statistics)
    for item in statistics["items"]:
        if item["type"] == "pipe":
            item["scheduler"] = {"sched_type": sched_type}
            # As dnctl prints it for pipe 10000: the template scheduler's number.
            item["flowset"] = {"sched_nr": str(int(item["pipe"]) + 65536)}
    audit = run_audit(pipes=pipes, queues=queues, rules=rules, statistics=statistics)

    assert audit == without
    assert audit.findings == []


# ---------------------------------------------------------------------------
# IPv6 pairing
# ---------------------------------------------------------------------------


def _ipv6_missing(*changes: dict[str, str]) -> list:
    """IPV6_MISSING findings with one WAN-in rule per entry of *changes*."""
    pipes, queues, _rules, _ = load_fixture_models()
    row = load("search_rules.json")["rows"][0]
    rules = [
        normalize_rule({**row, "uuid": f"rule-{i}", **change})
        for i, change in enumerate(changes)
    ]
    return _codes(run_audit(pipes=pipes, queues=queues, rules=rules), "IPV6_MISSING")


@pytest.mark.parametrize(
    "changes",
    [
        [{"proto": "ip"}],
        [{"proto": "ip4"}, {"proto": "ip"}],
        [{"proto": "ip4"}, {"proto": "ip", "direction": ""}],
        [{"proto": "ip4"}, {"proto": "ip6"}],
        [{"proto": "ip", "source": "192.0.2.0/24", "source_not": "1"}],
        [{"proto": "ip", "source": "192.0.2.0/24,2001:db8::/32"}],
        [{"proto": "ip4", "enabled": "0"}],
    ],
)
def test_ipv6_is_covered(changes: list[dict[str, str]]) -> None:
    """`ip` matches both families in ipfw, so it needs no ip6 rule beside it."""
    assert _ipv6_missing(*changes) == []


@pytest.mark.parametrize(
    "changes",
    [
        [{"proto": "ip4"}],
        [{"proto": "ip4", "direction": ""}],
        [{"proto": "ip4"}, {"proto": "ip", "enabled": "0"}],
        [{"proto": "ip4"}, {"proto": "ip", "direction": "out"}],
        [{"proto": "ip4"}, {"proto": "ip", "target": "another-queue"}],
        [{"proto": "ip4"}, {"proto": "ip6", "direction": "out"}],
        [{"proto": "ip", "source": "192.0.2.0/24"}],
        [{"proto": "ip4"}, {"proto": "ip", "destination": "192.0.2.1"}],
    ],
)
def test_ipv6_is_missing(changes: list[dict[str, str]]) -> None:
    found = _ipv6_missing(*changes)
    assert [f.severity for f in found] == ["warning"]


# ---------------------------------------------------------------------------
# LAN shaping
# ---------------------------------------------------------------------------


def test_run_audit_lan_shaping_warning():
    pipes, queues, rules, _ = load_fixture_models()
    lan_rule = normalize_rule(
        {
            "uuid": "lan-rule-1",
            "description": "LAN shaping rule",
            "enabled": "1",
            "interface": "lan",
            "direction": "in",
            "proto": "ip",
            "target": queues[0]["uuid"],
            "sequence": "99",
            "source": "any",
            "destination": "any",
        }
    )
    audit = run_audit(pipes=pipes, queues=queues, rules=rules + [lan_rule])
    lan = [f for f in audit.findings if f.code == "LAN_SHAPING"]
    assert len(lan) == 1
    assert lan[0].severity == "warning"


# ---------------------------------------------------------------------------
# Bandwidth checks
# ---------------------------------------------------------------------------


def test_run_audit_bw_exceeds_line_rate():
    pipes, queues, rules, _ = load_fixture_models()
    audit = run_audit(
        pipes=pipes,
        queues=queues,
        rules=rules,
        wan_line_rate_mbit=1000.0,
    )
    line = [f for f in audit.findings if f.code == "BW_EXCEEDS_LINE_RATE"]
    assert len(line) >= 1
    assert line[0].severity == "error"


def test_run_audit_bw_isp_rate_warning_when_too_high():
    pipes, queues, rules, _ = load_fixture_models()
    audit = run_audit(
        pipes=pipes,
        queues=queues,
        rules=rules,
        isp_download_mbit=1800.0,
        isp_upload_mbit=400.0,
    )
    isp = [f for f in audit.findings if f.code == "BW_ISP_RATE"]
    assert isp
    assert any(f.severity == "warning" for f in isp)


def test_run_audit_bw_isp_rate_info_in_85_95_band():
    pipes, queues, rules, _ = load_fixture_models()
    audit = run_audit(
        pipes=pipes,
        queues=queues,
        rules=rules,
        isp_download_mbit=2000.0,
    )
    isp = [f for f in audit.findings if f.code == "BW_ISP_RATE"]
    assert any(f.severity == "info" for f in isp)


# ---------------------------------------------------------------------------
# Rule targets pipe / queue wrong pipe
# ---------------------------------------------------------------------------


def test_run_audit_rule_targets_pipe_warning():
    pipes, queues, rules, _ = load_fixture_models()
    bad_rule = normalize_rule(
        {
            **load("search_rules.json")["rows"][0],
            "uuid": "bad-target",
            "description": "Targets pipe directly",
            "target": pipes[0]["uuid"],
        }
    )
    audit = run_audit(pipes=pipes, queues=queues, rules=rules + [bad_rule])
    bad = [f for f in audit.findings if f.code == "RULE_TARGETS_PIPE"]
    assert len(bad) == 1


def test_run_audit_queue_wrong_pipe():
    pipes, queues, rules, _ = load_fixture_models()
    bad_queues = deepcopy(queues)
    bad_queues[0] = normalize_queue(
        {
            **load("search_queues.json")["rows"][0],
            "pipe": pipes[1]["uuid"],
        }
    )
    audit = run_audit(pipes=pipes, queues=bad_queues, rules=rules)
    wrong = [f for f in audit.findings if f.code == "QUEUE_WRONG_PIPE"]
    assert len(wrong) >= 1


def test_run_audit_pipes_missing_when_disabled():
    pipes, queues, rules, _ = load_fixture_models()
    bad_pipes = deepcopy(pipes)
    bad_pipes[0] = normalize_pipe(
        {**load("search_pipes.json")["rows"][0], "enabled": "0"}
    )
    audit = run_audit(pipes=bad_pipes, queues=queues, rules=rules)
    missing = [f for f in audit.findings if f.code == "PIPES_MISSING"]
    assert len(missing) == 1
    assert missing[0].severity == "error"


# ---------------------------------------------------------------------------
# Score aggregation
# ---------------------------------------------------------------------------


def test_run_audit_score_deductions():
    pipes, queues, rules, _ = load_fixture_models()
    audit = run_audit(
        pipes=pipes,
        queues=queues,
        rules=rules,
        statistics={"status": "ok", "items": []},
    )
    # Two enabled pipes missing from the runtime, 15 points each.
    assert audit.score == 70


def test_run_audit_score_floor_zero():
    """Score never drops below zero regardless of finding count."""
    pipes, queues, rules, statistics = load_fixture_models()
    lan_rule = normalize_rule(
        {
            "uuid": "lan-x",
            "description": "LAN rule",
            "enabled": "1",
            "interface": "lan",
            "direction": "in",
            "proto": "ip",
            "target": queues[0]["uuid"],
            "sequence": "1",
            "source": "any",
            "destination": "any",
        }
    )
    bad_pipes = [
        normalize_pipe({**load("search_pipes.json")["rows"][0], "enabled": "0"}),
        normalize_pipe({**load("search_pipes.json")["rows"][1], "enabled": "0"}),
    ]
    audit = run_audit(
        pipes=bad_pipes,
        queues=queues,
        rules=rules + [lan_rule],
        statistics=statistics,
        wan_line_rate_mbit=100.0,
    )
    assert audit.score >= 0
    assert len(audit.findings) >= 2


def test_run_audit_status_error_without_drift():
    pipes, queues, rules, _ = load_fixture_models()
    audit = run_audit(
        pipes=pipes,
        queues=queues,
        rules=rules,
        wan_line_rate_mbit=100.0,
    )
    assert audit.status == "error"
    assert audit.status != "critical"


# ---------------------------------------------------------------------------
# format_audit_summary + explain_shaper_config
# ---------------------------------------------------------------------------


def test_format_audit_summary_returns_markdown():
    pipes, queues, rules, statistics = load_fixture_models()
    audit = run_audit(
        pipes=pipes,
        queues=queues,
        rules=rules,
        statistics={**statistics, "items": []},
    )
    summary = format_audit_summary(audit)
    assert "**Traffic Shaper Audit**" in summary
    assert "PIPE_NOT_IN_RUNTIME" in summary
    assert "| Severity |" in summary


def test_format_audit_summary_clean_config():
    audit = AuditResult(findings=[], score=100, status="success", summary_lines=[])
    summary = format_audit_summary(audit)
    assert "No issues found" in summary


def test_explain_shaper_config_returns_plain_language():
    pipes, queues, rules, _ = load_fixture_models()
    text = explain_shaper_config(pipes=pipes, queues=queues, rules=rules)
    assert "download" in text.lower() or "upload" in text.lower()
    assert len(text) > 50
