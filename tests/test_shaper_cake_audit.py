"""The audit and the statistics on a firewall with the os-cake plugin."""

from __future__ import annotations

from typing import Any

import pytest

from opnsense_mcp.tools.shaper_audit import (
    AuditShaperConfigTool,
    ExplainShaperConfigTool,
)
from opnsense_mcp.tools.shaper_service import ShaperStatisticsTool
from tests.cake_firewall import DOWN_ENTRY
from tests.shaper_firewall import ShaperFirewall
from tests.test_shaper_write_fields import PIPE, RULE

pytestmark = pytest.mark.asyncio


@pytest.fixture
def firewall() -> ShaperFirewall:
    """The pipe is found as the download pipe by its description."""
    return ShaperFirewall()


async def audit(firewall: ShaperFirewall) -> dict[str, Any]:
    result = await AuditShaperConfigTool(firewall).execute({})
    assert result["status"] == "success", result
    return result["structured"]


async def codes(firewall: ShaperFirewall) -> set[str]:
    # One pipe, so the missing upload pipe is always found.
    found = {f["code"] for f in (await audit(firewall))["findings"]}
    return found - {"PIPES_MISSING"}


@pytest.mark.parametrize("scheduler", ["fq_codel", "fifo", "qfq"])
async def test_a_pipe_on_cake_is_fine_whatever_its_own_scheduler(
    firewall: ShaperFirewall, scheduler: str
) -> None:
    firewall.pipes[PIPE].update(scheduler=scheduler, codel_ecn_enable="0")

    assert await codes(firewall) == set()
    assert (await audit(firewall))["cake_check"] == "read"


async def test_a_disabled_entry_does_not_excuse_the_scheduler(
    firewall: ShaperFirewall,
) -> None:
    firewall.pipes[PIPE]["scheduler"] = "fifo"
    firewall.entries[DOWN_ENTRY]["enabled"] = "0"

    assert await codes(firewall) == {"SCHEDULER_NOT_FQCODEL"}


async def test_the_fallback_is_a_warning_with_the_plugins_reason(
    firewall: ShaperFirewall,
) -> None:
    firewall.module_reason = "dn_cake.ko was built for another kernel"
    firewall._reload()
    findings = (await audit(firewall))["findings"]
    found = [f for f in findings if f["code"] == "CAKE_NOT_LIVE"]

    assert [f["severity"] for f in found] == ["warning"]
    assert firewall.module_reason in found[0]["message"]


async def test_a_masked_pipe(firewall: ShaperFirewall) -> None:
    firewall.pipes[PIPE]["mask"] = "src-ip"
    firewall._reload()
    assert await codes(firewall) == {"CAKE_PIPE_MASKED"}

    # The mask does not hide a module that could not be used either.
    firewall.module_reason = "no module"
    assert await codes(firewall) == {"CAKE_PIPE_MASKED", "CAKE_NOT_LIVE"}


async def test_a_disabled_pipe(firewall: ShaperFirewall) -> None:
    firewall.pipes[PIPE]["enabled"] = "0"
    firewall._reload()
    assert await codes(firewall) == {"CAKE_PIPE_DISABLED"}


async def test_a_rule_straight_onto_the_pipe(firewall: ShaperFirewall) -> None:
    firewall.rules[RULE]["target"] = PIPE
    assert await codes(firewall) == {"CAKE_RULE_BYPASS"}

    firewall.rules[RULE]["enabled"] = "0"
    assert await codes(firewall) == set()


async def test_without_the_plugin_the_audit_is_as_before(
    firewall: ShaperFirewall,
) -> None:
    firewall.http_errors = {"/cake/": 404}
    result = await audit(firewall)

    assert result["cake_check"] == "not_installed"
    assert not any("CAKE" in f["code"] for f in result["findings"])


@pytest.mark.parametrize(
    "setup",
    [
        lambda fw: setattr(fw, "http_errors", {"/cake/": 403}),
        lambda fw: setattr(fw, "http_errors", {"/cake/service/": 500}),
        lambda fw: setattr(fw, "status_answer", {"status": "failed"}),
    ],
)
async def test_unreadable_is_said_and_never_healthy(
    firewall: ShaperFirewall, setup: Any
) -> None:
    setup(firewall)
    result = await audit(firewall)

    assert result["cake_check"] == "unreadable"
    found = [f for f in result["findings"] if f["code"] == "CAKE_UNCHECKED"]
    assert [f["severity"] for f in found] == ["warning"]
    explained = await ExplainShaperConfigTool(firewall).execute({})
    assert any("could not be checked" in hint for hint in explained["hints"])


async def test_what_the_settings_show_is_found_without_a_status(
    firewall: ShaperFirewall,
) -> None:
    firewall.pipes[PIPE]["mask"] = "src-ip"
    firewall.http_errors = {"/cake/service/": 500}

    assert await codes(firewall) == {"CAKE_UNCHECKED", "CAKE_PIPE_MASKED"}


# --- statistics ---------------------------------------------------------------


async def running(firewall: ShaperFirewall) -> tuple[Any, dict[str, Any]]:
    result = await ShaperStatisticsTool(firewall).execute({})
    pipe = result["structured"]["statistics"]["items"][0]
    assert "scheduler" not in pipe
    assert pipe["template_scheduler"]["sched_type"] == "FIFO"
    return pipe["running_scheduler"], result


async def test_statistics_take_cake_from_the_plugins_status(
    firewall: ShaperFirewall,
) -> None:
    assert (await running(firewall))[0] == "CAKE"

    firewall.module_reason = "no module"
    firewall._reload()
    assert (await running(firewall))[0] is None


async def test_statistics_say_when_cake_could_not_be_checked(
    firewall: ShaperFirewall,
) -> None:
    firewall.http_errors = {"/cake/": 403}
    scheduler, result = await running(firewall)

    assert scheduler is None
    assert result["structured"]["cake_check"] == "unreadable"
    assert any("could not be checked" in hint for hint in result["hints"])

    firewall.http_errors = {"/cake/": 404}
    _scheduler, result = await running(firewall)
    assert result["structured"]["cake_check"] == "not_installed"
    assert result["hints"] == []
