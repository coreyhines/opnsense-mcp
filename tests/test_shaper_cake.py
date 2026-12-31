"""CAKE tools for the os-cake plugin.

The plugin falls back without failing: the reload answers ok and every pipe
keeps its own scheduler. Most of these tests hold ``applied`` to the kernel
state in that and similar cases.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
import requests

from opnsense_mcp.fastmcp_server import build_shaper_tools
from opnsense_mcp.utils import shaper_cake
from opnsense_mcp.utils.api import OPNsenseClient
from opnsense_mcp.utils.registry import build_tools
from opnsense_mcp.utils.tool_groups import build_groups
from tests.cake_firewall import (
    CAKE_OPTIONS,
    DOWN,
    DOWN_ENTRY,
    DOWN_QUEUE,
    ENTRY_DEFAULTS,
    NEW_ENTRY,
    SCOPE_OPTIONS,
    UP,
    UP_QUEUE,
    CakeFirewall,
)

RECONFIGURE = "/cake/service/reconfigure"


@pytest.fixture
def firewall(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CakeFirewall:
    """A firewall with CAKE running on the download pipe."""
    monkeypatch.setenv("OPNSENSE_BACKUP_DIR", str(tmp_path))
    return CakeFirewall()


def call(client: Any, action: str, **params: Any) -> dict[str, Any]:
    """Run one action through the exposed `shaper` group."""
    group = build_groups(build_tools(client, extra=build_shaper_tools(client)))
    return asyncio.run(group["shaper"].execute({"action": action, **params}))


def confirmed(client: Any, action: str, **params: Any) -> dict[str, Any]:
    """Ask, then repeat the call with the token."""
    token = call(client, action, **params)["confirm_token"]
    return call(client, action, **params, confirm=token)


def body(result: dict[str, Any]) -> dict[str, Any]:
    """The structured part of an answer."""
    return result["structured"]


def endpoints(firewall: CakeFirewall) -> list[str]:
    """Every CAKE endpoint that was posted to."""
    return [endpoint for endpoint, _body in firewall.posts()]


# --- reading ----------------------------------------------------------------


def test_list_reports_option_keys_and_native_types(firewall: CakeFirewall) -> None:
    result = call(firewall, "list_cake")

    assert result["status"] == "success"
    assert body(result)["entries"] == [
        {
            "uuid": DOWN_ENTRY,
            "pipe": DOWN,
            "pipe_number": "10000",
            "pipe_description": "Download",
            "description": "Down",
            "enabled": True,
            "ecn": False,
            "wash": True,
            "ingress": True,
            "diffserv": "diffserv4",
            "isolation": "dual-dsthost",
            "link": "docsis",
            "framing": "noatm",
            "ack_filter": "ack-filter",
            "overhead": 22,
            "mpu": 64,
            "memlimit": 32,
        }
    ]


def test_list_reads_phps_empty_array_as_no_entries(firewall: CakeFirewall) -> None:
    firewall.entries.clear()

    assert body(call(firewall, "list_cake")) == {"entries": [], "count": 0}


def test_get_returns_one_entry_and_refuses_an_unknown_uuid(
    firewall: CakeFirewall,
) -> None:
    found = call(firewall, "get_cake", uuid=DOWN_ENTRY)
    missing = call(firewall, "get_cake", uuid="nope")

    assert body(found)["entry"]["pipe"] == DOWN
    assert body(missing)["error_code"] == "not_found"


def test_status_names_the_pipes_running_cake(firewall: CakeFirewall) -> None:
    result = body(call(firewall, "cake_status"))

    assert (result["loaded"], result["module"], result["usable"]) == (
        True,
        "dn_cake",
        True,
    )
    assert [p["pipe"] for p in result["cake_pipes"]] == [DOWN]
    assert result["problems"] == []
    assert result["stats_available"] is True


def test_status_reports_the_fallback_reason(firewall: CakeFirewall) -> None:
    firewall.module_reason = "cake-kmod is not installed"
    firewall._reload()
    result = body(call(firewall, "cake_status"))

    assert (result["loaded"], result["usable"]) == (False, False)
    assert result["reason"] == "cake-kmod is not installed"
    assert [p["pipe"] for p in result["problems"]] == [DOWN]


def test_status_that_could_not_run_is_an_error(firewall: CakeFirewall) -> None:
    firewall.status_answer = {"status": "failed"}
    result = call(firewall, "cake_status")

    assert result["status"] == "error"
    assert body(result)["error_code"] == "status_failed"


def test_settings_are_reported_with_native_types(firewall: CakeFirewall) -> None:
    assert body(call(firewall, "cake_settings"))["settings"] == {
        "subtick": False,
        "release_us": 250,
        "subtick_scope": "cake",
        "keep_tag": False,
    }


def test_options_match_the_plugin_model() -> None:
    """The fixture's options are copied from Cake.xml, apart from this module."""
    for name, options in CAKE_OPTIONS.items():
        assert set(shaper_cake.OPTIONS[name]) == set(options) - {""}, name
    assert set(shaper_cake.GENERAL_OPTIONS["subtick_scope"]) == set(SCOPE_OPTIONS)
    assert set(shaper_cake.ENTRY_FIELDS) == set(ENTRY_DEFAULTS) - {"origin"}


# --- create -----------------------------------------------------------------


def test_create_is_applied_when_the_kernel_runs_cake(firewall: CakeFirewall) -> None:
    result = call(firewall, "create_cake", pipe=UP, link="docsis", overhead=-4)

    assert result["status"] == "success"
    assert (body(result)["applied"], body(result)["verification"]) == (
        True,
        "confirmed",
    )
    assert firewall.posts()[0] == (
        "/cake/settings/add_pipe",
        {"pipe": {"enabled": "1", "pipe": UP, "link": "docsis", "overhead": "-4"}},
    )
    assert body(result)["uuid"] == NEW_ENTRY
    assert set(firewall.sched) == {"10000", "10001"}


def test_silent_fallback_is_not_applied(firewall: CakeFirewall) -> None:
    """The reload answers ok while every pipe stays on its own scheduler."""
    firewall.module_reason = "cake-kmod is built for FreeBSD 15.0, this is 15.1"
    result = call(firewall, "create_cake", pipe=UP)

    assert RECONFIGURE in endpoints(firewall)
    assert body(result)["reconfigure_result"] == {"status": "ok"}
    assert body(result)["applied"] is False
    assert body(result)["verification"] == "mismatch"
    assert result["status"] == "warning"
    assert "built for FreeBSD 15.0" in body(result)["reason"]


def test_another_entrys_pipe_off_cake_is_not_applied(firewall: CakeFirewall) -> None:
    firewall.pipes[DOWN]["mask"] = "src-ip"
    result = call(firewall, "create_cake", pipe=UP)

    assert body(result)["applied"] is False
    assert [p["pipe"] for p in body(result)["problems"]] == [DOWN]
    assert body(result)["plugin_warnings"]


@pytest.mark.parametrize(
    "answer", [{"status": "failed"}, [], {"status": "ok"}], ids=str
)
def test_unreadable_status_is_unverified(firewall: CakeFirewall, answer: Any) -> None:
    firewall.status_answer = answer
    result = confirmed(firewall, "create_cake", pipe=UP)

    assert result["status"] == "warning"
    assert body(result)["applied"] is False
    assert body(result)["verification"] == "unverified"
    assert body(result)["uuid"] == NEW_ENTRY


def test_status_request_failing_is_unverified(firewall: CakeFirewall) -> None:
    firewall.http_errors = {"/cake/service/status": 500}
    result = confirmed(firewall, "create_cake", pipe=UP)

    assert result["status"] == "warning"
    assert body(result)["applied"] is False
    assert body(result)["verification"] == "unverified"


def test_a_pipe_without_a_kernel_number_is_not_confirmed(
    firewall: CakeFirewall,
) -> None:
    firewall.pipes[UP]["number"] = ""
    result = call(firewall, "create_cake", pipe=UP)

    assert body(result)["applied"] is False


def test_a_failed_reload_leaves_the_write_reported(firewall: CakeFirewall) -> None:
    firewall.reconfigure_answer = {"status": "error reloading shaper (Execute error)"}
    result = call(firewall, "create_cake", pipe=UP)

    assert result["status"] == "warning"
    assert body(result)["applied"] is False
    assert body(result)["pending_changes"] is True
    assert body(result)["uuid"] == NEW_ENTRY
    assert "apply_error" in body(result)


def test_apply_false_stores_without_a_reload(firewall: CakeFirewall) -> None:
    result = call(firewall, "create_cake", pipe=UP, apply=False)

    assert endpoints(firewall) == ["/cake/settings/add_pipe"]
    assert body(result)["applied"] is False
    assert body(result)["verification"] == "not_run"


def _mask(firewall: CakeFirewall) -> None:
    firewall.pipes[UP]["mask"] = "dst-ip"


def _direct_rule(firewall: CakeFirewall) -> None:
    firewall.rules["rule-2"]["target"] = UP


def _second_entry(firewall: CakeFirewall) -> None:
    firewall.entries["other"] = {**ENTRY_DEFAULTS, "enabled": "0", "pipe": UP}


def _no_pipe(firewall: CakeFirewall) -> None:
    del firewall.pipes[UP]


UNSUITABLE = [
    pytest.param(_mask, "pipe_masked", id="masked"),
    pytest.param(_direct_rule, "rule_targets_pipe", id="direct-rule"),
    pytest.param(_second_entry, "pipe_in_use", id="in-use"),
    pytest.param(_no_pipe, "pipe_not_found", id="missing"),
]


@pytest.mark.parametrize(("spoil", "code"), UNSUITABLE)
def test_create_refuses_an_unsuitable_pipe(
    firewall: CakeFirewall, spoil: Any, code: str
) -> None:
    spoil(firewall)
    result = call(firewall, "create_cake", pipe=UP)

    assert result["status"] == "error"
    assert body(result)["error_code"] == code
    assert firewall.posts() == []


@pytest.mark.parametrize(("spoil", "code"), UNSUITABLE)
def test_update_refuses_moving_to_an_unsuitable_pipe(
    firewall: CakeFirewall, spoil: Any, code: str
) -> None:
    spoil(firewall)
    result = call(firewall, "update_cake", uuid=DOWN_ENTRY, pipe=UP)

    assert body(result)["error_code"] == code
    assert firewall.posts() == []


def test_a_disabled_direct_rule_does_not_block(firewall: CakeFirewall) -> None:
    _direct_rule(firewall)
    firewall.rules["rule-2"]["enabled"] = "0"

    assert body(call(firewall, "create_cake", pipe=UP))["applied"] is True


def test_a_pipe_without_a_queue_gets_a_hint(firewall: CakeFirewall) -> None:
    with_queue = call(firewall, "create_cake", pipe=UP, apply=False)
    del firewall.entries[NEW_ENTRY]
    del firewall.queues[UP_QUEUE]
    firewall.rules.pop("rule-2")
    without = call(firewall, "create_cake", pipe=UP, apply=False)

    assert (len(with_queue["hints"]), len(without["hints"])) == (0, 1)


def test_a_shaper_tree_of_another_shape_is_refused(firewall: CakeFirewall) -> None:
    """Read as empty, it would pass the check for rules on the pipe."""
    tree = firewall._shaper_settings()
    del tree["ts"]["rules"]
    firewall._shaper_settings = lambda: tree  # type: ignore[method-assign]
    result = call(firewall, "create_cake", pipe=UP)

    assert result["status"] == "error"
    assert firewall.posts() == []


BAD_VALUES = [
    {"diffserv": "diffserv5"},
    {"isolation": ""},
    {"link": "fibre"},
    {"framing": "none"},
    {"ack_filter": "on"},
    {"overhead": -65},
    {"overhead": 257},
    {"overhead": "22"},
    {"mpu": -1},
    {"mpu": 257},
    {"memlimit": 0},
    {"memlimit": 257},
    {"memlimit": True},
    {"ecn": "false"},
    {"enabled": "false"},
    {"enabled": 0},
    {"apply": "false"},
]


@pytest.mark.parametrize("bad", BAD_VALUES, ids=str)
def test_bad_values_are_refused_before_any_request(
    firewall: CakeFirewall, bad: dict[str, Any]
) -> None:
    created = call(firewall, "create_cake", pipe=UP, **bad)
    updated = call(firewall, "update_cake", uuid=DOWN_ENTRY, description="x", **bad)

    assert (created["status"], updated["status"]) == ("error", "error")
    assert firewall.calls == []


@pytest.mark.parametrize(
    "edge", [{"overhead": -64}, {"overhead": 256}, {"mpu": 0}, {"memlimit": 256}]
)
def test_range_ends_are_accepted(firewall: CakeFirewall, edge: dict[str, int]) -> None:
    result = call(firewall, "update_cake", uuid=DOWN_ENTRY, **edge)

    assert body(result)["applied"] is True


# --- update -----------------------------------------------------------------


def test_update_changes_only_what_was_passed(firewall: CakeFirewall) -> None:
    before = dict(firewall.entries[DOWN_ENTRY])
    result = call(firewall, "update_cake", uuid=DOWN_ENTRY, diffserv="besteffort")

    expected = {**before, "diffserv": "besteffort"}
    assert firewall.posts()[0] == (
        f"/cake/settings/set_pipe/{DOWN_ENTRY}",
        {"pipe": {"diffserv": "besteffort"}},
    )
    assert firewall.entries[DOWN_ENTRY] == expected
    assert body(result)["previous"]["diffserv"] == "diffserv4"
    assert body(result)["applied"] is True


def test_clear_fields_empties_only_those(firewall: CakeFirewall) -> None:
    before = dict(firewall.entries[DOWN_ENTRY])
    names = ["link", "overhead", "mpu", "framing", "ack_filter", "memlimit"]
    result = call(firewall, "update_cake", uuid=DOWN_ENTRY, clear_fields=names)

    assert firewall.entries[DOWN_ENTRY] == {**before, **dict.fromkeys(names, "")}
    assert body(result)["applied"] is True


@pytest.mark.parametrize(
    "params",
    [
        {"clear_fields": ["diffserv"]},
        {"clear_fields": "link"},
        {"clear_fields": ["link"], "link": "docsis"},
        {},
    ],
    ids=["required", "not-a-list", "set-and-cleared", "nothing"],
)
def test_update_refuses_an_unclear_request(
    firewall: CakeFirewall, params: dict[str, Any]
) -> None:
    result = call(firewall, "update_cake", uuid=DOWN_ENTRY, **params)

    assert result["status"] == "error"
    assert firewall.calls == []


def test_update_of_an_unknown_uuid_does_not_upsert(firewall: CakeFirewall) -> None:
    result = call(firewall, "update_cake", uuid=NEW_ENTRY, ecn=True)

    assert body(result)["error_code"] == "not_found"
    assert set(firewall.entries) == {DOWN_ENTRY}


def test_kernel_still_running_the_old_values_is_not_applied(
    firewall: CakeFirewall,
) -> None:
    firewall.kernel_stuck = True
    mode = call(firewall, "update_cake", uuid=DOWN_ENTRY, isolation="flows")
    number = call(
        firewall, "update_cake", uuid=DOWN_ENTRY, isolation="dual-dsthost", overhead=30
    )

    assert body(mode)["applied"] is False
    assert body(number)["applied"] is False


OVERHEAD = {"overhead", "mpu", "framing"}
STUCK = [
    pytest.param({"memlimit": 64}, {"memlimit"}, id="memlimit"),
    pytest.param({"clear_fields": ["memlimit"]}, {"memlimit"}, id="no-memlimit"),
    pytest.param({"clear_fields": ["overhead"]}, {"overhead"}, id="no-overhead"),
    pytest.param(
        {"link": "pppoe-ptm", "clear_fields": ["overhead", "mpu", "framing"]},
        OVERHEAD,
        id="link",
    ),
    pytest.param(
        {"clear_fields": ["link", "overhead", "mpu"]}, {"overhead", "mpu"}, id="no-link"
    ),
]


@pytest.mark.parametrize(("change", "names"), STUCK)
def test_a_value_the_kernel_did_not_take_is_named(
    firewall: CakeFirewall, change: dict[str, Any], names: set[str]
) -> None:
    """memlimit, link and an emptied overhead used to pass without a comparison."""
    firewall.kernel_stuck = True
    result = call(firewall, "update_cake", uuid=DOWN_ENTRY, **change)

    assert result["status"] == "warning"
    assert body(result)["applied"] is False
    assert body(result)["verification"] == "mismatch"
    assert set(body(result)["problems"][0]["fields"]) == names


@pytest.mark.parametrize("link", [k for k in CAKE_OPTIONS["link"] if k])
def test_every_link_preset_is_recognised_in_the_kernels_line(
    firewall: CakeFirewall, link: str
) -> None:
    result = call(
        firewall,
        "update_cake",
        uuid=DOWN_ENTRY,
        link=link,
        clear_fields=["overhead", "mpu", "framing"],
    )

    assert body(result)["applied"] is True, result
    assert body(result)["not_checked"] == []


def test_values_of_a_disabled_entry_are_named_as_not_checked(
    firewall: CakeFirewall,
) -> None:
    firewall.entries[DOWN_ENTRY]["enabled"] = "0"
    firewall._reload()
    result = call(firewall, "update_cake", uuid=DOWN_ENTRY, diffserv="besteffort")

    assert firewall.entries[DOWN_ENTRY]["diffserv"] == "besteffort"
    assert result["status"] == "warning"
    assert body(result)["applied"] is False
    assert body(result)["verification"] == "partial"
    assert body(result)["not_checked"] == ["diffserv"]


@pytest.mark.parametrize("change", [{"release_us": 500}, {"keep_tag": True}], ids=str)
def test_subtick_details_without_the_fork_are_named_as_not_checked(
    firewall: CakeFirewall, change: dict[str, Any]
) -> None:
    result = call(firewall, "update_cake_settings", **change)

    assert body(result)["applied"] is False
    assert body(result)["verification"] == "partial"
    assert body(result)["not_checked"] == list(change)


def test_a_write_changed_by_someone_else_before_the_check_is_not_applied(
    firewall: CakeFirewall,
) -> None:
    original = firewall._reload

    def reload_after_another_edit() -> None:
        firewall.entries[DOWN_ENTRY]["diffserv"] = "precedence"
        original()

    firewall._reload = reload_after_another_edit  # type: ignore[method-assign]
    result = call(firewall, "update_cake", uuid=DOWN_ENTRY, diffserv="besteffort")

    assert body(result)["applied"] is False
    assert body(result)["problems"][0]["fields"] == ["diffserv"]


def test_disable_works_on_a_pipe_that_could_not_be_enabled(
    firewall: CakeFirewall,
) -> None:
    firewall.pipes[DOWN]["mask"] = "src-ip"
    firewall.rules["rule-1"]["target"] = DOWN
    result = call(firewall, "update_cake", uuid=DOWN_ENTRY, enabled=False)

    assert body(result)["applied"] is True
    assert firewall.entries[DOWN_ENTRY]["enabled"] == "0"


def test_enable_checks_the_pipe_again(firewall: CakeFirewall) -> None:
    firewall.entries[DOWN_ENTRY]["enabled"] = "0"
    firewall.rules["rule-1"]["target"] = DOWN
    result = call(firewall, "update_cake", uuid=DOWN_ENTRY, enabled=True)

    assert body(result)["error_code"] == "rule_targets_pipe"
    assert firewall.posts() == []


@pytest.mark.parametrize("change", [{"enabled": False}, {"pipe": UP}], ids=str)
def test_a_pipe_still_on_cake_after_leaving_it_is_not_applied(
    firewall: CakeFirewall, change: dict[str, Any]
) -> None:
    left_behind = dict(firewall.sched)
    original = firewall._reload

    def reload_keeping_the_old_scheduler() -> None:
        original()
        firewall.sched = {**firewall.sched, **left_behind}

    firewall._reload = reload_keeping_the_old_scheduler  # type: ignore[method-assign]
    result = call(firewall, "update_cake", uuid=DOWN_ENTRY, **change)

    assert body(result)["applied"] is False
    assert [p["pipe"] for p in body(result)["problems"]] == [DOWN]


# --- delete -----------------------------------------------------------------


def test_delete_needs_the_token_of_a_first_call(firewall: CakeFirewall) -> None:
    first = call(firewall, "delete_cake", uuid=DOWN_ENTRY)
    wrong = call(firewall, "delete_cake", uuid=DOWN_ENTRY, confirm="guess")

    assert first["status"] == wrong["status"] == "confirmation_required"
    assert firewall.posts() == []

    done = call(
        firewall,
        "delete_cake",
        uuid=DOWN_ENTRY,
        confirm=body(wrong)["confirm_token"],
    )

    assert body(done)["applied"] is True
    assert body(done)["previous"]["overhead"] == 22
    assert firewall.entries == {}
    assert firewall.sched == {}


def test_delete_token_does_not_fit_another_entry(firewall: CakeFirewall) -> None:
    firewall.entries["other"] = {**ENTRY_DEFAULTS, "pipe": UP}
    token = body(call(firewall, "delete_cake", uuid=DOWN_ENTRY))["confirm_token"]
    result = call(firewall, "delete_cake", uuid="other", confirm=token)

    assert result["status"] == "confirmation_required"
    assert "other" in firewall.entries


def test_deleted_pipe_still_on_cake_is_not_applied(firewall: CakeFirewall) -> None:
    firewall.kernel_stuck = True
    token = body(call(firewall, "delete_cake", uuid=DOWN_ENTRY))["confirm_token"]
    result = call(firewall, "delete_cake", uuid=DOWN_ENTRY, confirm=token)

    assert body(result)["applied"] is False
    assert result["status"] == "warning"


# --- general settings and retry ---------------------------------------------


def test_subtick_on_verifies_the_fork_and_warns(firewall: CakeFirewall) -> None:
    asked = call(firewall, "update_cake_settings", subtick=True)
    assert any("dummynet-st, a beta fork" in hint for hint in asked["hints"])
    result = confirmed(firewall, "update_cake_settings", subtick=True)

    assert body(result)["applied"] is True
    assert firewall.fork_loaded is True
    assert firewall.posts()[0] == (
        "/cake/settings/set",
        {"cake": {"general": {"subtick": "1"}}},
    )


def test_subtick_falling_back_to_the_stock_module_is_not_applied(
    firewall: CakeFirewall,
) -> None:
    """CAKE itself runs here, on dn_cake.ko; only the module is wrong."""
    firewall.fork_reason = "dummynet-st is not installed"
    result = call(firewall, "update_cake_settings", subtick=True)

    assert set(firewall.sched) == {"10000"}
    assert body(result)["applied"] is False
    assert "not installed" in body(result)["reason"]


def test_subtick_off_with_the_fork_still_loaded_is_not_applied(
    firewall: CakeFirewall,
) -> None:
    confirmed(firewall, "update_cake_settings", subtick=True)
    firewall.kernel_stuck = True
    result = confirmed(firewall, "update_cake_settings", subtick=False)

    assert body(result)["applied"] is False


def test_subtick_with_nothing_to_load_it_for(firewall: CakeFirewall) -> None:
    firewall.entries.clear()
    firewall._reload()
    idle = call(firewall, "update_cake_settings", subtick=True)
    everywhere = confirmed(firewall, "update_cake_settings", subtick_scope="all")

    assert body(idle)["applied"] is True
    assert any("Nothing needs dummynet-st yet" in hint for hint in idle["hints"])
    assert body(everywhere)["applied"] is True
    assert firewall.fork_loaded is True


def test_release_interval_is_compared_with_the_kernels(
    firewall: CakeFirewall,
) -> None:
    confirmed(firewall, "update_cake_settings", subtick=True)
    capped = call(firewall, "update_cake_settings", release_us=5000)
    firewall.kernel_stuck = True
    stale = call(firewall, "update_cake_settings", release_us=100)

    assert body(capped)["applied"] is True
    assert body(stale)["applied"] is False


def test_keep_tag_held_back_by_a_rule_is_not_applied(firewall: CakeFirewall) -> None:
    firewall.keep_tag_blockers = ["shaper rule Up also acts on output"]
    result = confirmed(firewall, "update_cake_settings", subtick=True, keep_tag=True)

    assert body(result)["applied"] is False
    assert "shaper rule Up" in body(result)["reason"]


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"release_us": 9},
        {"release_us": 10001},
        {"subtick": "true"},
        {"subtick_scope": "none"},
    ],
    ids=str,
)
def test_bad_settings_are_refused_before_any_request(
    firewall: CakeFirewall, bad: dict[str, Any]
) -> None:
    assert call(firewall, "update_cake_settings", **bad)["status"] == "error"
    assert firewall.calls == []


def _confirmed_retry(firewall: CakeFirewall) -> dict[str, Any]:
    """Retry with the token of a first call."""
    token = body(call(firewall, "cake_retry"))["confirm_token"]
    return call(firewall, "cake_retry", confirm=token)


@pytest.mark.parametrize("params", [{}, {"confirm": "guess"}])
def test_retry_without_the_token_posts_nothing(
    firewall: CakeFirewall, params: dict[str, Any]
) -> None:
    firewall.general["subtick"] = "1"
    firewall.fork_held, firewall.fork_reason = True, "a boot ended in a panic"
    firewall._reload()
    call(firewall, "cake_retry")
    result = call(firewall, "cake_retry", **params)

    assert result["status"] == "confirmation_required"
    assert body(result)["reason"] == "a boot ended in a panic"
    assert endpoints(firewall) == []


def test_a_retry_that_fails_is_an_error(firewall: CakeFirewall) -> None:
    firewall.http_errors = {"/cake/service/retry": 500}
    result = _confirmed_retry(firewall)

    assert result["status"] == "error"
    assert body(result)["error_code"] == "apply_failed"


def test_retry_lifts_the_hold_and_verifies(firewall: CakeFirewall) -> None:
    firewall.general["subtick"] = "1"
    firewall.fork_held, firewall.fork_reason = True, "a boot ended in a panic"
    firewall._reload()
    before = body(call(firewall, "cake_status"))
    result = _confirmed_retry(firewall)

    assert before["subtick"]["retry_available"] is True
    assert endpoints(firewall) == ["/cake/service/retry"]
    assert body(result)["applied"] is True


def test_retry_that_does_not_load_the_fork_is_not_applied(
    firewall: CakeFirewall,
) -> None:
    firewall.general["subtick"] = "1"
    firewall.fork_reason = "dummynet-st is not installed"
    firewall._reload()
    result = _confirmed_retry(firewall)

    assert body(result)["applied"] is False
    assert result["status"] == "warning"


# --- plugin missing, privilege missing --------------------------------------


def _real_client(firewall: CakeFirewall, cake_status: int) -> OPNsenseClient:
    """The real client over a session that refuses /api/cake with a status."""

    def request(_method: str, url: str, **kwargs: Any) -> requests.Response:
        endpoint = url.split("/api", 1)[1]
        response = requests.Response()
        response.url = url
        refused = endpoint.startswith("/cake/")
        response.status_code = cake_status if refused else 200
        answer = (
            {"status": cake_status, "message": "refused"}
            if refused
            else firewall.answer(_method, endpoint, kwargs.get("json"))
        )
        response.json = lambda **_kw: answer  # type: ignore[method-assign]
        return response

    config = {"firewall_host": "192.0.2.1", "api_key": "k", "api_secret": "s"}
    with (
        patch.object(OPNsenseClient, "_detect_endpoint", return_value=None),
        patch("opnsense_mcp.utils.api.requests.Session") as sessions,
    ):
        sessions.side_effect = lambda: MagicMock()
        client = OPNsenseClient(config)
    client.session.request = request
    client.long_session.request = request
    return client


CAKE_CALLS: list[tuple[str, dict[str, Any]]] = [
    ("cake_status", {}),
    ("list_cake", {}),
    ("get_cake", {"uuid": DOWN_ENTRY}),
    ("create_cake", {"pipe": UP}),
    ("update_cake", {"uuid": DOWN_ENTRY, "ecn": True}),
    ("delete_cake", {"uuid": DOWN_ENTRY}),
    ("cake_settings", {}),
    ("update_cake_settings", {"subtick": True}),
    ("cake_retry", {}),
]


@pytest.mark.parametrize(
    ("status", "code"),
    [(404, "plugin_missing"), (403, "privilege_missing"), (500, "error")],
)
@pytest.mark.parametrize(("action", "params"), CAKE_CALLS, ids=lambda v: str(v)[:20])
def test_a_missing_plugin_and_a_missing_privilege_are_told_apart(
    firewall: CakeFirewall, action: str, params: dict[str, Any], status: int, code: str
) -> None:
    result = call(_real_client(firewall, status), action, **params)

    assert result["status"] == "error"
    assert body(result)["error_code"] == code


def test_a_403_from_the_shaper_is_not_blamed_on_the_cake_privilege(
    firewall: CakeFirewall,
) -> None:
    firewall.http_errors = {"/trafficshaper/": 403}

    assert body(call(firewall, "list_cake"))["error_code"] == "error"


def test_other_shaper_actions_do_not_touch_the_plugin(firewall: CakeFirewall) -> None:
    client = _real_client(firewall, 404)

    for action in ("list_pipes", "settings"):
        assert call(client, action)["status"] == "success"


def test_only_the_cake_module_names_the_cake_api() -> None:
    """The mock client names it too, to answer that there is no plugin."""
    package = Path(shaper_cake.__file__).parent.parent
    naming = {p.name for p in package.rglob("*.py") if "/cake/" in p.read_text()}

    assert naming == {"shaper_cake.py", "mock_api.py"}


def test_the_queue_fixture_is_on_the_pipe(firewall: CakeFirewall) -> None:
    """The refusals above rest on rules reaching the pipe through its queue."""
    assert firewall.rules["rule-1"]["target"] == DOWN_QUEUE
    assert firewall.queues[DOWN_QUEUE]["pipe"] == DOWN
