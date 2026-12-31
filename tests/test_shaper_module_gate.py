"""No shaper write may change the dummynet kernel module without a confirm token.

Every reload runs the os-cake wrapper, which loads dummynet-st (a beta module
that can crash the firewall) or brings the stock one back whenever the stored
settings call for it. So any write that ends in a reload can do it, not only the
one that turns sub-tick on. A change of module also flushes every pipe.
"""

from __future__ import annotations

import copy
from typing import TYPE_CHECKING, Any

import pytest

from opnsense_mcp.fastmcp_server import build_shaper_tools
from opnsense_mcp.utils import shaper_snapshot_store as store
from opnsense_mcp.utils import shaper_write_helpers
from opnsense_mcp.utils.api import RequestError
from opnsense_mcp.utils.registry import build_tools
from opnsense_mcp.utils.shaper_mutation import capture_pre_mutation_snapshot
from opnsense_mcp.utils.tool_groups import build_groups
from tests.cake_firewall import DOWN_ENTRY, ENTRY_DEFAULTS
from tests.shaper_firewall import ShaperFirewall
from tests.test_shaper_write_fields import PIPE, QUEUE, RULE

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

SECOND = "11111111-1111-4111-8111-222222222222"

pytestmark = pytest.mark.asyncio


@pytest.fixture
def firewall(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ShaperFirewall:
    """CAKE on the one pipe, on the stock module; sub-tick is off."""
    monkeypatch.setenv("OPNSENSE_BACKUP_DIR", str(tmp_path))
    store.clear_snapshots()
    shaper_write_helpers._delete_tokens.clear()
    return ShaperFirewall()


async def call(client: Any, action: str, **params: Any) -> dict[str, Any]:
    """Run one action through the exposed `shaper` group."""
    group = build_groups(build_tools(client, extra=build_shaper_tools(client)))
    return await group["shaper"].execute({"action": action, **params})


def add_pipe(firewall: ShaperFirewall, **fields: str) -> None:
    """A second pipe without a CAKE entry."""
    firewall.pipes[SECOND] = {
        **firewall.pipes[PIPE],
        "number": "10001",
        "description": "Upload pipe",
        **fields,
    }


# --- what brings the firewall to the brink of a change -----------------------------


def _idle(firewall: ShaperFirewall) -> None:
    """Sub-tick on, with no entry that needs it."""
    firewall.entries.clear()
    firewall.general["subtick"] = "1"
    firewall._reload()


def _entry_off(firewall: ShaperFirewall) -> None:
    firewall.entries[DOWN_ENTRY]["enabled"] = "0"
    firewall.general["subtick"] = "1"
    firewall._reload()


def _fork(firewall: ShaperFirewall) -> None:
    firewall.general["subtick"] = "1"
    firewall._reload()


def _masked(firewall: ShaperFirewall) -> None:
    firewall.pipes[PIPE]["mask"] = "src-ip"
    _fork(firewall)


def _all_pipes_off(firewall: ShaperFirewall) -> None:
    firewall.entries.clear()
    firewall.pipes[PIPE]["enabled"] = "0"
    firewall.general.update(subtick="1", subtick_scope="all")
    firewall.fork_loaded = False


def _scope_all_idle(firewall: ShaperFirewall) -> None:
    firewall.entries.clear()
    firewall.general.update(subtick="1", subtick_scope="cake")
    firewall._reload()


def _staged_on(firewall: ShaperFirewall) -> None:
    """Sub-tick stored with apply=false, or in the GUI without Apply."""
    firewall.general["subtick"] = "1"


def _staged_off(firewall: ShaperFirewall) -> None:
    _fork(firewall)
    firewall.general["subtick"] = "0"


def _upgraded(firewall: ShaperFirewall) -> None:
    """A dummynet-st package upgrade: the next reload replaces the module."""
    _fork(firewall)
    firewall.fork_current = False


def _unusable(firewall: ShaperFirewall) -> None:
    """Loaded, but its package no longer matches the kernel: stock comes back."""
    _fork(firewall)
    firewall.fork_reason = "dummynet-st is built for FreeBSD 15.0"


CASES = [
    pytest.param(
        lambda f: None, "update_cake_settings", {"subtick": True}, "load", id="subtick"
    ),
    pytest.param(
        _fork, "update_cake_settings", {"subtick": False}, "unload", id="subtick-off"
    ),
    pytest.param(
        _scope_all_idle,
        "update_cake_settings",
        {"subtick_scope": "all"},
        "load",
        id="scope",
    ),
    pytest.param(_idle, "create_cake", {"pipe": PIPE}, "load", id="create-cake"),
    pytest.param(
        _entry_off,
        "update_cake",
        {"uuid": DOWN_ENTRY, "enabled": True},
        "load",
        id="enable-cake",
    ),
    pytest.param(
        _fork,
        "update_cake",
        {"uuid": DOWN_ENTRY, "enabled": False},
        "unload",
        id="disable-cake",
    ),
    pytest.param(
        _fork, "update_pipe", {"uuid": PIPE, "mask": "src-ip"}, "unload", id="mask"
    ),
    pytest.param(
        _masked, "update_pipe", {"uuid": PIPE, "mask": "none"}, "load", id="unmask"
    ),
    pytest.param(
        _all_pipes_off,
        "create_pipe",
        {"description": "p", "bandwidth": 10},
        "load",
        id="create-pipe",
    ),
    pytest.param(
        _all_pipes_off,
        "toggle_pipe",
        {"uuid": PIPE, "enabled": True},
        "load",
        id="toggle-pipe",
    ),
    pytest.param(_all_pipes_off, "toggle_pipe", {"uuid": PIPE}, "load", id="flip-pipe"),
    pytest.param(
        _all_pipes_off,
        "apply_preset",
        {"download_mbit": 100, "upload_mbit": 20},
        "load",
        id="preset",
    ),
    pytest.param(_staged_on, "apply", {}, "load", id="apply"),
    pytest.param(_staged_off, "apply", {}, "unload", id="apply-off"),
    pytest.param(_upgraded, "apply", {}, "reload", id="upgraded"),
    pytest.param(_unusable, "apply", {}, "unload", id="unusable"),
    # A write that has nothing to do with CAKE still makes the staged change live.
    pytest.param(
        _staged_on, "update_queue", {"uuid": QUEUE, "weight": 50}, "load", id="queue"
    ),
    pytest.param(
        _staged_on,
        "create_queue",
        {"pipe_uuid": PIPE, "description": "q"},
        "load",
        id="create-queue",
    ),
    pytest.param(
        _staged_on, "toggle_queue", {"uuid": QUEUE}, "load", id="toggle-queue"
    ),
    pytest.param(
        _staged_on, "update_rule", {"uuid": RULE, "sequence": 9}, "load", id="rule"
    ),
    pytest.param(
        _staged_on,
        "create_rule",
        {"interface": "wan", "target_uuid": QUEUE, "description": "r"},
        "load",
        id="create-rule",
    ),
    pytest.param(_staged_on, "toggle_rule", {"uuid": RULE}, "load", id="toggle-rule"),
]


@pytest.mark.parametrize(("setup", "action", "params", "change"), CASES)
async def test_a_write_that_changes_the_module_asks_first(
    firewall: ShaperFirewall,
    setup: Callable[[ShaperFirewall], None],
    action: str,
    params: dict[str, Any],
    change: str,
) -> None:
    setup(firewall)
    stored = copy.deepcopy((firewall.nodes, firewall.entries, firewall.general))
    swaps, sched = firewall.module_swaps, dict(firewall.sched)

    asked = await call(firewall, action, **params)
    guessed = await call(firewall, action, **params, confirm="guess")

    for answer in (asked, guessed):
        assert answer["status"] == "confirmation_required", answer
        assert answer["structured"]["dummynet_module_change"] == change
        assert answer["structured"]["applied"] is False
        assert "dummynet" in answer["summary"]
        assert "every pipe" in answer["summary"]
    assert (firewall.nodes, firewall.entries, firewall.general) == stored
    assert (firewall.module_swaps, firewall.sched) == (swaps, sched)
    assert firewall.shaper.reconfigures == 0

    token = guessed["structured"]["confirm_token"]
    done = await call(firewall, action, **params, confirm=token)

    assert done["status"] in ("success", "warning"), done
    assert done["structured"]["dummynet_module_change"] == change
    assert firewall.module_swaps == swaps + 1
    # Single use, and the module is as wanted now.
    await call(firewall, action, **params, confirm=token)
    assert firewall.module_swaps == swaps + 1


async def test_the_token_covers_only_the_write_it_was_given_for(
    firewall: ShaperFirewall,
) -> None:
    asked = await call(firewall, "update_cake_settings", subtick=True)
    token = asked["structured"]["confirm_token"]

    other = await call(
        firewall, "update_cake_settings", subtick=True, keep_tag=True, confirm=token
    )

    assert other["status"] == "confirmation_required"
    assert firewall.general["subtick"] == "0"


async def test_the_token_of_a_delete_does_not_cover_a_module_change_after_it(
    firewall: ShaperFirewall,
) -> None:
    asked = await call(firewall, "delete_rule", uuid=RULE)
    assert "dummynet_module_change" not in asked["structured"]
    _staged_on(firewall)

    result = await call(
        firewall, "delete_rule", uuid=RULE, confirm=asked["structured"]["confirm_token"]
    )

    assert result["status"] == "confirmation_required"
    assert result["structured"]["dummynet_module_change"] == "load"
    assert RULE in firewall.rules


@pytest.mark.parametrize(
    ("setup", "action", "params", "change"),
    [
        (_fork, "delete_cake", {"uuid": DOWN_ENTRY}, "unload"),
        (_staged_on, "delete_rule", {"uuid": RULE}, "load"),
        (_staged_on, "delete_queue", {"uuid": QUEUE}, "load"),
        (_staged_on, "flushreload", {}, "load"),
    ],
    ids=lambda v: v if isinstance(v, str) else "",
)
async def test_an_existing_confirmation_names_the_module_change(
    firewall: ShaperFirewall,
    setup: Callable[[ShaperFirewall], None],
    action: str,
    params: dict[str, Any],
    change: str,
) -> None:
    setup(firewall)
    asked = await call(firewall, action, **params)

    assert asked["status"] == "confirmation_required"
    assert asked["structured"]["dummynet_module_change"] == change
    assert "every pipe" in asked["summary"]


async def test_deleting_the_last_pipe_names_the_unload(
    firewall: ShaperFirewall,
) -> None:
    firewall.entries.clear()
    firewall.queues.clear()
    firewall.rules.clear()
    firewall.general.update(subtick="1", subtick_scope="all")
    firewall._reload()
    assert firewall.fork_loaded is True

    asked = await call(firewall, "delete_pipe", uuid=PIPE)

    assert asked["structured"]["dummynet_module_change"] == "unload"


# --- calls that change nothing about the module keep working as before ---------------


@pytest.mark.parametrize(
    ("action", "params"),
    [
        ("update_cake", {"uuid": DOWN_ENTRY, "ecn": True}),
        ("update_cake", {"uuid": DOWN_ENTRY, "enabled": False}),
        ("update_pipe", {"uuid": PIPE, "bandwidth": 500}),
        ("update_pipe", {"uuid": PIPE, "mask": "src-ip"}),
        ("toggle_pipe", {"uuid": PIPE}),
        ("update_queue", {"uuid": QUEUE, "weight": 50}),
        ("toggle_rule", {"uuid": RULE}),
        ("apply", {}),
    ],
    ids=str,
)
@pytest.mark.parametrize("plugin", [True, False], ids=["os-cake", "no-plugin"])
async def test_no_token_without_a_module_change(
    firewall: ShaperFirewall, plugin: bool, action: str, params: dict[str, Any]
) -> None:
    if not plugin:
        if "cake" in action:
            pytest.skip("needs the plugin")
        firewall.http_errors = {"/cake/": 404}

    result = await call(firewall, action, **params)

    assert result["status"] in ("success", "warning"), result
    assert "dummynet_module_change" not in result["structured"]
    assert firewall.module_swaps == 0


async def test_the_fork_staying_loaded_needs_no_token(firewall: ShaperFirewall) -> None:
    _fork(firewall)
    result = await call(firewall, "update_cake_settings", release_us=500)

    assert result["structured"]["applied"] is True, result
    assert firewall.module_swaps == 1  # _fork's own


async def test_a_module_held_out_after_a_crash_needs_no_token(
    firewall: ShaperFirewall,
) -> None:
    firewall.fork_reason, firewall.fork_held = "held after a panic", True
    result = await call(firewall, "update_cake_settings", subtick=True)

    assert result["status"] == "warning"
    assert firewall.module_swaps == 0


async def test_apply_false_stores_and_says_what_the_next_reload_does(
    firewall: ShaperFirewall,
) -> None:
    result = await call(firewall, "update_cake_settings", subtick=True, apply=False)

    assert result["status"] == "success"
    assert firewall.general["subtick"] == "1"
    assert firewall.module_swaps == 0
    assert result["structured"]["dummynet_module_change"] == "load"
    assert any("next reload" in hint for hint in result["hints"])

    later = await call(firewall, "apply")
    assert later["status"] == "confirmation_required"


# --- when it cannot be told ---------------------------------------------------------


async def test_unreadable_cake_settings_ask_rather_than_guess(
    firewall: ShaperFirewall,
) -> None:
    """HTTP 403 means the plugin is there, so the reload can change the module."""
    _staged_on(firewall)
    firewall.http_errors = {"/cake/": 403}

    asked = await call(firewall, "update_pipe", uuid=PIPE, bandwidth=500)

    assert asked["status"] == "confirmation_required"
    assert asked["structured"]["dummynet_module_change"] == "unknown"
    assert "403" in asked["summary"]
    assert firewall.pipes[PIPE]["bandwidth"] == "850"


@pytest.mark.parametrize("subtick", ["0", "1"])
async def test_an_unreadable_status_asks(
    firewall: ShaperFirewall, subtick: str
) -> None:
    """With sub-tick off, the fork may still be loaded from before."""
    firewall.general["subtick"] = subtick
    firewall.status_answer = {"status": "failed"}
    asked = await call(firewall, "update_queue", uuid=QUEUE, weight=50)

    assert asked["status"] == "confirmation_required"
    assert asked["structured"]["dummynet_module_change"] == "unknown"
    assert firewall.shaper.reconfigures == 0


async def test_a_status_without_the_loaded_module_asks(
    firewall: ShaperFirewall,
) -> None:
    firewall.status_answer = {"status": "ok", "schedulers": [], "subtick": {}}
    asked = await call(firewall, "update_queue", uuid=QUEUE, weight=50)

    assert asked["status"] == "confirmation_required"
    assert asked["structured"]["dummynet_module_change"] == "unknown"


async def test_flushreload_does_not_trust_an_empty_kernel(
    firewall: ShaperFirewall, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After a failed reload no pipe runs, but the generated rules can hold one."""
    firewall.entries.clear()
    firewall.general.update(subtick="1", subtick_scope="all")
    firewall.pipes[PIPE]["enabled"] = "0"
    monkeypatch.setattr(firewall, "_statistics", lambda: {"items": []})

    asked = await call(firewall, "flushreload")

    assert asked["structured"]["dummynet_module_change"] == "unknown"


async def test_apply_finds_a_cake_scheduler_that_stayed(
    firewall: ShaperFirewall,
) -> None:
    firewall.entries[DOWN_ENTRY]["enabled"] = "0"  # stored with apply=false
    firewall.kernel_stuck = True

    done = await call(firewall, "apply")

    assert firewall.sched
    assert done["structured"]["applied"] is False


async def test_flushreload_counts_the_pipes_of_the_last_apply(
    firewall: ShaperFirewall,
) -> None:
    """It loads the last generated rules, but the settings stored now."""
    firewall.entries.clear()
    firewall.general.update(subtick="1", subtick_scope="all")
    firewall.pipes[PIPE]["enabled"] = "0"  # stored, not applied

    asked = await call(firewall, "flushreload")

    assert asked["structured"]["dummynet_module_change"] == "unknown"


async def test_the_retry_token_does_not_cover_an_unload(
    firewall: ShaperFirewall,
) -> None:
    firewall.general["subtick"] = "1"
    firewall.fork_held, firewall.fork_reason = True, "a boot ended in a panic"
    asked = await call(firewall, "cake_retry")
    assert asked["structured"]["dummynet_module_change"] == "load"

    firewall.fork_held, firewall.fork_reason = False, ""
    _staged_off(firewall)
    again = await call(
        firewall, "cake_retry", confirm=asked["structured"]["confirm_token"]
    )

    assert again["status"] == "confirmation_required"
    assert again["structured"]["dummynet_module_change"] == "unload"


async def test_apply_checks_a_staged_release_interval(
    firewall: ShaperFirewall,
) -> None:
    """The fork stays loaded for all pipes, with no CAKE entry to look at."""
    firewall.entries.clear()
    firewall.general.update(subtick="1", subtick_scope="all")
    firewall._reload()
    firewall.general["release_us"] = "500"
    firewall.kernel_stuck = True

    done = await call(firewall, "apply")

    assert done["structured"]["applied"] is False


async def test_a_restore_of_general_settings_alone_is_checked(
    firewall: ShaperFirewall,
) -> None:
    firewall.entries.clear()
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.general["release_us"] = "500"

    result = await call(firewall, "restore_snapshot", snapshot_id=snapshot_id)

    assert result["structured"]["applied"] is False
    assert result["structured"]["cake_verification"]["not_checked"] == ["release_us"]


# --- applied after a confirmed change -------------------------------------------------


async def test_a_confirmed_load_that_falls_back_is_not_applied(
    firewall: ShaperFirewall,
) -> None:
    _staged_on(firewall)
    asked = await call(firewall, "apply")
    firewall.kernel_stuck = True

    done = await call(firewall, "apply", confirm=asked["structured"]["confirm_token"])

    assert done["status"] == "warning"
    assert done["structured"]["applied"] is False
    assert "dummynet-st" in done["structured"]["cake_verification"]["reason"]


async def test_apply_reports_a_pipe_that_fell_off_cake(
    firewall: ShaperFirewall,
) -> None:
    firewall.module_reason = "cake-kmod is not installed"
    done = await call(firewall, "apply")

    assert done["structured"]["reconfigure_result"] == {"status": "ok"}
    assert done["structured"]["applied"] is False


# --- where the token is ------------------------------------------------------------------


async def test_the_token_is_at_the_top_level_as_in_every_other_tool(
    firewall: ShaperFirewall,
) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    add_pipe(firewall)
    firewall.entries["33333333-aaaa-4aaa-8aaa-000000000002"] = {
        **ENTRY_DEFAULTS,
        "pipe": SECOND,
    }
    answers = [
        await call(firewall, "delete_pipe", uuid=PIPE),
        await call(firewall, "delete_queue", uuid=QUEUE),
        await call(firewall, "delete_rule", uuid=RULE),
        await call(firewall, "delete_cake", uuid=DOWN_ENTRY),
        await call(firewall, "cake_retry"),
        await call(firewall, "flushreload"),
        await call(firewall, "update_cake_settings", subtick=True),
        await call(
            firewall, "restore_snapshot", snapshot_id=snapshot_id, remove_orphans=True
        ),
    ]
    for answer in answers:
        assert answer["status"] == "confirmation_required"
        assert answer["confirm_token"] == answer["structured"]["confirm_token"]
    assert "confirm_token" not in await call(firewall, "list_pipes")


# --- CAKE after a write that is not about CAKE ------------------------------------------

PLAIN = [
    ("update_pipe", {"uuid": PIPE, "bandwidth": 500}),
    ("create_pipe", {"description": "p", "bandwidth": 10}),
    ("update_queue", {"uuid": QUEUE, "weight": 50}),
    ("update_rule", {"uuid": RULE, "sequence": 9}),
    ("toggle_rule", {"uuid": RULE}),
    ("delete_rule", {"uuid": RULE}),
    ("apply_preset", {"download_mbit": 100, "upload_mbit": 20}),
    ("flushreload", {}),
]


async def confirmed(client: Any, action: str, **params: Any) -> dict[str, Any]:
    """Run an action, and repeat it with the token if it asks for one."""
    answer = await call(client, action, **params)
    if answer["status"] != "confirmation_required":
        return answer
    return await call(client, action, **params, confirm=answer["confirm_token"])


@pytest.mark.parametrize(("action", "params"), PLAIN, ids=lambda v: str(v)[:16])
async def test_a_plain_write_reports_cake_falling_back(
    firewall: ShaperFirewall, action: str, params: dict[str, Any]
) -> None:
    firewall.module_reason = "cake-kmod is not installed"
    done = await confirmed(firewall, action, **params)

    assert firewall.sched == {}
    assert done["status"] == "warning"
    assert done["structured"]["applied"] is False
    assert done["structured"]["cake_verification"]["verification"] == "mismatch"


@pytest.mark.parametrize(("action", "params"), PLAIN, ids=lambda v: str(v)[:16])
async def test_a_plain_write_with_cake_intact_is_applied(
    firewall: ShaperFirewall, action: str, params: dict[str, Any]
) -> None:
    done = await confirmed(firewall, action, **params)

    assert done["structured"]["applied"] is True, done
    assert done["structured"]["cake_verification"]["verification"] == "confirmed"


@pytest.mark.parametrize("damage", ["status-404", "rows", "warnings"])
async def test_an_unreadable_check_after_the_write_is_not_applied(
    firewall: ShaperFirewall, monkeypatch: pytest.MonkeyPatch, damage: str
) -> None:
    """The write is done by then, so nothing may raise or pass for no plugin."""
    send = firewall._make_request

    async def answer(method: str, endpoint: str, *args: Any, **kwargs: Any) -> Any:
        if firewall.shaper.reconfigures:
            if damage == "status-404" and endpoint == "/cake/service/status":
                raise RequestError("HTTP 404: Endpoint not found")
            if damage == "rows" and endpoint.endswith("/search_pipes"):
                return {"rows": [None], "total": 1}
            if damage == "warnings" and endpoint == "/cake/service/status":
                return {**firewall._status(), "warnings": True}
        return await send(method, endpoint, *args, **kwargs)

    monkeypatch.setattr(firewall, "_make_request", answer)
    done = await call(firewall, "update_rule", uuid=RULE, sequence=9)

    assert done["status"] == "warning"
    assert done["structured"]["applied"] is False
    assert done["structured"]["cake_verification"]["verification"] == "unverified"


async def test_a_mask_that_takes_cake_off_is_not_applied(
    firewall: ShaperFirewall,
) -> None:
    done = await call(firewall, "update_pipe", uuid=PIPE, mask="src-ip")

    assert firewall.sched == {}
    assert done["structured"]["applied"] is False
    problems = done["structured"]["cake_verification"]["problems"]
    assert [p["pipe"] for p in problems] == [PIPE]


async def test_turning_a_pipe_off_is_not_a_cake_fault(
    firewall: ShaperFirewall,
) -> None:
    add_pipe(firewall)
    done = await call(firewall, "toggle_pipe", uuid=PIPE, enabled=False)

    assert firewall.sched == {}
    assert done["structured"]["applied"] is True, done


async def test_a_module_that_was_not_checked_is_named(
    firewall: ShaperFirewall,
) -> None:
    """A fork held out does not turn an unrelated write into a warning."""
    firewall.general["subtick"] = "1"
    firewall.fork_held, firewall.fork_reason = True, "a boot ended in a panic"
    done = await call(firewall, "update_rule", uuid=RULE, sequence=9)

    assert done["structured"]["applied"] is True, done
    assert "subtick" in done["structured"]["not_checked"]


async def test_a_status_without_usable_asks(firewall: ShaperFirewall) -> None:
    _fork(firewall)
    status = firewall._status()
    del status["subtick"]["usable"]
    firewall.status_answer = status

    asked = await call(firewall, "update_rule", uuid=RULE, sequence=9)

    assert asked["status"] == "confirmation_required"
    assert asked["structured"]["dummynet_module_change"] == "unknown"


async def test_apply_reports_a_deleted_pipe_the_kernel_still_holds(
    firewall: ShaperFirewall, monkeypatch: pytest.MonkeyPatch
) -> None:
    add_pipe(firewall)
    held = firewall._statistics()
    next(i for i in held["items"] if i.get("uuid") == SECOND)["uuid"] = ""
    del firewall.pipes[SECOND]  # deleted with apply=false
    monkeypatch.setattr(firewall, "_statistics", lambda: held)

    done = await call(firewall, "apply")

    assert done["structured"]["applied"] is False
    assert done["structured"]["orphaned_kernel_pipes"] == ["10001"]
