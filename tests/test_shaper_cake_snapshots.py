"""CAKE in shaper snapshots: what is captured, and what a restore does.

The two failures to avoid: reading "could not be read" as "there were no
entries", which would delete them all, and swapping the dummynet kernel module
as a side effect.
"""

from __future__ import annotations

import copy
from typing import TYPE_CHECKING, Any

import pytest

from opnsense_mcp.tools.shaper_cake import (
    CreateCakeTool,
    DeleteCakeTool,
    UpdateCakeSettingsTool,
    UpdateCakeTool,
)
from opnsense_mcp.tools.shaper_pipes import AddShaperPipeTool, DeleteShaperPipeTool
from opnsense_mcp.tools.shaper_queues import DeleteShaperQueueTool
from opnsense_mcp.tools.shaper_rules import DeleteShaperRuleTool
from opnsense_mcp.tools.shaper_snapshot import RestoreShaperSnapshotTool
from opnsense_mcp.utils import shaper_snapshot_store as store
from opnsense_mcp.utils.shaper_mutation import (
    capture_pre_mutation_snapshot,
    rules_ahead,
)
from tests.cake_firewall import DOWN_ENTRY, ENTRY_DEFAULTS
from tests.shaper_firewall import ShaperFirewall
from tests.test_shaper_write_fields import PIPE, QUEUE, RULE

if TYPE_CHECKING:
    from pathlib import Path

SECOND = "11111111-1111-4111-8111-222222222222"
NEW_QUEUE = "22222222-2222-4222-8222-333333333333"
NEW_RULE = "33333333-3333-4333-8333-444444444444"
SECOND_ENTRY = "33333333-aaaa-4aaa-8aaa-000000000002"

pytestmark = pytest.mark.asyncio


@pytest.fixture
def firewall(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ShaperFirewall:
    """A firewall whose one pipe runs CAKE, and an empty snapshot store."""
    monkeypatch.setenv("OPNSENSE_BACKUP_DIR", str(tmp_path))
    store.clear_snapshots()
    return ShaperFirewall()


def add_second(firewall: ShaperFirewall, *, entry: bool = True) -> None:
    """A second pipe, with a CAKE entry of its own."""
    firewall.pipes[SECOND] = {
        **firewall.pipes[PIPE],
        "number": "10001",
        "description": "Upload pipe",
    }
    if entry:
        firewall.entries[SECOND_ENTRY] = {**ENTRY_DEFAULTS, "pipe": SECOND}
    firewall._reload()


async def restore(firewall: ShaperFirewall, snapshot_id: str, **params: Any) -> Any:
    return await RestoreShaperSnapshotTool(firewall).execute(
        {"snapshot_id": snapshot_id, **params}
    )


async def confirmed(firewall: ShaperFirewall, snapshot_id: str, **params: Any) -> Any:
    """Ask, then repeat with the token."""
    plan = await restore(firewall, snapshot_id, **params)
    assert plan["status"] == "confirmation_required", plan
    token = plan["structured"]["confirm_token"]
    return await restore(firewall, snapshot_id, confirm=token, **params)


async def delete(tool: Any, uuid: str) -> dict[str, Any]:
    token = (await tool.execute({"uuid": uuid}))["structured"]["confirm_token"]
    done = await tool.execute({"uuid": uuid, "confirm": token})
    assert done["structured"].get("applied") is not None, done
    return done


# --- the whole chain ----------------------------------------------------------


@pytest.mark.parametrize("restart", [False, True])
async def test_a_deleted_chain_comes_back_with_every_field(
    firewall: ShaperFirewall, restart: bool
) -> None:
    before = copy.deepcopy(firewall.nodes)
    entry = dict(firewall.entries[DOWN_ENTRY])
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    await delete(DeleteCakeTool(firewall), DOWN_ENTRY)
    await delete(DeleteShaperRuleTool(firewall), RULE)
    await delete(DeleteShaperQueueTool(firewall), QUEUE)
    await delete(DeleteShaperPipeTool(firewall), PIPE)
    assert not any([*firewall.nodes.values(), firewall.entries])
    if restart:
        store.clear_snapshots()

    result = await restore(firewall, snapshot_id)

    assert result["status"] == "success", result
    assert result["structured"]["applied"] is True
    recreated = result["structured"]["recreated"]
    assert {r["uuid"] for r in recreated} == {PIPE, QUEUE, RULE, DOWN_ENTRY}
    assert all(r["uuid"] == r["snapshot_uuid"] for r in recreated)
    assert firewall.nodes == before
    assert firewall.entries == {DOWN_ENTRY: entry}
    assert list(firewall.sched) == ["10000"]


async def _delete_chain(firewall: ShaperFirewall) -> None:
    await delete(DeleteCakeTool(firewall), DOWN_ENTRY)
    await delete(DeleteShaperRuleTool(firewall), RULE)
    await delete(DeleteShaperQueueTool(firewall), QUEUE)
    await delete(DeleteShaperPipeTool(firewall), PIPE)


async def test_restoring_twice_leaves_cake_on_the_pipe_with_the_traffic(
    firewall: ShaperFirewall,
) -> None:
    """The second restore made a second chain and moved the CAKE entry to it.

    The older rule still caught the traffic, so CAKE saw none of it, and the
    answer was `applied: true`.
    """
    before = copy.deepcopy((firewall.nodes, firewall.entries, firewall.sched))
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    await _delete_chain(firewall)

    first = await restore(firewall, snapshot_id)
    store.clear_snapshots()
    second = await restore(firewall, snapshot_id)

    assert first["structured"]["applied"] is True, first
    assert second["structured"]["applied"] is True, second
    assert second["structured"]["recreated"] == []
    assert (firewall.nodes, firewall.entries, firewall.sched) == before


async def test_a_number_taken_since_is_not_used_twice(
    firewall: ShaperFirewall,
) -> None:
    """Two pipes with one number would be one dummynet pipe."""
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    newer = {**firewall.pipes[PIPE], "description": "Upload pipe"}
    await _delete_chain(firewall)
    firewall.pipes[SECOND] = newer

    for _ in range(2):
        result = await restore(firewall, snapshot_id)

        assert result["structured"]["applied"] is True, result
        assert firewall.pipes[SECOND]["number"] == "10000"
        assert firewall.pipes[PIPE]["number"] == "10001"
        assert list(firewall.sched) == ["10001"]


def _restored_by_1_4_0(firewall: ShaperFirewall) -> None:
    """What 1.4.0 left: the deleted chain under new uuids, with the CAKE entry."""
    pipe, queue, rule = (
        kind.pop(uuid)
        for kind, uuid in (
            (firewall.pipes, PIPE),
            (firewall.queues, QUEUE),
            (firewall.rules, RULE),
        )
    )
    firewall.pipes[SECOND] = pipe
    firewall.queues[NEW_QUEUE] = {**queue, "pipe": SECOND}
    firewall.rules[NEW_RULE] = {**rule, "target": NEW_QUEUE}
    firewall.entries[DOWN_ENTRY]["pipe"] = SECOND
    firewall._reload()


async def test_a_copy_left_by_1_4_0_is_reported(firewall: ShaperFirewall) -> None:
    """Its rule matches first, so the traffic goes to a pipe without CAKE."""
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    _restored_by_1_4_0(firewall)

    result = await restore(firewall, snapshot_id)

    assert firewall.entries[DOWN_ENTRY]["pipe"] == PIPE
    assert result["status"] == "warning"
    assert result["structured"]["applied"] is False
    assert result["structured"]["not_in_snapshot"] == {
        "pipes": [SECOND],
        "queues": [NEW_QUEUE],
        "rules": [NEW_RULE],
    }
    assert result["structured"]["rules_ahead"] == [
        {"rule": NEW_RULE, "restored_rule": RULE}
    ]
    assert {SECOND, NEW_QUEUE, NEW_RULE} <= {
        *firewall.pipes,
        *firewall.queues,
        *firewall.rules,
    }


@pytest.mark.parametrize(
    ("change", "ahead"),
    [
        ({}, True),
        ({"sequence": "1"}, True),
        ({"source": "any", "source_not": "0", "src_port": "any"}, True),
        ({"sequence": "9999"}, False),
        ({"enabled": "0"}, False),
        ({"interface": "opt9"}, False),
        # The restored rule is "not 192.0.2.0/24,...", which this contains.
        ({"source": "192.0.2.77"}, True),
        ({"source": "192.0.2.77", "source_not": "0"}, False),
        ({"iplen": "1600"}, True),
        ({"iplen": "64"}, False),
        ({"src_port": "1000-65535"}, True),
        ({"src_port": "2000-65535"}, False),
        ({"destination": "203.0.113.0/23,2001:db8::/16"}, True),
        ({"destination": "203.0.113.0/23"}, False),
        ({"proto": "udp"}, False),
    ],
    ids=str,
)
async def test_which_rules_take_the_traffic_of_a_restored_one(
    change: dict[str, str], ahead: bool
) -> None:
    rule = {**ShaperFirewall().rules[RULE], "enabled": "1", "sequence": "5"}
    old = {**rule, "uuid": RULE}
    new = {**rule, "uuid": NEW_RULE, "target": NEW_QUEUE, **change}

    targets = {QUEUE, NEW_QUEUE}
    found = rules_ahead([old], [old, new], targets)

    assert found == ([{"rule": NEW_RULE, "restored_rule": RULE}] if ahead else [])
    same = {**new, "target": old["target"]}
    assert rules_ahead([old], [old, same], targets) == []
    # ipfw.conf leaves out a rule whose queue or pipe is off.
    assert rules_ahead([old], [old, new], {QUEUE}) == []


PLAIN = {"source": "192.0.2.0/25", "source_not": "0", "dscp": "", "proto": "tcp"}


@pytest.mark.parametrize(
    ("restored", "extra", "ahead"),
    [
        ({"dscp": "ef"}, {"dscp": "ef,af41"}, True),
        ({"dscp": "ef,af41"}, {"dscp": "ef"}, False),
        ({"dscp": ""}, {"dscp": "ef"}, False),
        ({"proto": "tcp_ack"}, {"proto": "tcp"}, True),
        ({"proto": "tcp_ack_not"}, {"proto": "tcp_ack"}, False),
        ({}, {"source": "198.51.100.0/24", "source_not": "1"}, True),
        ({}, {"source": "192.0.2.0/28", "source_not": "1"}, False),
        ({}, {"source": "some_alias", "source_not": "1"}, False),
        (
            {"source": "192.0.2.0/24", "source_not": "1"},
            {"source": "192.0.2.0/25", "source_not": "1"},
            True,
        ),
        (
            {"source": "192.0.2.0/25", "source_not": "1"},
            {"source": "192.0.2.0/24", "source_not": "1"},
            False,
        ),
        ({"source_not": "1"}, {"source": "192.0.2.0/24"}, False),
        (
            {"interface": "lan", "interface2": "wan", "direction": "out"},
            {"interface": "wan", "interface2": "lan", "direction": "in"},
            True,
        ),
        ({"direction": ""}, {"direction": "in"}, False),
        ({"direction": "in"}, {"direction": ""}, True),
        ({"interface2": "lan"}, {"interface2": ""}, True),
        ({"interface2": ""}, {"interface2": "lan"}, False),
    ],
    ids=str,
)
async def test_coverage_follows_the_generated_ipfw_rule(
    restored: dict[str, str], extra: dict[str, str], ahead: bool
) -> None:
    base = {**ShaperFirewall().rules[RULE], **PLAIN}
    old = {**base, **restored, "uuid": RULE}
    new = {**base, **extra, "uuid": NEW_RULE, "target": NEW_QUEUE}

    assert bool(rules_ahead([old], [old, new], {QUEUE, NEW_QUEUE})) is ahead


@pytest.mark.parametrize("kind", ["pipes", "queues"])
async def test_a_copy_that_is_turned_off_takes_nothing(
    firewall: ShaperFirewall, kind: str
) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    _restored_by_1_4_0(firewall)
    for uuid in (SECOND, NEW_QUEUE):
        if uuid in getattr(firewall, kind):
            getattr(firewall, kind)[uuid]["enabled"] = "0"

    result = await restore(firewall, snapshot_id)

    assert result["structured"]["rules_ahead"] == []
    assert result["structured"]["applied"] is True, result


@pytest.mark.parametrize("rows", [[None], []], ids=["damaged", "empty"])
async def test_rules_that_cannot_be_read_back_are_not_applied(
    firewall: ShaperFirewall, monkeypatch: pytest.MonkeyPatch, rows: list[Any]
) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    send = firewall._make_request

    async def answer(method: str, endpoint: str, *args: Any, **kwargs: Any) -> Any:
        if firewall.shaper.reconfigures == 0 and firewall.writes():
            if endpoint.endswith("/search_rules"):
                return {"rows": rows, "total": len(rows)}
        return await send(method, endpoint, *args, **kwargs)

    monkeypatch.setattr(firewall, "_make_request", answer)
    result = await restore(firewall, snapshot_id)

    assert result["structured"]["applied"] is False
    assert result["structured"]["rules_ahead"] is None


async def test_a_lost_answer_to_a_first_cake_write_is_not_called_nothing(
    firewall: ShaperFirewall,
) -> None:
    for kind in (firewall.entries, firewall.rules, firewall.queues, firewall.pipes):
        kind.clear()
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.general["release_us"] = "500"
    firewall.http_errors = {"/cake/settings/set": 504}

    failed = await restore(firewall, snapshot_id)

    assert failed["status"] == "error"
    assert failed["structured"]["pending_changes"] is None


async def test_a_restore_that_deletes_still_names_the_pipes_as_unchecked(
    firewall: ShaperFirewall,
) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    add_second(firewall, entry=False)

    result = await confirmed(firewall, snapshot_id, remove_orphans=True)

    assert result["structured"]["applied"] is True, result
    assert result["structured"]["not_checked"] == [
        "pipes",
        "queues",
        "rules",
        "subtick",
    ]
    assert result["structured"]["not_in_snapshot"] == {}


async def test_a_lost_answer_to_the_first_write_is_not_called_nothing(
    firewall: ShaperFirewall,
) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.http_errors = {"/trafficshaper/settings/set_pipe": 504}

    failed = await restore(firewall, snapshot_id)

    assert failed["structured"]["applied"] is False
    assert failed["structured"]["pending_changes"] is None


async def test_a_restore_that_stops_halfway_says_what_is_saved(
    firewall: ShaperFirewall,
) -> None:
    before = copy.deepcopy((firewall.nodes, firewall.entries))
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    await _delete_chain(firewall)
    firewall.http_errors = {"/trafficshaper/settings/set_rule": 500}

    failed = await restore(firewall, snapshot_id)

    assert failed["status"] == "error"
    assert failed["structured"]["applied"] is False
    assert failed["structured"]["pending_changes"] is True
    actions = [r["action"] for r in failed["structured"]["partial_results"]]
    assert actions == ["add_pipe", "add_queue"]

    firewall.http_errors = {}
    retried = await restore(firewall, snapshot_id)

    assert retried["structured"]["applied"] is True, retried
    assert (firewall.nodes, firewall.entries) == before


@pytest.mark.parametrize(("field", "old"), [("memlimit", "8"), ("link", "ethernet")])
async def test_a_restored_value_the_kernel_did_not_take_is_not_applied(
    firewall: ShaperFirewall, field: str, old: str
) -> None:
    """With every pipe disabled the reload does nothing, and still answers ok."""
    firewall.entries[DOWN_ENTRY].update(overhead="", mpu="", framing="")
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.entries[DOWN_ENTRY][field] = old
    firewall._reload()
    firewall.kernel_stuck = True

    result = await restore(firewall, snapshot_id)

    assert result["status"] == "warning"
    assert result["structured"]["applied"] is False
    assert result["structured"]["cake_verification"]["verification"] == "mismatch"


async def test_a_changed_entry_is_put_back_and_an_equal_one_left(
    firewall: ShaperFirewall,
) -> None:
    add_second(firewall)
    entry = dict(firewall.entries[DOWN_ENTRY])
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.entries[DOWN_ENTRY].update(ecn="1", memlimit="", description="x")

    result = await restore(firewall, snapshot_id)

    assert result["structured"]["applied"] is True
    assert firewall.entries[DOWN_ENTRY] == entry
    assert [e for e in firewall.writes() if e.startswith("/cake/")] == [
        f"/cake/settings/set_pipe/{DOWN_ENTRY}"
    ]


async def test_entries_that_traded_pipes_trade_back(firewall: ShaperFirewall) -> None:
    """A pipe takes one entry, so neither can be written while the other sits."""
    add_second(firewall)
    before = copy.deepcopy(firewall.entries)
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.entries[DOWN_ENTRY]["pipe"] = SECOND
    firewall.entries[SECOND_ENTRY]["pipe"] = PIPE

    result = await restore(firewall, snapshot_id)

    assert result["status"] == "success", result
    assert firewall.entries == before
    assert result["structured"]["orphans_removed"] == 0


async def test_entries_whose_pipe_is_gone_do_not_block_a_restore(
    firewall: ShaperFirewall,
) -> None:
    for uuid in (DOWN_ENTRY, SECOND_ENTRY):
        firewall.entries[uuid] = {**ENTRY_DEFAULTS, "enabled": "0", "pipe": "gone"}
    snapshot_id = await capture_pre_mutation_snapshot(firewall)

    result = await restore(firewall, snapshot_id)

    assert result["status"] == "success", result
    assert {e["pipe"] for e in firewall.entries.values()} == {"gone"}


# --- entries created since ----------------------------------------------------


async def test_an_entry_created_since_stays_and_is_named(
    firewall: ShaperFirewall,
) -> None:
    add_second(firewall, entry=False)
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    add_second(firewall)

    result = await restore(firewall, snapshot_id)

    assert result["structured"]["cake"]["not_in_snapshot"] == [SECOND_ENTRY]
    assert SECOND_ENTRY in firewall.entries


async def test_remove_orphans_deletes_the_entry_before_its_pipe(
    firewall: ShaperFirewall,
) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    add_second(firewall)

    plan = await restore(firewall, snapshot_id, remove_orphans=True)

    assert plan["status"] == "confirmation_required"
    assert plan["structured"]["deletion_plan"] == {
        "rules": [],
        "queues": [],
        "pipes": [SECOND],
        "cake_entries": [SECOND_ENTRY],
    }
    assert SECOND_ENTRY in firewall.entries

    result = await confirmed(firewall, snapshot_id, remove_orphans=True)

    assert result["structured"]["applied"] is True, result
    assert result["structured"]["orphans_removed"] == 2
    assert (list(firewall.pipes), list(firewall.entries)) == ([PIPE], [DOWN_ENTRY])


async def test_a_token_does_not_cover_an_entry_created_after_it(
    firewall: ShaperFirewall,
) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    add_second(firewall, entry=False)
    plan = await restore(firewall, snapshot_id, remove_orphans=True)
    add_second(firewall)

    result = await restore(
        firewall,
        snapshot_id,
        remove_orphans=True,
        confirm=plan["structured"]["confirm_token"],
    )

    assert result["status"] == "error"
    assert result["structured"]["deletion_set_changed"] is True
    assert SECOND_ENTRY in firewall.entries


async def test_a_newer_entry_on_the_same_pipe_is_refused_before_any_write(
    firewall: ShaperFirewall,
) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    del firewall.entries[DOWN_ENTRY]
    firewall.entries[SECOND_ENTRY] = {**ENTRY_DEFAULTS, "pipe": PIPE}

    result = await restore(firewall, snapshot_id)

    assert result["status"] == "error"
    assert result["structured"]["error_code"] == "pipe_in_use"
    assert firewall.writes() == []

    result = await confirmed(firewall, snapshot_id, remove_orphans=True)

    assert result["status"] == "success", result
    assert list(firewall.entries) == [DOWN_ENTRY]


# --- CAKE that could not be read --------------------------------------------------


@pytest.mark.parametrize("remove_orphans", [False, True])
async def test_unreadable_at_capture_is_not_no_entries(
    firewall: ShaperFirewall, remove_orphans: bool
) -> None:
    firewall.http_errors = {"/cake/": 403}
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    cake = (store.get_snapshot(snapshot_id) or {})["cake"]
    assert cake["availability"] == "unreadable"
    assert "entries" not in cake
    firewall.http_errors = {}
    before = copy.deepcopy(firewall.entries)
    firewall.pipes[PIPE]["bandwidth"] = "1"

    result = await restore(firewall, snapshot_id, remove_orphans=remove_orphans)

    assert result["status"] == "success", result
    assert firewall.pipes[PIPE]["bandwidth"] == "850"
    assert firewall.entries == before
    assert result["structured"]["cake"]["restored"] is False
    assert "403" in result["structured"]["cake"]["reason"]
    assert any("left as it is" in hint for hint in result["hints"])


async def test_the_write_that_captured_no_cake_says_so(
    firewall: ShaperFirewall,
) -> None:
    firewall.http_errors = {"/cake/": 403}
    added = await AddShaperPipeTool(firewall).execute(
        {"description": "p", "bandwidth": 10, "apply": False}
    )

    assert added["status"] == "success"
    assert added["snapshot_persisted"] is True
    assert any("holds no CAKE settings" in hint for hint in added["hints"])


async def test_a_pipe_with_an_entry_is_not_deleted_when_cake_is_left_alone(
    firewall: ShaperFirewall,
) -> None:
    firewall.http_errors = {"/cake/": 403}
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.http_errors = {}
    add_second(firewall)

    result = await restore(firewall, snapshot_id, remove_orphans=True)

    assert result["structured"]["error_code"] == "pipe_in_use"
    assert firewall.writes() == []


async def test_unreadable_at_restore_puts_the_shaper_back_and_warns(
    firewall: ShaperFirewall,
) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.pipes[PIPE]["bandwidth"] = "1"
    firewall.http_errors = {"/cake/": 403}

    # The plugin is there but unreadable, so the reload may change the module.
    result = await confirmed(firewall, snapshot_id)

    assert firewall.pipes[PIPE]["bandwidth"] == "850"
    assert result["status"] == "warning"
    assert result["structured"]["cake"]["restored"] is False
    assert result["structured"]["applied"] is False
    verification = result["structured"]["cake_verification"]["verification"]
    assert verification == "unverified"


async def test_without_the_plugin_nothing_is_said_about_cake(
    firewall: ShaperFirewall,
) -> None:
    firewall.http_errors = {"/cake/": 404}
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.nodes["rule"].clear()

    result = await restore(firewall, snapshot_id)

    assert result["status"] == "success", result
    assert result["structured"]["applied"] is True
    assert len(firewall.rules) == 1
    assert result["hints"] == []


async def test_a_snapshot_without_cake_data_still_restores_the_shaper(
    firewall: ShaperFirewall,
) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    del store._SNAPSHOT_STORE[snapshot_id]["cake"]
    firewall.nodes["rule"].clear()
    firewall.entries[DOWN_ENTRY]["ecn"] = "1"
    firewall._reload()

    result = await restore(firewall, snapshot_id)

    assert result["structured"]["applied"] is True, result
    assert len(firewall.rules) == 1
    assert firewall.entries[DOWN_ENTRY]["ecn"] == "1"
    assert result["structured"]["cake"]["restored"] is False


# --- applied is what the kernel runs ------------------------------------------------


async def test_a_fallback_after_the_reload_is_not_applied(
    firewall: ShaperFirewall,
) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.module_reason = "dn_cake.ko was built for another kernel"

    result = await restore(firewall, snapshot_id)

    assert result["status"] == "warning"
    assert result["structured"]["reconfigure_result"] == {"status": "ok"}
    assert result["structured"]["applied"] is False
    problems = result["structured"]["cake_verification"]["problems"]
    assert [p["pipe"] for p in problems] == [PIPE]


async def test_an_orphan_still_on_cake_is_not_applied(firewall: ShaperFirewall) -> None:
    del firewall.entries[DOWN_ENTRY]
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.entries[SECOND_ENTRY] = {**ENTRY_DEFAULTS, "pipe": PIPE}
    firewall._reload()
    firewall.kernel_stuck = True

    result = await confirmed(firewall, snapshot_id, remove_orphans=True)

    assert firewall.entries == {}
    assert result["structured"]["applied"] is False


async def test_apply_false_stages_without_a_check(firewall: ShaperFirewall) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    result = await restore(firewall, snapshot_id, apply=False)

    assert result["structured"]["applied"] is False
    assert "cake_verification" not in result["structured"]
    assert firewall.shaper.reconfigures == 0


# --- sub-tick -------------------------------------------------------------------------


@pytest.mark.parametrize(("then", "now"), [("0", "1"), ("1", "0")])
async def test_subtick_is_reported_and_not_restored(
    firewall: ShaperFirewall, then: str, now: str
) -> None:
    firewall.general["subtick"] = then
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.general.update(subtick=now, release_us="500", keep_tag="1")
    firewall._reload()
    loaded = firewall.fork_loaded
    assert loaded is (now == "1")

    result = await restore(firewall, snapshot_id)

    assert firewall.general["subtick"] == now
    assert firewall.fork_loaded is loaded
    # The others do not decide which module is loaded.
    assert (firewall.general["release_us"], firewall.general["keep_tag"]) == (
        "250",
        "0",
    )
    assert result["status"] == "warning"
    assert result["structured"]["cake"]["not_restored"] == {
        "subtick": {"snapshot": then == "1", "current": now == "1"}
    }


async def test_the_scope_is_not_restored_either(firewall: ShaperFirewall) -> None:
    """With sub-tick on and no entry, scope alone decides whether it loads."""
    firewall.entries.clear()
    firewall.general.update(subtick="1", subtick_scope="all")
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.general["subtick_scope"] = "cake"
    firewall._reload()
    assert firewall.fork_loaded is False

    result = await restore(firewall, snapshot_id)

    assert firewall.fork_loaded is False
    assert list(result["structured"]["cake"]["not_restored"]) == ["subtick_scope"]


async def test_an_entry_that_would_load_the_fork_needs_a_token(
    firewall: ShaperFirewall,
) -> None:
    firewall.general["subtick"] = "1"
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.entries.clear()
    firewall._reload()
    assert firewall.fork_loaded is False

    plan = await restore(firewall, snapshot_id)

    assert plan["status"] == "confirmation_required"
    assert plan["structured"]["dummynet_module_change"] == "load"
    assert plan["structured"]["delete_count"] == 0
    assert firewall.writes() == []

    result = await confirmed(firewall, snapshot_id)

    assert result["structured"]["applied"] is True, result
    assert firewall.fork_loaded is True
    assert result["structured"]["cake"]["dummynet_module_change"] == "load"


async def test_removing_the_last_entry_that_needs_the_fork_names_the_unload(
    firewall: ShaperFirewall,
) -> None:
    firewall.general["subtick"] = "1"
    firewall.entries.clear()
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.entries[SECOND_ENTRY] = {**ENTRY_DEFAULTS, "pipe": PIPE}
    firewall._reload()
    assert firewall.fork_loaded is True

    plan = await restore(firewall, snapshot_id, remove_orphans=True)

    assert plan["structured"]["dummynet_module_change"] == "unload"


async def test_a_fork_held_after_a_crash_needs_no_token(
    firewall: ShaperFirewall,
) -> None:
    """The reload will not load it, so there is no change to confirm."""
    firewall.fork_reason, firewall.fork_held = "held after a panic", True
    firewall.general["subtick"] = "1"
    firewall._reload()
    snapshot_id = await capture_pre_mutation_snapshot(firewall)

    result = await restore(firewall, snapshot_id)

    assert result["status"] == "success", result


# --- the CAKE tools hand out a snapshot ---------------------------------------------------


async def test_every_cake_write_returns_a_snapshot_that_undoes_it(
    firewall: ShaperFirewall,
) -> None:
    before = copy.deepcopy(firewall.entries)
    updated = await UpdateCakeTool(firewall).execute({"uuid": DOWN_ENTRY, "ecn": True})
    assert updated["structured"]["previous"]["ecn"] is False
    assert firewall.entries != before
    await restore(firewall, updated["snapshot_id"])
    assert firewall.entries == before

    deleted = await delete(DeleteCakeTool(firewall), DOWN_ENTRY)
    assert deleted["structured"]["previous"]["uuid"] == DOWN_ENTRY
    await restore(firewall, deleted["snapshot_id"])
    assert firewall.entries == before

    settings = await UpdateCakeSettingsTool(firewall).execute({"release_us": 900})
    assert settings["structured"]["previous"]["release_us"] == 250
    await restore(firewall, settings["snapshot_id"])
    assert firewall.general["release_us"] == "250"

    add_second(firewall, entry=False)
    firewall.rules.clear()
    created = await CreateCakeTool(firewall).execute({"pipe": SECOND})
    await confirmed(firewall, created["snapshot_id"], remove_orphans=True)
    assert firewall.entries == before
