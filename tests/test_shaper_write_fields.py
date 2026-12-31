"""Shaper writes keep the stored fields the caller did not change (#170).

The fake below follows the OPNsense 26.7.11 model and controllers rather than
the shapes our normalizers expect: ``get_*`` renders option and list fields as
``{key: {value, selected}}``, ``search_*`` renders the same fields as
comma-joined strings, ``set_*`` ignores keys the model does not have, and a
value the model refuses fails the whole write.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest

from opnsense_mcp.tools.shaper_pipes import (
    AddShaperPipeTool,
    DeleteShaperPipeTool,
    GetShaperPipeTool,
    ListShaperPipesTool,
    SetShaperPipeTool,
    ToggleShaperPipeTool,
)
from opnsense_mcp.tools.shaper_presets import ApplyShaperPresetTool
from opnsense_mcp.tools.shaper_queues import (
    AddShaperQueueTool,
    DeleteShaperQueueTool,
    GetShaperQueueTool,
    SetShaperQueueTool,
    ToggleShaperQueueTool,
)
from opnsense_mcp.tools.shaper_rules import (
    AddShaperRuleTool,
    DeleteShaperRuleTool,
    GetShaperRuleTool,
    ListShaperRulesTool,
    SetShaperRuleTool,
    ToggleShaperRuleTool,
)
from opnsense_mcp.tools.shaper_snapshot import RestoreShaperSnapshotTool
from opnsense_mcp.utils.api import RequestError
from opnsense_mcp.utils.shaper_mutation import (
    capture_pre_mutation_snapshot,
    plan_orphan_removal,
)
from opnsense_mcp.utils.shaper_normalize import normalize_rule
from opnsense_mcp.utils.shaper_serialize import (
    flatten_gui_post_body,
    merge_flat_into_rule_api_post,
)
from opnsense_mcp.utils.shaper_snapshot_store import clear_snapshots, get_snapshot
from tests.shaper_model import MODEL

PIPE = "11111111-1111-4111-8111-111111111111"
QUEUE = "22222222-2222-4222-8222-222222222222"
RULE = "33333333-3333-4333-8333-333333333333"

# Interfaces are the firewall's own, so the model does not list them.
OPTIONS: dict[tuple[str, str], tuple[str, ...]] = {
    (kind, name): field.options if field.required else ("", *field.options)
    for kind, fields in MODEL.items()
    for name, field in fields.items()
    if field.options
} | {
    ("rule", "interface"): ("lan", "opt1", "wan"),
    ("rule", "interface2"): ("", "lan", "opt1", "wan"),
}
MULTIPLE = {
    (k, n) for k, fields in MODEL.items() for n, f in fields.items() if f.multiple
}
AS_LIST = {
    (k, n) for k, fields in MODEL.items() for n, f in fields.items() if f.as_list
}
STORED: dict[str, dict[str, str]] = {
    "pipe": {
        "number": "10000",
        "enabled": "1",
        "bandwidth": "850",
        "bandwidthMetric": "Mbit",
        "queue": "50",
        "mask": "src-ip6",
        "buckets": "128",
        "scheduler": "fq_codel",
        "codel_enable": "0",
        "codel_target": "5",
        "codel_interval": "100",
        "codel_ecn_enable": "1",
        "pie_enable": "0",
        "fqcodel_quantum": "1514",
        "fqcodel_limit": "10240",
        "fqcodel_flows": "1024",
        "origin": "TrafficShaper",
        "delay": "7",
        "description": "Download pipe",
    },
    "queue": {
        "number": "10000",
        "enabled": "1",
        "pipe": PIPE,
        "weight": "100",
        "mask": "dst-ip6",
        "buckets": "64",
        "codel_enable": "1",
        "codel_target": "5",
        "codel_interval": "100",
        "codel_ecn_enable": "1",
        "pie_enable": "0",
        "description": "Download queue",
        "origin": "TrafficShaper",
    },
    "rule": {
        "enabled": "1",
        "sequence": "3",
        "interface": "wan",
        "interface2": "lan",
        "proto": "tcp",
        "iplen": "1500",
        "source": "192.0.2.0/24,198.51.100.7",
        "source_not": "1",
        "src_port": "1024-65535",
        "destination": "203.0.113.0/24,2001:db8::/32",
        "destination_not": "0",
        "dst_port": "https",
        "dscp": "ef,af41,cs5",
        "direction": "",
        "target": QUEUE,
        "description": "Download rule",
        "origin": "TrafficShaper",
    },
}
UUIDS = {"pipe": PIPE, "queue": QUEUE, "rule": RULE}
DEFAULTS = {
    kind: {name: field.default for name, field in fields.items()}
    for kind, fields in MODEL.items()
}


class FakeFirewall:
    """The traffic shaper settings API, as the 26.7.11 controllers behave."""

    def __init__(self) -> None:
        self.nodes = {kind: {UUIDS[kind]: dict(STORED[kind])} for kind in STORED}
        self.writes: list[tuple[str, dict[str, Any]]] = []
        self.reconfigures = 0
        self.disabled: set[str] = set()

    def _options(self, kind: str, field: str) -> tuple[str, ...] | None:
        if (kind, field) == ("queue", "pipe"):
            return tuple(self.nodes["pipe"])
        if (kind, field) == ("rule", "target"):
            return (*self.nodes["pipe"], *self.nodes["queue"])
        options = OPTIONS.get((kind, field))
        if options is not None and field.startswith("interface"):
            return tuple(key for key in options if key not in self.disabled)
        return options

    def _get(self, kind: str, uuid: str) -> dict[str, Any]:
        """``getNodes()``: option and list fields as selection maps."""
        node: dict[str, Any] = {}
        for field, stored in self.nodes[kind][uuid].items():
            options = self._options(kind, field)
            if (kind, field) in AS_LIST:
                options = tuple(stored.split(","))
            if options is None:
                node[field] = stored
                continue
            chosen = stored.split(",") if (kind, field) in MULTIPLE else [stored]
            if (kind, field) in AS_LIST:
                chosen = stored.split(",")
            node[field] = {
                key: {"value": key or "blank", "selected": int(key in chosen)}
                for key in options
            }
        return node

    def _store(self, kind: str, uuid: str, base: dict[str, str], post: Any) -> None:
        """``setNodes()`` then validation; nothing is kept if a value is refused."""
        node = base | {k: v for k, v in post.items() if k in base}
        for field, value in node.items():
            if isinstance(value, (dict, list)):
                raise TypeError(
                    f"Invalid input type for {field}: expected a single value"
                )
        for field, value in node.items():
            assert isinstance(value, str), f"{kind}.{field} posted as {value!r}"
            model = MODEL[kind][field]
            if not value and model.required:
                raise RuntimeError(f"{kind}.{field}: a value is required")
            options = self._options(kind, field)
            many = (kind, field) in MULTIPLE
            for key in value.split(",") if many else [value]:
                if key and options is not None and key not in options:
                    raise RuntimeError(f"{kind}.{field}: {key!r} not in list")
            if value and model.minimum is not None:
                high = float("inf") if model.maximum is None else model.maximum
                if not model.minimum <= int(value) <= high:
                    raise RuntimeError(f"{kind}.{field}: {value} out of range")
        if node.get("codel_enable") == node.get("pie_enable") == "1":
            raise RuntimeError("CoDel and PIE can not be combined.")
        self.nodes[kind][uuid] = node

    async def _make_request(
        self, method: str, endpoint: str, **kwargs: Any
    ) -> dict[str, Any]:
        parts = endpoint.strip("/").split("/")
        if parts[0] == "cake":
            raise RequestError("HTTP 404: Endpoint not found")
        if "interfaces" in parts:
            return {"total": 0, "rowCount": 0, "rows": []}
        if parts[1] == "service":
            self.reconfigures += parts[2] == "reconfigure"
            if parts[2] == "statistics":
                items = [
                    {"type": "pipe", "uuid": uuid, "pipe": pipe["number"]}
                    for uuid, pipe in self.nodes["pipe"].items()
                ]
                return {"status": "ok", "items": items}
            return {"status": "ok"}
        verb, _, noun = parts[2].partition("_")
        kind = noun.removesuffix("s")
        args = parts[3:]
        if verb == "search":
            rows = [
                {"uuid": uuid, **node, "%origin": "label"}
                for uuid, node in self.nodes[kind].items()
            ]
            size, current = kwargs["json"]["rowCount"], kwargs["json"]["current"]
            # UIModelGrid: a negative size is every row.
            page = rows if size < 0 else rows[size * (current - 1) :][:size]
            return {
                "rows": page,
                "rowCount": len(page),
                "total": len(rows),
                "current": current,
            }
        if parts[2] == "get":
            tree = {
                f"{k}s": {k: {uuid: self._get(k, uuid) for uuid in self.nodes[k]}}
                for k in self.nodes
            }
            return {"ts": tree}
        if verb == "get":
            if args[0] not in self.nodes[kind]:
                return []  # type: ignore[return-value]
            return {kind: self._get(kind, args[0])}

        assert method == "POST"
        post = kwargs.get("json") or {}
        self.writes.append((endpoint, copy.deepcopy(post)))
        if parts[2] == "set":
            for kind, stored in self.nodes.items():
                for uuid, node in post["ts"][f"{kind}s"][kind].items():
                    self._store(kind, uuid, stored.get(uuid, DEFAULTS[kind]), node)
            return {"result": "saved"}
        if verb == "set":
            # setBase is an upsert: an unknown uuid becomes a new record. Unlike
            # add_*, nothing assigns its number.
            base = self.nodes[kind].get(args[0], DEFAULTS[kind])
            self._store(kind, args[0], base, post[kind])
            return {"result": "saved"}
        if verb == "add":
            uuid = f"44444444-4444-4444-8444-{len(self.writes):012d}"
            # newPipeNumber(): never one that is in use.
            taken = {node.get("number") for node in self.nodes[kind].values()}
            free = next(n for n in range(10009, 10099) if str(n) not in taken)
            number = {} if kind == "rule" else {"number": str(free)}
            overlay = {"origin": "TrafficShaper", **number}
            self._store(kind, uuid, DEFAULTS[kind], post[kind] | overlay)
            return {"result": "saved", "uuid": uuid}
        if verb == "del":
            del self.nodes[kind][args[0]]
            return {"result": "deleted"}
        assert verb == "toggle"
        node = self.nodes[kind].get(args[0])
        if node is None:
            raise RuntimeError("API error: failed")
        before = node["enabled"]
        node["enabled"] = args[1] if len(args) > 1 else str(1 - int(before))
        return {
            "result": "Enabled" if node["enabled"] == "1" else "Disabled",
            "changed": node["enabled"] != before,
        }


@pytest.fixture
def firewall() -> FakeFirewall:
    return FakeFirewall()


@pytest.fixture(autouse=True)
def reset_snapshots() -> None:
    clear_snapshots()


# --- 1. toggle ---------------------------------------------------------------

TOGGLES = [
    ("pipe", ToggleShaperPipeTool),
    ("queue", ToggleShaperQueueTool),
    ("rule", ToggleShaperRuleTool),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "tool"), TOGGLES)
@pytest.mark.parametrize("stored", ["0", "1"])
@pytest.mark.parametrize("wanted", [True, False])
async def test_toggle_sets_the_state_it_was_asked_for(
    firewall: FakeFirewall, kind: str, tool: Any, stored: str, wanted: bool
) -> None:
    uuid = UUIDS[kind]
    firewall.nodes[kind][uuid]["enabled"] = stored
    resp = await tool(firewall).execute(
        {"uuid": uuid, "enabled": wanted, "apply": False}
    )
    assert resp["status"] == "success"
    assert firewall.nodes[kind][uuid]["enabled"] == str(int(wanted))
    assert resp["structured"]["enabled"] is wanted
    assert resp["structured"]["changed"] is (stored != str(int(wanted)))
    assert firewall.writes[0][0].endswith(f"/toggle_{kind}/{uuid}/{int(wanted)}")


@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "tool"), TOGGLES)
@pytest.mark.parametrize("stored", ["0", "1"])
async def test_toggle_without_a_state_flips_and_reports_the_result(
    firewall: FakeFirewall, kind: str, tool: Any, stored: str
) -> None:
    uuid = UUIDS[kind]
    firewall.nodes[kind][uuid]["enabled"] = stored
    resp = await tool(firewall).execute({"uuid": uuid, "apply": False})
    assert firewall.nodes[kind][uuid]["enabled"] == str(1 - int(stored))
    assert resp["structured"]["enabled"] is (stored == "0")
    assert firewall.writes[0][0].endswith(f"/toggle_{kind}/{uuid}")


@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "tool"), TOGGLES)
@pytest.mark.parametrize(
    ("raw", "state"), [("false", "0"), ("0", "0"), (0, "0"), ("true", "1"), (1, "1")]
)
async def test_toggle_does_not_read_a_false_string_as_true(
    firewall: FakeFirewall, kind: str, tool: Any, raw: Any, state: str
) -> None:
    uuid = UUIDS[kind]
    await tool(firewall).execute({"uuid": uuid, "enabled": raw, "apply": False})
    assert firewall.nodes[kind][uuid]["enabled"] == state


@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "tool"), TOGGLES)
@pytest.mark.parametrize("raw", ["maybe", "", 2, [], "1/../../x"])
async def test_toggle_refuses_an_unreadable_state_before_writing(
    firewall: FakeFirewall, kind: str, tool: Any, raw: Any
) -> None:
    resp = await tool(firewall).execute({"uuid": UUIDS[kind], "enabled": raw})
    assert resp["status"] == "error"
    assert firewall.writes == []


@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "tool"), TOGGLES)
@pytest.mark.parametrize(
    "answer", [{}, {"result": "saved"}, {"result": "Enabled", "changed": True}]
)
async def test_toggle_answer_that_is_not_the_asked_state_is_an_error(
    firewall: FakeFirewall, kind: str, tool: Any, answer: dict[str, Any]
) -> None:
    original = firewall._make_request
    applied: list[str] = []

    async def answering(method: str, endpoint: str, **kwargs: Any) -> dict[str, Any]:
        if "/toggle_" in endpoint:
            return answer
        if endpoint.endswith("/reconfigure"):
            applied.append(endpoint)
        return await original(method, endpoint, **kwargs)

    firewall._make_request = answering  # type: ignore[method-assign]
    resp = await tool(firewall).execute({"uuid": UUIDS[kind], "enabled": False})
    assert resp["status"] == "error"
    assert resp["structured"]["applied"] is False
    assert applied == []


@pytest.mark.parametrize(("kind", "tool"), TOGGLES)
def test_toggle_schema_offers_enabled(kind: str, tool: Any) -> None:
    assert tool.input_schema["properties"]["enabled"]["type"] == "boolean"
    assert "enabled" not in tool.input_schema["required"]


# --- 2. updates keep every other field ----------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "tool", "change", "wire"),
    [
        ("pipe", SetShaperPipeTool, {"bandwidth": 900}, {"bandwidth": "900"}),
        ("pipe", SetShaperPipeTool, {"scheduler": ""}, {"scheduler": ""}),
        ("queue", SetShaperQueueTool, {"weight": 10}, {"weight": "10"}),
        ("rule", SetShaperRuleTool, {"description": "new"}, {"description": "new"}),
        ("rule", SetShaperRuleTool, {"direction": "out"}, {"direction": "out"}),
        ("rule", SetShaperRuleTool, {"target_uuid": PIPE}, {"target": PIPE}),
        ("rule", SetShaperRuleTool, {"enabled": False}, {"enabled": "0"}),
    ],
)
async def test_update_changes_only_what_was_asked(
    firewall: FakeFirewall,
    kind: str,
    tool: Any,
    change: dict[str, Any],
    wire: dict[str, str],
) -> None:
    resp = await tool(firewall).execute({"uuid": UUIDS[kind], "apply": False, **change})
    assert resp["status"] == "success", resp
    assert firewall.nodes[kind][UUIDS[kind]] == STORED[kind] | wire
    assert firewall.writes[0][1] == {kind: wire}


@pytest.mark.asyncio
async def test_update_does_not_clear_a_value_get_cannot_show(
    firewall: FakeFirewall,
) -> None:
    """``get_rule`` offers enabled interfaces only, so a stored ``interface2``
    that was disabled since reads as unset. OPNsense validates the whole rule
    and refuses the update; posting the field back "as fetched" erased it."""
    firewall.disabled = {"lan"}
    resp = await SetShaperRuleTool(firewall).execute(
        {"uuid": RULE, "description": "new", "apply": False}
    )
    assert firewall.writes[0][1] == {"rule": {"description": "new"}}
    assert resp["status"] == "error"
    assert firewall.nodes["rule"][RULE] == STORED["rule"]


@pytest.mark.asyncio
async def test_restore_clears_a_value_get_cannot_show(firewall: FakeFirewall) -> None:
    """The live rule reads as already blank, yet it is not."""
    firewall.nodes["rule"][RULE]["interface2"] = ""
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.nodes["rule"][RULE]["interface2"] = "lan"
    firewall.disabled = {"lan"}
    resp = await RestoreShaperSnapshotTool(firewall).execute(
        {"snapshot_id": snapshot_id, "apply": False}
    )
    assert resp["status"] == "success", resp
    assert firewall.nodes["rule"][RULE] == STORED["rule"] | {"interface2": ""}


@pytest.mark.asyncio
async def test_a_number_sent_as_text_is_not_a_change(firewall: FakeFirewall) -> None:
    """Nothing would differ on the wire, and an empty post is refused."""
    resp = await SetShaperPipeTool(firewall).execute(
        {"uuid": PIPE, "bandwidth": "850", "apply": False}
    )
    assert resp["structured"]["idempotent"] is True
    assert firewall.writes == []


@pytest.mark.asyncio
async def test_rule_reads_report_every_selected_value(firewall: FakeFirewall) -> None:
    """``get`` renders selection maps, ``list`` strings; both name all values."""
    got = await GetShaperRuleTool(firewall).execute({"uuid": RULE})
    listed = await ListShaperRulesTool(firewall).execute({})
    for rule in (got["structured"]["rule"], listed["structured"]["rules"][0]):
        assert rule["dscp"] == "ef,af41,cs5"
        assert rule["source"] == "192.0.2.0/24,198.51.100.7"
        assert rule["destination"] == "203.0.113.0/24,2001:db8::/32"


@pytest.mark.asyncio
async def test_restore_puts_back_multi_value_fields(firewall: FakeFirewall) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.nodes["rule"][RULE] |= {
        "dscp": "be",
        "source": "any",
        "destination": "192.0.2.1",
    }
    resp = await RestoreShaperSnapshotTool(firewall).execute(
        {"snapshot_id": snapshot_id, "apply": False}
    )
    assert resp["status"] == "success", resp
    assert firewall.nodes["rule"][RULE] == STORED["rule"]


# --- 3. rule ports --------------------------------------------------------------


@pytest.mark.asyncio
async def test_rule_reads_report_the_stored_ports(firewall: FakeFirewall) -> None:
    got = await GetShaperRuleTool(firewall).execute({"uuid": RULE})
    listed = await ListShaperRulesTool(firewall).execute({})
    for rule in (got["structured"]["rule"], listed["structured"]["rules"][0]):
        assert rule["source_port"] == "1024-65535"
        assert rule["destination_port"] == "https"


@pytest.mark.asyncio
async def test_restore_puts_back_changed_ports(firewall: FakeFirewall) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.nodes["rule"][RULE] |= {"src_port": "any", "dst_port": "22"}
    await RestoreShaperSnapshotTool(firewall).execute(
        {"snapshot_id": snapshot_id, "apply": False}
    )
    assert firewall.nodes["rule"][RULE] == STORED["rule"]


@pytest.mark.asyncio
async def test_restore_recreates_a_deleted_rule_with_its_ports(
    firewall: FakeFirewall,
) -> None:
    """Recreated without its ports, the rule matches every port."""
    tool = DeleteShaperRuleTool(firewall)
    token = (await tool.execute({"uuid": RULE}))["structured"]["confirm_token"]
    deleted = await tool.execute({"uuid": RULE, "confirm": token, "apply": False})
    assert firewall.nodes["rule"] == {}
    resp = await RestoreShaperSnapshotTool(firewall).execute(
        {"snapshot_id": deleted["snapshot_id"], "apply": False}
    )
    assert resp["status"] == "success", resp
    (rule,) = firewall.nodes["rule"].values()
    for field in ("src_port", "dst_port", "dscp", "source", "destination"):
        assert rule[field] == STORED["rule"][field]


@pytest.mark.asyncio
async def test_a_new_rule_without_ports_matches_any_port(
    firewall: FakeFirewall,
) -> None:
    """``src_port`` and ``dst_port`` are required, so a blank is refused."""
    resp = await AddShaperRuleTool(firewall).execute(
        {"description": "r", "interface": "wan", "target_uuid": QUEUE, "apply": False}
    )
    assert resp["status"] == "success", resp
    rule = firewall.nodes["rule"][resp["structured"]["rule"]["uuid"]]
    assert (rule["src_port"], rule["dst_port"]) == ("any", "any")


# --- 4. pipe number and queue size ----------------------------------------------


@pytest.mark.asyncio
async def test_pipe_number_and_queue_size_are_separate(firewall: FakeFirewall) -> None:
    resp = await ListShaperPipesTool(firewall).execute({})
    (pipe,) = resp["structured"]["pipes"]
    assert pipe["number"] == "10000"
    assert pipe["queue_size"] == 50


@pytest.mark.asyncio
@pytest.mark.parametrize("queue_size", ["", "50"])
async def test_restore_recreates_a_pipe_with_its_queue_size(
    firewall: FakeFirewall, queue_size: str
) -> None:
    firewall.nodes["pipe"][PIPE]["queue"] = queue_size
    tool = DeleteShaperPipeTool(firewall)
    token = (await tool.execute({"uuid": PIPE}))["structured"]["confirm_token"]
    deleted = await tool.execute({"uuid": PIPE, "confirm": token, "apply": False})
    resp = await RestoreShaperSnapshotTool(firewall).execute(
        {"snapshot_id": deleted["snapshot_id"], "apply": False}
    )
    assert resp["status"] == "success", resp
    (pipe,) = firewall.nodes["pipe"].values()
    assert pipe["queue"] == queue_size
    assert pipe["bandwidth"] == "850"


@pytest.mark.asyncio
async def test_restore_puts_back_a_changed_queue_size(firewall: FakeFirewall) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.nodes["pipe"][PIPE]["queue"] = "20"
    await RestoreShaperSnapshotTool(firewall).execute(
        {"snapshot_id": snapshot_id, "apply": False}
    )
    assert firewall.nodes["pipe"][PIPE] == STORED["pipe"]


# --- 5. schedulers ---------------------------------------------------------------

MISSING_SCHEDULERS = ["drr", "wfq", "codel", "pie", "FQ_CODEL", "bogus"]
SCHEDULERS = ["fifo", "rr", "qfq", "fq_codel", "fq_pie", ""]


@pytest.mark.asyncio
@pytest.mark.parametrize("scheduler", MISSING_SCHEDULERS)
async def test_unknown_scheduler_is_refused_before_any_write(
    firewall: FakeFirewall, scheduler: str
) -> None:
    added = await AddShaperPipeTool(firewall).execute(
        {"description": "p", "bandwidth": 10, "scheduler": scheduler}
    )
    updated = await SetShaperPipeTool(firewall).execute(
        {"uuid": PIPE, "scheduler": scheduler}
    )
    assert added["status"] == updated["status"] == "error"
    assert added["structured"]["scheduler"] == scheduler
    assert updated["structured"]["scheduler"] == scheduler
    assert firewall.writes == []


@pytest.mark.asyncio
@pytest.mark.parametrize("scheduler", SCHEDULERS)
async def test_every_model_scheduler_is_stored_as_given(
    firewall: FakeFirewall, scheduler: str
) -> None:
    added = await AddShaperPipeTool(firewall).execute(
        {"description": "p", "bandwidth": 10, "scheduler": scheduler, "apply": False}
    )
    assert added["status"] == "success", added
    uuid = added["structured"]["pipe"]["uuid"]
    assert firewall.nodes["pipe"][uuid]["scheduler"] == scheduler
    firewall.nodes["pipe"][PIPE]["scheduler"] = "fifo" if scheduler != "fifo" else "rr"
    await SetShaperPipeTool(firewall).execute(
        {"uuid": PIPE, "scheduler": scheduler, "apply": False}
    )
    assert firewall.nodes["pipe"][PIPE]["scheduler"] == scheduler


@pytest.mark.parametrize("tool", [AddShaperPipeTool, SetShaperPipeTool])
def test_schema_offers_only_model_schedulers(tool: Any) -> None:
    offered = tool.input_schema["properties"]["scheduler"]["enum"]
    assert sorted(offered) == sorted(SCHEDULERS)


# --- 6. restore runs to the end ---------------------------------------------------


@pytest.mark.asyncio
async def test_restore_applies_what_it_put_back(firewall: FakeFirewall) -> None:
    """Posting the ``settings/get`` tree back failed after the objects were saved."""
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.nodes["rule"][RULE]["dst_port"] = "22"
    resp = await RestoreShaperSnapshotTool(firewall).execute(
        {"snapshot_id": snapshot_id, "apply": True}
    )
    assert resp["status"] == "success", resp
    assert resp["structured"]["applied"] is True
    assert firewall.reconfigures == 1
    assert firewall.nodes == {k: {UUIDS[k]: STORED[k]} for k in STORED}


@pytest.mark.asyncio
async def test_restore_removes_confirmed_orphans_and_applies(
    firewall: FakeFirewall,
) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    added = await AddShaperPipeTool(firewall).execute(
        {"description": "late", "bandwidth": 10, "apply": False}
    )
    orphan = added["structured"]["pipe"]["uuid"]
    args = {"snapshot_id": snapshot_id, "remove_orphans": True, "apply": True}
    tool = RestoreShaperSnapshotTool(firewall)
    plan = await tool.execute(args)
    assert plan["structured"]["deletion_plan"]["pipes"] == [orphan]
    resp = await tool.execute(args | {"confirm": plan["structured"]["confirm_token"]})
    assert resp["status"] == "success", resp
    assert resp["structured"]["orphans_removed"] == 1
    assert resp["structured"]["applied"] is True
    assert firewall.reconfigures == 1
    assert list(firewall.nodes["pipe"]) == [PIPE]


# --- 7. booleans sent as text -------------------------------------------------------

UPDATES = [
    ("pipe", SetShaperPipeTool, {"bandwidth": 900}),
    ("queue", SetShaperQueueTool, {"weight": 10}),
    ("rule", SetShaperRuleTool, {"description": "new"}),
]
ADDS = [
    ("pipe", AddShaperPipeTool, {"description": "n", "bandwidth": 10}),
    ("queue", AddShaperQueueTool, {"description": "n", "pipe_uuid": PIPE}),
    (
        "rule",
        AddShaperRuleTool,
        {"description": "n", "interface": "wan", "target_uuid": QUEUE},
    ),
]
DELETES = [
    ("pipe", DeleteShaperPipeTool),
    ("queue", DeleteShaperQueueTool),
    ("rule", DeleteShaperRuleTool),
]
PRESET = {"download_mbit": 100, "upload_mbit": 50}


@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "tool", "change"), UPDATES)
async def test_update_reads_false_text_as_false(
    firewall: FakeFirewall, kind: str, tool: Any, change: dict[str, Any]
) -> None:
    resp = await tool(firewall).execute(
        {"uuid": UUIDS[kind], "enabled": "false", "apply": "false"}
    )
    assert resp["status"] == "success", resp
    assert firewall.nodes[kind][UUIDS[kind]]["enabled"] == "0"
    assert resp["structured"][kind]["enabled"] is False
    assert resp["structured"]["applied"] is False
    assert firewall.reconfigures == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "tool", "fields"), ADDS)
async def test_add_reads_false_text_as_false(
    firewall: FakeFirewall, kind: str, tool: Any, fields: dict[str, Any]
) -> None:
    flags = {"enabled": "false", "apply": "0", "capture_snapshot": "false"}
    if kind != "rule":
        flags |= dict.fromkeys(
            ("codel_enable", "codel_ecn_enable", "pie_enable"), "false"
        )
    resp = await tool(firewall).execute(fields | flags)
    assert resp["status"] == "success", resp
    assert not resp.get("snapshot_id")
    node = firewall.nodes[kind][resp["structured"][kind]["uuid"]]
    assert node["enabled"] == "0"
    if kind != "rule":
        assert node["codel_enable"] == node["codel_ecn_enable"] == "0"
        assert node["pie_enable"] == "0"
    assert firewall.reconfigures == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("flag", ["codel_enable", "codel_ecn_enable", "pie_enable"])
async def test_pipe_update_reads_false_text_as_false(
    firewall: FakeFirewall, flag: str
) -> None:
    firewall.nodes["pipe"][PIPE][flag] = "1"
    await SetShaperPipeTool(firewall).execute(
        {"uuid": PIPE, flag: "false", "apply": False}
    )
    assert firewall.nodes["pipe"][PIPE][flag] == "0"


@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "tool"), DELETES)
async def test_delete_with_apply_false_text_does_not_apply(
    firewall: FakeFirewall, kind: str, tool: Any
) -> None:
    uuid = UUIDS[kind]
    token = (await tool(firewall).execute({"uuid": uuid}))["structured"]
    resp = await tool(firewall).execute(
        {"uuid": uuid, "confirm": token["confirm_token"], "apply": "false"}
    )
    assert resp["status"] == "success", resp
    assert firewall.nodes[kind] == {}
    assert firewall.reconfigures == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "tool"), TOGGLES)
async def test_toggle_with_apply_false_text_does_not_apply(
    firewall: FakeFirewall, kind: str, tool: Any
) -> None:
    await tool(firewall).execute({"uuid": UUIDS[kind], "apply": "false"})
    assert firewall.nodes[kind][UUIDS[kind]]["enabled"] == "0"
    assert firewall.reconfigures == 0


@pytest.mark.asyncio
async def test_restore_reads_false_text_as_false(firewall: FakeFirewall) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.nodes["rule"]["late"] = dict(STORED["rule"])
    resp = await RestoreShaperSnapshotTool(firewall).execute(
        {"snapshot_id": snapshot_id, "remove_orphans": "false", "apply": "false"}
    )
    assert resp["status"] == "success", resp
    assert "late" in firewall.nodes["rule"]
    assert firewall.reconfigures == 0


@pytest.mark.asyncio
async def test_preset_with_apply_false_text_does_not_apply(
    firewall: FakeFirewall,
) -> None:
    resp = await ApplyShaperPresetTool(firewall).execute(PRESET | {"apply": "false"})
    assert resp["status"] == "success", resp
    assert firewall.reconfigures == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("flag", ["apply", "enabled"])
@pytest.mark.parametrize("raw", ["maybe", "", 2, []])
async def test_an_unreadable_boolean_is_refused_before_any_write(
    firewall: FakeFirewall, flag: str, raw: Any
) -> None:
    calls: list[tuple[Any, dict[str, Any]]] = [
        *((tool, {"uuid": UUIDS[k], **change}) for k, tool, change in UPDATES),
        *((tool, dict(fields)) for _, tool, fields in ADDS),
        *((tool, {"uuid": UUIDS[k]}) for k, tool in (*TOGGLES, *DELETES)),
        (RestoreShaperSnapshotTool, {"snapshot_id": "x"}),
        (ApplyShaperPresetTool, dict(PRESET)),
    ]
    for tool, params in calls:
        resp = await tool(firewall).execute(params | {flag: raw})
        assert resp["status"] == "error", tool
        assert flag in resp["structured"]["error"], tool
    assert firewall.writes == []


# --- 8. more than one page of rows ----------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("count", [50, 51, 120])
async def test_lists_and_snapshots_hold_every_row(
    firewall: FakeFirewall, count: int
) -> None:
    """``rowCount`` counts the page and ``total`` the table. A snapshot cut at
    one page made ``remove_orphans`` plan to delete the rows it lacked."""
    late = {f"rule-{i}": dict(STORED["rule"]) for i in range(count - 1)}
    firewall.nodes["rule"] |= late
    listed = await ListShaperRulesTool(firewall).execute({})
    assert listed["structured"]["count"] == count
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    snapshot = get_snapshot(snapshot_id)
    assert snapshot is not None
    assert {r["uuid"] for r in snapshot["search_rules"]} == {RULE, *late}
    plan = await plan_orphan_removal(firewall, snapshot)
    assert plan == {"rules": [], "queues": [], "pipes": []}


# --- 9. an unknown uuid ------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "tool", "params"),
    [
        *UPDATES,
        ("pipe", GetShaperPipeTool, {}),
        ("queue", GetShaperQueueTool, {}),
        ("rule", GetShaperRuleTool, {}),
    ],
)
async def test_an_unknown_uuid_is_not_found(
    firewall: FakeFirewall, kind: str, tool: Any, params: dict[str, Any]
) -> None:
    """``get_*`` answers ``[]`` for it, and ``set_*`` would create the object."""
    missing = "99999999-9999-4999-8999-999999999999"
    resp = await tool(firewall).execute({"uuid": missing, **params})
    assert resp["status"] == "error"
    assert resp["structured"]["error"] == f"{kind} not found"
    assert resp["structured"]["uuid"] == missing
    assert firewall.writes == []
