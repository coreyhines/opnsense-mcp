"""Every shaper model field is writable, checked, and kept by a restore (#171, #174)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from opnsense_mcp.tools.shaper_pipes import (
    AddShaperPipeTool,
    DeleteShaperPipeTool,
    GetShaperPipeTool,
    ListShaperPipesTool,
    SetShaperPipeTool,
)
from opnsense_mcp.tools.shaper_queues import (
    AddShaperQueueTool,
    DeleteShaperQueueTool,
    GetShaperQueueTool,
    ListShaperQueuesTool,
    SetShaperQueueTool,
)
from opnsense_mcp.tools.shaper_rules import (
    AddShaperRuleTool,
    DeleteShaperRuleTool,
    GetShaperRuleTool,
    ListShaperRulesTool,
    SetShaperRuleTool,
)
from opnsense_mcp.tools.shaper_snapshot import RestoreShaperSnapshotTool
from opnsense_mcp.utils import shaper_write_helpers
from opnsense_mcp.utils.shaper_fields import (
    PIPE_FIELDS,
    QUEUE_FIELDS,
    RULE_FIELDS,
    clearable_fields,
)
from opnsense_mcp.utils.shaper_mutation import capture_pre_mutation_snapshot
from opnsense_mcp.utils.shaper_serialize import (
    PIPE_WIRE_NAMES,
    QUEUE_WIRE_NAMES,
    RULE_WIRE_NAMES,
)
from tests.shaper_model import MODEL
from tests.test_shaper_write_fields import (
    PIPE,
    QUEUE,
    STORED,
    UUIDS,
    FakeFirewall,
)

DOC = Path(__file__).parent.parent / "docs" / "REFERENCE" / "FUNCTION_REFERENCE.md"

FIELDS = {"pipe": PIPE_FIELDS, "queue": QUEUE_FIELDS, "rule": RULE_FIELDS}
WIRE = {"pipe": PIPE_WIRE_NAMES, "queue": QUEUE_WIRE_NAMES, "rule": RULE_WIRE_NAMES}
ADD = {
    "pipe": AddShaperPipeTool,
    "queue": AddShaperQueueTool,
    "rule": AddShaperRuleTool,
}
SET = {
    "pipe": SetShaperPipeTool,
    "queue": SetShaperQueueTool,
    "rule": SetShaperRuleTool,
}
GET = {
    "pipe": GetShaperPipeTool,
    "queue": GetShaperQueueTool,
    "rule": GetShaperRuleTool,
}
LIST = {
    "pipe": ListShaperPipesTool,
    "queue": ListShaperQueuesTool,
    "rule": ListShaperRulesTool,
}
DELETE = {
    "pipe": DeleteShaperPipeTool,
    "queue": DeleteShaperQueueTool,
    "rule": DeleteShaperRuleTool,
}
# The least a create needs.
MINIMAL: dict[str, dict[str, Any]] = {
    "pipe": {"description": "new", "bandwidth": 10},
    "queue": {"description": "new", "pipe_uuid": PIPE},
    "rule": {"description": "new", "interface": "wan", "target_uuid": QUEUE},
}
# A value for every field, none equal to what is stored: (given, stored form).
VALUES: dict[str, dict[str, tuple[Any, str]]] = {
    "pipe": {
        "description": ("changed", "changed"),
        "enabled": (False, "0"),
        "bandwidth": (20, "20"),
        "bandwidth_metric": ("Kbit", "Kbit"),
        "queue_size": (99, "99"),
        "mask": ("dst-ip6", "dst-ip6"),
        "buckets": (256, "256"),
        "scheduler": ("qfq", "qfq"),
        "codel_enable": (True, "1"),
        "codel_target_ms": (12, "12"),
        "codel_interval_ms": (120, "120"),
        "codel_ecn_enable": (False, "0"),
        "pie_enable": (True, "1"),
        "fqcodel_quantum": (300, "300"),
        "fqcodel_limit": (2000, "2000"),
        "fqcodel_flows": (512, "512"),
        "delay_ms": (15, "15"),
    },
    "queue": {
        "description": ("changed", "changed"),
        "enabled": (False, "0"),
        "pipe_uuid": (
            "55555555-5555-4555-8555-555555555555",
            "55555555-5555-4555-8555-555555555555",
        ),
        "weight": (30, "30"),
        "mask": ("src-ip", "src-ip"),
        "buckets": (256, "256"),
        "codel_enable": (False, "0"),
        "codel_target_ms": (12, "12"),
        "codel_interval_ms": (120, "120"),
        "codel_ecn_enable": (False, "0"),
        "pie_enable": (True, "1"),
    },
    "rule": {
        "description": ("changed", "changed"),
        "enabled": (False, "0"),
        "sequence": (77, "77"),
        "interface": ("opt1", "opt1"),
        "interface2": ("opt1", "opt1"),
        "proto": ("ipv6-icmp", "ipv6-icmp"),
        "iplen": (100, "100"),
        "source": ("198.51.100.1, 198.51.100.2", "198.51.100.1,198.51.100.2"),
        "source_not": (False, "0"),
        "source_port": ("53", "53"),
        "destination": ("192.0.2.3", "192.0.2.3"),
        "destination_not": (True, "1"),
        "destination_port": ("8000-8100", "8000-8100"),
        "dscp": ("cs1,be", "be,cs1"),
        "direction": ("out", "out"),
        "target_uuid": (PIPE, PIPE),
    },
}
# A queue starts with CoDel on, so PIE needs it off in the same call.
ALSO = {("queue", "pie_enable"): {"codel_enable": False}}

EVERY_FIELD = [(kind, name) for kind in FIELDS for name in FIELDS[kind]]
EVERY_CLEARABLE = [
    (kind, name) for kind in FIELDS for name in clearable_fields(FIELDS[kind])
]
INTEGERS = [
    (kind, name) for kind, name in EVERY_FIELD if FIELDS[kind][name].kind == "integer"
]


@pytest.fixture
def firewall() -> FakeFirewall:
    fake = FakeFirewall()
    other = VALUES["queue"]["pipe_uuid"][1]
    fake.nodes["pipe"][other] = STORED["pipe"] | {"number": "10001"}
    return fake


@pytest.fixture(autouse=True)
def reset_tokens() -> None:
    shaper_write_helpers._delete_tokens.clear()


def _documented_exclusions() -> set[tuple[str, str]]:
    """``(resource, model field)`` pairs from the docs, each with a reason."""
    section = DOC.read_text().split("#### Fields that cannot be written\n")[1]
    pairs = set()
    for line in section.strip().splitlines()[2:]:
        if not line.startswith("|"):
            break
        name, resources, reason = (cell.strip() for cell in line.strip("|").split("|"))
        assert reason, f"{name} is excluded without a reason"
        pairs |= {(kind.strip(), name) for kind in resources.split(",")}
    return pairs


# --- the tables against the model ----------------------------------------------


def test_every_model_field_is_writable_or_documented_as_excluded() -> None:
    writable = {
        (kind, WIRE[kind][name])
        for kind, name in EVERY_FIELD
        if name in ADD[kind].input_schema["properties"]
        and name in SET[kind].input_schema["properties"]
    }
    excluded = _documented_exclusions()
    model = {(kind, name) for kind, fields in MODEL.items() for name in fields}
    assert writable | excluded == model
    assert not writable & excluded


@pytest.mark.parametrize(("kind", "name"), EVERY_FIELD)
def test_field_limits_match_the_model(kind: str, name: str) -> None:
    spec, model = FIELDS[kind][name], MODEL[kind][WIRE[kind][name]]
    assert (spec.minimum, spec.maximum) == (model.minimum, model.maximum)
    assert sorted(spec.options) == sorted(model.options)
    assert spec.required is model.required
    assert (spec.kind == "integer") is (model.type == "IntegerField")
    assert (spec.kind == "boolean") is (model.type == "BooleanField")


def test_every_boolean_is_read_strictly() -> None:
    flags = {name for kind, name in EVERY_FIELD if FIELDS[kind][name].kind == "boolean"}
    assert flags <= set(shaper_write_helpers._WRITE_FLAGS)


@pytest.mark.parametrize("kind", FIELDS)
def test_the_value_table_covers_every_field(kind: str) -> None:
    assert VALUES[kind].keys() == FIELDS[kind].keys()


def test_a_field_name_shared_by_shaper_actions_has_one_type() -> None:
    """The group advertises one definition per name, whichever action takes it."""
    from opnsense_mcp.fastmcp_server import build_shaper_tools

    specs: dict[str, set[tuple[str, str]]] = {}
    for tool in build_shaper_tools(None).values():
        for name, prop in tool.input_schema["properties"].items():
            specs.setdefault(name, set()).add((prop["type"], str(prop.get("enum"))))
    assert {name: found for name, found in specs.items() if len(found) > 1} == {}


# --- writing --------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "name"), EVERY_FIELD)
async def test_update_writes_the_field_and_no_other(
    firewall: FakeFirewall, kind: str, name: str
) -> None:
    given, stored = VALUES[kind][name]
    also = ALSO.get((kind, name), {})
    resp = await SET[kind](firewall).execute(
        {"uuid": UUIDS[kind], "apply": False, name: given, **also}
    )
    assert resp["status"] == "success", resp
    expected = STORED[kind] | {WIRE[kind][name]: stored}
    expected |= {WIRE[kind][other]: "0" for other in also}
    assert expected != STORED[kind]
    assert firewall.nodes[kind][UUIDS[kind]] == expected


@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "name"), EVERY_FIELD)
async def test_create_writes_the_field(
    firewall: FakeFirewall, kind: str, name: str
) -> None:
    given, stored = VALUES[kind][name]
    resp = await ADD[kind](firewall).execute(
        MINIMAL[kind] | {"apply": False, name: given}
    )
    assert resp["status"] == "success", resp
    uuid = resp["structured"][kind]["uuid"]
    assert firewall.nodes[kind][uuid][WIRE[kind][name]] == stored


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", FIELDS)
async def test_a_create_with_only_the_required_fields_leaves_the_rest_default(
    firewall: FakeFirewall, kind: str
) -> None:
    resp = await ADD[kind](firewall).execute(MINIMAL[kind] | {"apply": False})
    assert resp["status"] == "success", resp
    node = firewall.nodes[kind][resp["structured"][kind]["uuid"]]
    # The tools' own defaults, which differ from the model's.
    ours = {
        "pipe": {
            "bandwidthMetric": "Mbit",
            "scheduler": "fq_codel",
            "codel_ecn_enable": "1",
        },
        "queue": {},
        "rule": {"direction": "in", "sequence": "4"},
    }[kind]
    given = {WIRE[kind][name]: str(value) for name, value in MINIMAL[kind].items()}
    for name, field in MODEL[kind].items():
        if name not in {"number", "origin"}:
            assert node[name] == {**ours, **given}.get(name, field.default), name


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", FIELDS)
async def test_reads_use_the_names_and_values_writes_take(
    firewall: FakeFirewall, kind: str
) -> None:
    """What get and list return can be sent back, and changes nothing."""
    got = (await GET[kind](firewall).execute({"uuid": UUIDS[kind]}))["structured"][kind]
    rows = (await LIST[kind](firewall).execute({}))["structured"][f"{kind}s"]
    listed = next(row for row in rows if row["uuid"] == UUIDS[kind])
    assert FIELDS[kind].keys() <= got.keys()
    assert {name: listed[name] for name in FIELDS[kind]} == {
        name: got[name] for name in FIELDS[kind]
    }
    resp = await SET[kind](firewall).execute({**got, "apply": False})
    assert resp["structured"].get("idempotent") is True, resp
    assert firewall.writes == []


# --- refusing -------------------------------------------------------------------


class Unreachable:
    """A client on which any request is a failure."""

    async def _make_request(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"request made: {args}")


async def _assert_refused(kind: str, name: str, value: Any, *mentions: str) -> None:
    for tool, params in (
        (ADD[kind], MINIMAL[kind]),
        (SET[kind], {"uuid": UUIDS[kind]}),
    ):
        resp = await tool(Unreachable()).execute({**params, name: value})
        assert resp["status"] == "error"
        assert resp["structured"].get("field") == name, resp
        assert resp["structured"]["applied"] is False
        for text in mentions:
            assert text in resp["structured"]["error"]


@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "name"), INTEGERS)
async def test_integers_outside_the_model_range_are_refused(
    kind: str, name: str
) -> None:
    model = MODEL[kind][WIRE[kind][name]]
    assert model.minimum is not None
    limits = [str(n) for n in (model.minimum, model.maximum) if n is not None]
    bad: list[Any] = [model.minimum - 1, -5, "", "many", 5.5, True, [5]]
    if model.maximum is not None:
        bad.append(model.maximum + 1)
    for value in bad:
        await _assert_refused(kind, name, value, *limits)


@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "name"), INTEGERS)
async def test_the_ends_of_a_range_are_accepted(
    firewall: FakeFirewall, kind: str, name: str
) -> None:
    model = MODEL[kind][WIRE[kind][name]]
    for value in (model.minimum, model.maximum, str(model.minimum)):
        if value is None:
            continue
        resp = await SET[kind](firewall).execute(
            {"uuid": UUIDS[kind], "apply": False, name: value}
        )
        assert resp["status"] in {"success", "warning"}, resp
        node = firewall.nodes[kind][UUIDS[kind]]
        assert node[WIRE[kind][name]] == str(value)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "name"),
    [(k, n) for k, n in EVERY_FIELD if FIELDS[k][n].options],
)
async def test_values_outside_an_option_list_are_refused(kind: str, name: str) -> None:
    options = MODEL[kind][WIRE[kind][name]].options
    for value in ("bogus", options[0].upper() + "x", f"{options[0]};{options[1]}"):
        await _assert_refused(kind, name, value, *options)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "name"),
    [(k, n) for k, n in EVERY_FIELD if FIELDS[k][n].kind == "boolean"],
)
async def test_a_flag_reads_false_text_as_false_and_refuses_the_rest(
    firewall: FakeFirewall, kind: str, name: str
) -> None:
    resp = await ADD[kind](firewall).execute(
        MINIMAL[kind] | {"apply": False, name: "false"}
    )
    assert resp["structured"][kind][name] is False
    for value in ("maybe", "", 2):
        await _assert_refused(kind, name, value)


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["source_port", "destination_port"])
@pytest.mark.parametrize(
    "value", ["0", "65536", 0, "-1", "200-100", "1-70000", "", "9" * 5000]
)
async def test_ports_outside_the_range_are_refused(name: str, value: Any) -> None:
    await _assert_refused("rule", name, value, "65535")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "name"),
    [
        ("pipe", "description"),
        ("queue", "pipe_uuid"),
        ("rule", "source"),
        ("rule", "interface"),
        ("rule", "target_uuid"),
    ],
)
async def test_a_required_field_cannot_be_blank(kind: str, name: str) -> None:
    for value in ("", "  "):
        await _assert_refused(kind, name, value)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "name"),
    [(k, n) for k in FIELDS for n in MINIMAL[k] if FIELDS[k][n].required],
)
async def test_create_refuses_a_missing_required_field(kind: str, name: str) -> None:
    params = {k: v for k, v in MINIMAL[kind].items() if k != name}
    resp = await ADD[kind](Unreachable()).execute(params)
    assert resp["status"] == "error"
    assert resp["structured"].get("field") == name, resp


# --- CoDel with PIE --------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["pipe", "queue"])
async def test_create_refuses_codel_with_pie(kind: str) -> None:
    resp = await ADD[kind](Unreachable()).execute(
        MINIMAL[kind] | {"codel_enable": True, "pie_enable": True}
    )
    assert resp["status"] == "error"
    assert resp["structured"].get("field") == "pie_enable"


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["pipe", "queue"])
@pytest.mark.parametrize(
    ("stored", "given"),
    [("codel_enable", "pie_enable"), ("pie_enable", "codel_enable")],
)
async def test_update_refuses_codel_with_pie_on_the_merged_record(
    firewall: FakeFirewall, kind: str, stored: str, given: str
) -> None:
    node = firewall.nodes[kind][UUIDS[kind]]
    node |= {stored: "1", given: "0"}
    before = dict(node)
    tool = SET[kind](firewall)
    refused = await tool.execute({"uuid": UUIDS[kind], given: True})
    assert refused["status"] == "error"
    assert refused["structured"].get("field") == "pie_enable"
    assert firewall.writes == []
    assert firewall.nodes[kind][UUIDS[kind]] == before
    swapped = await tool.execute(
        {"uuid": UUIDS[kind], given: True, stored: False, "apply": False}
    )
    assert swapped["status"] == "success", swapped
    assert firewall.nodes[kind][UUIDS[kind]] == before | {stored: "0", given: "1"}


# --- clearing --------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "name"), EVERY_CLEARABLE)
async def test_clear_blanks_the_field_and_no_other(
    firewall: FakeFirewall, kind: str, name: str
) -> None:
    wire = WIRE[kind][name]
    # The one clearable field that is stored blank.
    start = STORED[kind] | ({"direction": "in"} if name == "direction" else {})
    firewall.nodes[kind][UUIDS[kind]] = dict(start)
    assert start[wire]
    resp = await SET[kind](firewall).execute(
        {"uuid": UUIDS[kind], "clear": [name], "apply": False}
    )
    assert resp["status"] == "success", resp
    # An omitted field keeps its value, so the blank has to be in the post.
    assert firewall.writes[-1][1][kind][wire] == ""
    assert firewall.nodes[kind][UUIDS[kind]] == start | {wire: ""}
    read = await GET[kind](firewall).execute({"uuid": UUIDS[kind]})
    assert resp["structured"][kind][name] == read["structured"][kind][name]


@pytest.mark.asyncio
@pytest.mark.parametrize("change", [{"clear": ["interface2"]}, {"interface2": ""}])
async def test_clear_reaches_a_value_get_cannot_show(
    firewall: FakeFirewall, change: dict[str, Any]
) -> None:
    """A disabled interface2 reads as unset, so a comparison sees no change."""
    firewall.disabled = {"lan"}
    resp = await SetShaperRuleTool(firewall).execute(
        {"uuid": UUIDS["rule"], "apply": False, **change}
    )
    assert resp["status"] == "success", resp
    assert firewall.nodes["rule"][UUIDS["rule"]] == STORED["rule"] | {"interface2": ""}


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", FIELDS)
async def test_clear_takes_several_fields_beside_a_change(
    firewall: FakeFirewall, kind: str
) -> None:
    names = [n for n in clearable_fields(FIELDS[kind]) if n != "description"]
    resp = await SET[kind](firewall).execute(
        {"uuid": UUIDS[kind], "clear": names, "enabled": False, "apply": False}
    )
    assert resp["status"] == "success", resp
    blank = {WIRE[kind][name]: "" for name in names}
    assert firewall.nodes[kind][UUIDS[kind]] == STORED[kind] | blank | {"enabled": "0"}


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", FIELDS)
async def test_clear_refuses_what_it_cannot_clear(kind: str) -> None:
    clearable = clearable_fields(FIELDS[kind])
    required = [name for name in FIELDS[kind] if name not in clearable]
    bad: list[Any] = [[name] for name in required]
    bad += [["bogus"], ["number"], [["enabled"]], clearable[0], {}, [clearable[0], 1]]
    for clear in bad:
        resp = await SET[kind](Unreachable()).execute(
            {"uuid": UUIDS[kind], "clear": clear}
        )
        assert resp["status"] == "error"
        assert resp["structured"].get("field") == "clear", (clear, resp)


@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "name"), EVERY_CLEARABLE)
async def test_a_field_cannot_be_both_set_and_cleared(kind: str, name: str) -> None:
    resp = await SET[kind](Unreachable()).execute(
        {"uuid": UUIDS[kind], name: VALUES[kind][name][0], "clear": [name]}
    )
    assert resp["status"] == "error"
    assert resp["structured"].get("field") == "clear", resp


# --- snapshots (#174) --------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", FIELDS)
async def test_restore_recreates_a_deleted_record_with_every_field(
    firewall: FakeFirewall, kind: str
) -> None:
    """A rule that came back without source_not matched the opposite traffic."""
    tool = DELETE[kind](firewall)
    uuid = UUIDS[kind]
    token = (await tool.execute({"uuid": uuid}))["structured"]["confirm_token"]
    deleted = await tool.execute({"uuid": uuid, "confirm": token, "apply": False})
    assert uuid not in firewall.nodes[kind]
    kept = set(firewall.nodes[kind])
    resp = await RestoreShaperSnapshotTool(firewall).execute(
        {"snapshot_id": deleted["snapshot_id"], "apply": False}
    )
    assert resp["status"] == "success", resp
    (new_uuid,) = set(firewall.nodes[kind]) - kept
    node = firewall.nodes[kind][new_uuid]
    assert node | {"number": ""} == STORED[kind] | {"number": ""}
    if kind == "rule":
        read = await GetShaperRuleTool(firewall).execute({"uuid": new_uuid})
        assert read["structured"]["rule"]["source_not"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "name"), EVERY_FIELD)
async def test_restore_puts_back_a_changed_field(
    firewall: FakeFirewall, kind: str, name: str
) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.nodes[kind][UUIDS[kind]][WIRE[kind][name]] = VALUES[kind][name][1]
    resp = await RestoreShaperSnapshotTool(firewall).execute(
        {"snapshot_id": snapshot_id, "apply": False}
    )
    assert resp["status"] == "success", resp
    assert firewall.nodes[kind][UUIDS[kind]] == STORED[kind]
