"""delete_vlan, delete_gif and delete_loopback believe a listing, not an HTTP 200.

Before the delete, the assignment listing must be readable and complete: an
unread answer is not "no assignments". After it, a fresh listing must show that
the device is gone.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest

from opnsense_mcp.tools.gif_stack import RmGifTool
from opnsense_mcp.tools.ipv6_stack import RmLoopbackTool
from opnsense_mcp.tools.routing_stack import RmVlanTool
from opnsense_mcp.utils.api import RequestError

UUID = "dev-1111"
NONE_LEFT = {"rows": [], "total": 0}
TIMEOUT = RequestError("Request timed out")
OVERVIEW = [{"device": "ax1", "identifier": "wan"}]
OTHERS = {"rows": [{"uuid": "wan", "if": "ax1"}], "total": 1}

# Tool, its endpoint family, its listing row, and the device that row names.
TOOLS = [
    pytest.param(
        RmVlanTool, "vlan_settings", {"vlanif": "vlan02"}, "vlan02", id="vlan"
    ),
    pytest.param(RmGifTool, "gif_settings", {"gifif": "gif0"}, "gif0", id="gif"),
    pytest.param(
        RmLoopbackTool, "loopback_settings", {"deviceId": "1"}, "lo1", id="loopback"
    ),
]

UNREAD = [
    {},
    [],
    None,
    "<html>",
    {"rows": None, "total": 0},
    {"rows": []},
    {"rows": {}, "total": 0},
    {"rows": [], "total": 3},
    {"rows": ["wan"], "total": 1},
    {"rows": [{"descr": "no known key"}], "total": 1},
    RuntimeError("timed out"),
]


async def _delete(
    tool_class: Any,
    family: str,
    row: dict[str, Any],
    *,
    assignments: Any = OTHERS,
    answer: Any = None,
    after: Any = NONE_LEFT,
    overview: Any = OVERVIEW,
) -> tuple[dict[str, Any], list[str]]:
    """Run a confirmed delete with apply, and return its result and the calls."""
    before = {"rows": [{"uuid": UUID} | row], "total": 1}
    listings = [before, before if after == "unchanged" else after]
    calls: list[str] = []

    async def fake(_method: str, endpoint: str, **_: Any) -> Any:
        calls.append(endpoint)
        if f"{family}/search_item" in endpoint:
            reply = listings.pop(0)
        elif "assignment/search_item" in endpoint:
            reply = assignments
        elif "overview/export" in endpoint:
            reply = overview
        elif "reconfigure" in endpoint:
            reply = {"status": "ok"}
        else:
            assert f"{family}/del_item/{UUID}" in endpoint
            reply = {"result": "deleted"} if answer is None else answer
        if isinstance(reply, Exception):
            raise reply
        return reply

    client = AsyncMock()
    client._make_request = AsyncMock(side_effect=fake)
    tool = tool_class(client)
    token = (await tool.execute({"uuid": UUID}))["confirm_token"]
    result = await tool.execute({"uuid": UUID, "confirm": token, "apply": True})
    return result, calls


def _sent(calls: list[str], part: str) -> bool:
    return any(part in call for call in calls)


@pytest.mark.parametrize(("tool", "family", "row", "device"), TOOLS)
@pytest.mark.parametrize(
    "assignments",
    [OTHERS, NONE_LEFT, {"rows": [{"uuid": "wan", "if": "ax1"}], "total": "1"}],
)
async def test_an_unassigned_device_is_deleted(
    tool: Any, family: str, row: dict[str, Any], device: str, assignments: Any
) -> None:
    result, calls = await _delete(tool, family, row, assignments=assignments)

    assert result["status"] == "success"
    assert result["deleted"] is True
    assert result["applied"] is True
    assert _sent(calls, "del_item")


@pytest.mark.parametrize(("tool", "family", "row", "device"), TOOLS)
async def test_an_assigned_device_is_refused(
    tool: Any, family: str, row: dict[str, Any], device: str
) -> None:
    assigned = {"rows": [{"uuid": "opt5", "if": device}], "total": 1}
    if "vlanif" in row:  # The firewall adds the interface name when assigned.
        row = {"vlanif": f"{device} [LAB]"}

    result, calls = await _delete(tool, family, row, assignments=assigned)

    assert result["status"] == "error"
    assert "opt5" in result["error"]
    assert not _sent(calls, "del_item")


@pytest.mark.parametrize(("tool", "family", "row", "device"), TOOLS)
@pytest.mark.parametrize("unread", UNREAD)
async def test_unread_assignments_refuse_the_delete(
    tool: Any, family: str, row: dict[str, Any], device: str, unread: Any
) -> None:
    result, calls = await _delete(tool, family, row, assignments=unread)

    assert result["status"] == "error"
    assert not _sent(calls, "del_item")


@pytest.mark.parametrize(("tool", "family", "row", "device"), TOOLS)
@pytest.mark.parametrize("answer", [{}, [], {"result": "deleted"}])
async def test_a_device_still_listed_is_not_deleted(
    tool: Any, family: str, row: dict[str, Any], device: str, answer: Any
) -> None:
    result, calls = await _delete(tool, family, row, answer=answer, after="unchanged")

    assert result["status"] == "error"
    assert result["deleted"] is False
    assert not _sent(calls, "reconfigure")


@pytest.mark.parametrize(("tool", "family", "row", "device"), TOOLS)
@pytest.mark.parametrize("unread", UNREAD)
async def test_an_unread_listing_does_not_show_a_delete(
    tool: Any, family: str, row: dict[str, Any], device: str, unread: Any
) -> None:
    result, calls = await _delete(tool, family, row, after=unread)

    assert result["status"] == "error"
    assert result["verified"] is False
    assert "deleted" not in result
    assert _sent(calls, "del_item")
    assert not _sent(calls, "reconfigure")


@pytest.mark.parametrize(("tool", "family", "row", "device"), TOOLS)
async def test_a_pending_unassign_is_refused(
    tool: Any, family: str, row: dict[str, Any], device: str
) -> None:
    """Until Apply, only the overview still shows the assignment of config.xml."""
    overview = [*OVERVIEW, {"device": device, "identifier": "opt5"}]

    result, calls = await _delete(tool, family, row, overview=overview)

    assert result["status"] == "error"
    assert result["assigned_to"] == ["opt5"]
    assert not _sent(calls, "del_item")


@pytest.mark.parametrize(("tool", "family", "row", "device"), TOOLS)
@pytest.mark.parametrize("overview", [[], {}, None, RuntimeError("timed out")])
async def test_an_unread_overview_refuses_the_delete(
    tool: Any, family: str, row: dict[str, Any], device: str, overview: Any
) -> None:
    result, calls = await _delete(tool, family, row, overview=overview)

    assert result["status"] == "error"
    assert not _sent(calls, "del_item")


@pytest.mark.parametrize(("tool", "family", "row", "device"), TOOLS)
async def test_a_device_not_found_was_not_deleted_by_this_call(
    tool: Any, family: str, row: dict[str, Any], device: str
) -> None:
    result, calls = await _delete(tool, family, row, answer={"result": "not found"})

    assert result["status"] == "error"
    assert result["deleted"] is False
    assert not _sent(calls, "reconfigure")


@pytest.mark.parametrize(("tool", "family", "row", "device"), TOOLS)
async def test_a_timed_out_delete_that_happened_is_reported(
    tool: Any, family: str, row: dict[str, Any], device: str
) -> None:
    """The device is gone, but apply=true is not carried out, and that is said."""
    result, calls = await _delete(tool, family, row, answer=TIMEOUT)

    assert result["status"] == "success"
    assert result["deleted"] is True
    assert result["applied"] is False
    assert result["delete_error"] == str(TIMEOUT)
    assert not _sent(calls, "reconfigure")


@pytest.mark.parametrize(("tool", "family", "row", "device"), TOOLS)
async def test_a_failed_delete_with_the_device_still_there(
    tool: Any, family: str, row: dict[str, Any], device: str
) -> None:
    result, calls = await _delete(tool, family, row, answer=TIMEOUT, after="unchanged")

    assert result["status"] == "error"
    assert result["deleted"] is False
    assert str(TIMEOUT) in result["error"]
    assert not _sent(calls, "reconfigure")


@pytest.mark.parametrize(("tool", "family", "row", "device"), TOOLS)
@pytest.mark.parametrize("unread", UNREAD)
async def test_a_failed_delete_with_an_unknown_result(
    tool: Any, family: str, row: dict[str, Any], device: str, unread: Any
) -> None:
    result, calls = await _delete(tool, family, row, answer=TIMEOUT, after=unread)

    assert result["status"] == "error"
    assert result["verified"] is False
    assert "deleted" not in result
    assert str(TIMEOUT) in result["error"]
    assert not _sent(calls, "reconfigure")
