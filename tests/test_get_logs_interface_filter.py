"""get_logs interface filter resolves caller names to devices (#71).

filterlog rows carry the device (`vlan01`, `ax1`). The filter compared that
to the caller's string unchanged, so `interface="wan"` or `"opt13"` matched
nothing. Rows here are a live diagnostics/firewall/log capture.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from opnsense_mcp.tools.firewall_logs import FirewallLogsTool
from opnsense_mcp.tools.get_logs import GetLogsTool
from opnsense_mcp.utils.firewall_log_normalize import normalize_log_dict

FIX = Path(__file__).parent / "fixtures" / "opnsense-26.7.3"
ROWS = json.loads((FIX / "firewall_log_rows.json").read_text())["rows"]
OVERVIEW = json.loads((FIX / "interfaces_overview_export_min.json").read_text())["rows"]


def _tool(overview: Any = OVERVIEW) -> FirewallLogsTool:
    client = MagicMock()
    client.get_firewall_logs = AsyncMock(return_value=ROWS)
    if isinstance(overview, Exception):
        client._make_request = AsyncMock(side_effect=overview)
    else:
        client._make_request = AsyncMock(return_value=overview)
    return FirewallLogsTool(client=client)


def test_captured_rows_normalize_to_non_empty_values() -> None:
    """The normalizer's key choices against a real response, not a hand fixture."""
    for row in ROWS:
        norm = normalize_log_dict(row)
        for key in ("interface", "action", "protocol", "src_ip", "dst_ip"):
            assert norm[key], (key, row)
        assert norm["timestamp"] == row["__timestamp__"]
        assert norm["rule_number"] == row["rulenr"]
        assert isinstance(norm["dst_port"], int)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("asked", "devices"),
    [
        ("wan", {"ax1"}),
        ("WAN", {"ax1"}),
        ("opt13", {"vlan01"}),
        ("VLAN10Podman", {"vlan01"}),
        ("ax1", {"ax1"}),
    ],
)
async def test_identifier_description_or_device_select_the_device_rows(
    asked: str, devices: set[str]
) -> None:
    logs = await _tool().get_firewall_logs(limit=50, interface=asked)

    assert logs
    assert {row["interface"] for row in logs} == devices


@pytest.mark.asyncio
@pytest.mark.parametrize("asked", ["nosuch", "AX1", "Unassigned Interface!"])
async def test_an_unknown_name_is_an_error(asked: str) -> None:
    result = await GetLogsTool(client=_tool().client).execute({"interface": asked})
    assert result["status"] == "error"
    assert result["logs"] == []


@pytest.mark.asyncio
async def test_a_known_interface_without_rows_is_still_success() -> None:
    result = await GetLogsTool(client=_tool().client).execute({"interface": "igb0"})
    assert result["status"] == "success"
    assert result["logs"] == []


def _entry(device: str, identifier: str, description: str) -> dict[str, str]:
    return {"device": device, "identifier": identifier, "description": description}


@pytest.mark.asyncio
async def test_device_beats_identifier_beats_description() -> None:
    tool = _tool(
        [_entry("vlan01", "wan", "ax1"), _entry("ax1", "opt1", "wan")],
    )
    for asked, device in (("ax1", "ax1"), ("wan", "vlan01")):
        logs = await tool.get_firewall_logs(limit=50, interface=asked)
        assert {row["interface"] for row in logs} == {device}


@pytest.mark.asyncio
async def test_a_shared_description_is_an_error_that_lists_the_devices() -> None:
    client = _tool(
        [_entry("vlan01", "opt1", "Servers"), _entry("ax1", "opt2", "servers")]
    ).client
    result = await GetLogsTool(client=client).execute({"interface": "Servers"})
    assert result["status"] == "error"
    assert "ax1, vlan01" in result["error"]


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["src_port", "dst_port"])
@pytest.mark.parametrize("port", ["https", "44x", "443.5", 443.5, -1, 65536, True, []])
async def test_a_port_that_is_no_number_is_an_error(name: str, port: Any) -> None:
    """It used to be dropped, and every row came back as a match."""
    result = await GetLogsTool(client=_tool().client).execute({name: port})
    assert result["status"] == "error"
    assert result["logs"] == []


@pytest.mark.asyncio
async def test_filters_applied_names_only_what_was_applied() -> None:
    tool = GetLogsTool(client=_tool().client)
    result = await tool.execute({"limit": 5, "dst_port": 443.0, "src_ip": ""})
    assert result["filters_applied"] == {"limit": 5, "dst_port": 443}
    assert all(int(row["dstport"]) == 443 for row in result["logs"])
    assert (await tool.execute({"limit": 0}))["filters_applied"] == {}
    result = await tool.execute({"interface": "wan", "src_port": "53"})
    assert result["filters_applied"] == {
        "limit": 50,
        "src_port": 53,
        "interface": "wan",
    }


@pytest.mark.asyncio
async def test_an_unreadable_overview_still_filters_by_device() -> None:
    tool = _tool(overview=RuntimeError("overview down"))

    logs = await tool.get_firewall_logs(limit=50, interface="ax1")

    assert {row["interface"] for row in logs} == {"ax1"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "overview", [RuntimeError("overview down"), [], {"error": "unavailable"}, [{}]]
)
@pytest.mark.parametrize("asked", ["wan", "opt13", "ax9"])
async def test_a_name_is_an_error_when_the_overview_is_unread(
    asked: str, overview: Any
) -> None:
    """Rows would be missing from an answer that says success."""
    tool = GetLogsTool(client=_tool(overview=overview).client)

    result = await tool.execute({"interface": asked})

    assert result["status"] == "error"
    assert result["logs"] == []
    assert "total_retrieved" not in result
    if isinstance(overview, Exception):
        assert str(overview) in result["error"]
    assert (await tool.execute({}))["status"] == "success"
