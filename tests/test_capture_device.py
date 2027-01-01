"""packet_capture never guesses which device to capture on.

With the interface list unread, a fixed table from one site turned `wan` into
`ax1`, so a capture could run on the wrong interface and report success. The
registry also built the tool without a client, so the list was never read.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from opnsense_mcp.tools.interface_list import InterfaceListTool
from opnsense_mcp.utils.api import RequestError
from opnsense_mcp.utils.registry import build_tools
from tests.fake_ssh import FakeSsh

if TYPE_CHECKING:
    from opnsense_mcp.tools.packet_capture import PacketCaptureTool2

OVERVIEW = [
    {"device": "igb0", "identifier": "wan", "description": "WAN", "enabled": True},
    {"device": "igb1", "identifier": "opt3", "description": "Servers"},
    {"device": "igb2", "identifier": "", "description": ""},
]
DEVICES = b"igb0 igb1 igb2 lo0 pflog0\n"
SITE_NAMES = ["wan", "lan", "wifi", "guest", "lab", "mgmt"]


class Ssh(FakeSsh):
    """Only `ifconfig -l` and `which` have output."""

    def __init__(
        self,
        devices: bytes | Exception = DEVICES,
        failing: str | None = None,
        stderr: bytes = b"",
    ) -> None:
        super().__init__()
        self.devices = devices
        self.failing = failing
        self.stderr = stderr

    def answer(self, script: str) -> tuple[bytes, bytes, int]:
        output = b""
        if script == "ifconfig -l":
            if isinstance(self.devices, Exception):
                raise self.devices
            output = self.devices
        elif script.startswith("which"):
            output = b"/usr/sbin/tcpdump\n"
        return output, self.stderr, int(script == self.failing)

    @property
    def captures(self) -> list[str]:
        return [c for c in self.commands if "tcpdump" in c and "which" not in c]


def _tool(
    monkeypatch: pytest.MonkeyPatch, overview: Any, ssh: Ssh
) -> PacketCaptureTool2:
    """The tool as the server builds it."""
    client = MagicMock()
    client._make_request = AsyncMock(
        side_effect=overview if isinstance(overview, Exception) else None,
        return_value=overview,
    )
    client.get_interfaces = AsyncMock(return_value=[])
    tool = build_tools(client)["packet_capture"]

    def connect() -> Ssh:
        ssh.opened += 1
        ssh.connections += 1
        return ssh

    monkeypatch.setattr(tool, "_get_client", connect)
    monkeypatch.setattr(tool, "_dev_workspace", lambda: False)
    return tool


UNREAD = [RequestError("Request timed out"), [], {"error": "unavailable"}]


@pytest.mark.parametrize("action", ["start", "test_interface"])
@pytest.mark.parametrize("overview", UNREAD)
@pytest.mark.parametrize("name", [*SITE_NAMES, "WAN", "opt3", None])
async def test_a_name_is_not_guessed_when_the_list_is_unread(
    monkeypatch: pytest.MonkeyPatch, name: str | None, overview: Any, action: str
) -> None:
    ssh = Ssh()
    params = {"action": action, **({"interface": name} if name else {})}
    result = await _tool(monkeypatch, overview, ssh).execute(params)
    assert result["status"] == "error"
    assert ssh.captures == []
    assert result["requested_interface"] == (name or "wan")
    assert "resolved_interface" not in result


async def test_the_error_says_why_the_list_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    result = await _tool(monkeypatch, UNREAD[0], Ssh()).execute({"interface": "wan"})
    assert "timed out" in result["error"]


@pytest.mark.parametrize("name", ["lan", "wifi", "guest", "lab", "mgmt"])
async def test_a_name_missing_from_a_good_list_is_not_guessed(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    ssh = Ssh()
    result = await _tool(monkeypatch, OVERVIEW, ssh).execute({"interface": name})
    assert result["status"] == "error"
    assert ssh.captures == []


@pytest.mark.parametrize("mode", ["text", "raw"])
@pytest.mark.parametrize("overview", [*UNREAD, OVERVIEW])
@pytest.mark.parametrize("device", ["igb1", "pflog0"])
async def test_a_device_the_firewall_has_still_works(
    monkeypatch: pytest.MonkeyPatch, device: str, overview: Any, mode: str
) -> None:
    ssh = Ssh()
    result = await _tool(monkeypatch, overview, ssh).execute(
        {"interface": device, "mode": mode}
    )
    assert result["status"] == "success"
    assert result["resolved_interface"] == device
    assert len(ssh.captures) == 1
    assert f"-i {device}" in ssh.captures[0]


@pytest.mark.parametrize(
    "name", ["1", "igb", "igb0 igb1", "igb9", "IGB0", "any", "", " ", "igb0;x", "-l"]
)
@pytest.mark.parametrize("overview", [UNREAD[0], OVERVIEW])
async def test_only_an_exact_device_name_is_taken_as_given(
    monkeypatch: pytest.MonkeyPatch, name: str, overview: Any
) -> None:
    """tcpdump reads `-i 1` as the first device of its own list."""
    ssh = Ssh()
    result = await _tool(monkeypatch, overview, ssh).execute({"interface": name})
    assert result["status"] == "error"
    assert ssh.captures == []


@pytest.mark.parametrize(
    "ssh_args", [(OSError("channel closed"),), (DEVICES, "ifconfig -l")]
)
async def test_an_unread_device_list_is_an_error(
    monkeypatch: pytest.MonkeyPatch, ssh_args: tuple[Any, ...]
) -> None:
    ssh = Ssh(*ssh_args)
    result = await _tool(monkeypatch, UNREAD[0], ssh).execute({"interface": "igb1"})
    assert result["status"] == "error"
    assert ssh.captures == []


@pytest.mark.parametrize(
    ("name", "device"), [("wan", "igb0"), ("opt3", "igb1"), ("servers", "igb1")]
)
async def test_the_served_tool_resolves_names_from_the_firewall(
    monkeypatch: pytest.MonkeyPatch, name: str, device: str
) -> None:
    ssh = Ssh()
    tool = _tool(monkeypatch, OVERVIEW, ssh)
    result = await tool.execute({"interface": name})
    assert result["status"] == "success"
    assert f"-i {device}" in ssh.captures[0]
    result = await tool.execute({"action": "test_interface", "interface": name})
    assert result["status"] == "success"
    assert result["requested_interface"] == name
    assert result["resolved_interface"] == device
    assert ssh.commands[-1] == f"ifconfig {device}"


@pytest.mark.parametrize(
    ("stderr", "reason"),
    [
        (b"ifconfig: interface igb0 does not exist\n", "not_found"),
        (b"Permission denied\n", "command_failed"),
    ],
)
async def test_a_failed_ifconfig_is_not_a_working_interface(
    monkeypatch: pytest.MonkeyPatch, stderr: bytes, reason: str
) -> None:
    ssh = Ssh(failing="ifconfig igb0", stderr=stderr)
    result = await _tool(monkeypatch, OVERVIEW, ssh).execute(
        {"action": "test_interface", "interface": "wan"}
    )
    assert result["status"] == "error"
    assert result["reason"] == reason
    assert result["resolved_interface"] == "igb0"


def _row(device: str, identifier: str, description: str, **more: Any) -> dict[str, Any]:
    return {
        "device": device,
        "identifier": identifier,
        "description": description,
        **more,
    }


CONFUSING = [
    _row("igb0", "wan", "igb1", enabled=True),
    _row("igb1", "opt1", "Servers", enabled=True),
    _row("igb2", "opt2", "servers"),
    _row("pflog0", "opt3", "wan", enabled=True),
]


@pytest.mark.parametrize("action", ["start", "test_interface"])
@pytest.mark.parametrize(
    ("name", "device"),
    [("igb1", "igb1"), ("wan", "igb0"), ("WAN", "igb0")],
)
async def test_device_beats_identifier_beats_description(
    monkeypatch: pytest.MonkeyPatch, name: str, device: str, action: str
) -> None:
    result = await _tool(monkeypatch, CONFUSING, Ssh()).execute(
        {"action": action, "interface": name}
    )
    assert result["status"] == "success"
    assert result["resolved_interface"] == device


async def test_a_device_outside_the_list_beats_a_description(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    overview = [_row("igb0", "wan", "pflog0", enabled=True)]
    result = await _tool(monkeypatch, overview, Ssh()).execute({"interface": "pflog0"})
    assert result["resolved_interface"] == "pflog0"


@pytest.mark.parametrize("action", ["start", "test_interface"])
async def test_a_shared_description_is_an_error_that_lists_the_devices(
    monkeypatch: pytest.MonkeyPatch, action: str
) -> None:
    """One of them being disabled is no reason to pick the other."""
    ssh = Ssh()
    result = await _tool(monkeypatch, CONFUSING, ssh).execute(
        {"action": action, "interface": "Servers"}
    )
    assert result["status"] == "error"
    assert result["reason"] == "ambiguous"
    assert "igb1, igb2" in result["error"]
    assert ssh.commands[-1] == "ifconfig -l"


@pytest.mark.parametrize("entry", [_row("igb7", "opt7", "Lab"), {"identifier": "opt7"}])
async def test_a_listed_interface_without_a_live_device_is_an_error(
    monkeypatch: pytest.MonkeyPatch, entry: dict[str, Any]
) -> None:
    ssh = Ssh()
    result = await _tool(monkeypatch, [*OVERVIEW, entry], ssh).execute(
        {"interface": "opt7"}
    )
    assert result["status"] == "error"
    assert ssh.captures == []


async def test_interface_list_shows_the_choice_when_a_name_is_shared() -> None:
    client = MagicMock()
    client._make_request = AsyncMock(return_value=CONFUSING)
    client.get_interfaces = AsyncMock(return_value=[])
    result = await InterfaceListTool(client).execute({"resolve": "servers"})
    assert result["status"] == "error"
    assert result["resolved_device"] is None
    assert result["matching_devices"] == ["igb1", "igb2"]
    assert len(result["interfaces"]) == len(CONFUSING)


@pytest.mark.parametrize(
    "params",
    [
        {"interface": "igb0", "mode": "text"},
        {"interface": "igb0", "mode": "raw"},
        {"action": "test_interface", "interface": "igb0"},
        {"action": "test"},
        {"action": "test_tcpdump"},
        {"action": "stop"},
    ],
)
async def test_every_command_has_a_timeout_and_closes_its_session(
    monkeypatch: pytest.MonkeyPatch, params: dict[str, Any]
) -> None:
    """`exec_command` of the fake asserts the timeout."""
    ssh = Ssh()
    await _tool(monkeypatch, OVERVIEW, ssh).execute(params)
    assert ssh.commands
    assert ssh.opened == 0


@pytest.mark.parametrize(
    "action", ["", "Start", "start ", "nosuch", None, 5, ["start"]]
)
async def test_an_unknown_action_never_reaches_ssh(
    monkeypatch: pytest.MonkeyPatch, action: Any
) -> None:
    ssh = Ssh()
    connect = MagicMock(return_value=ssh)
    tool = _tool(monkeypatch, OVERVIEW, ssh)
    monkeypatch.setattr(tool, "_get_client", connect)
    result = await tool.execute({"action": action, "interface": "igb0"})
    assert result["status"] == "error"
    connect.assert_not_called()


NAN, INF = float("nan"), float("inf")


@pytest.mark.parametrize(
    "params",
    [
        *({"duration": bad} for bad in (NAN, INF, -INF, True, "5", [], None, 10**400)),
        *({"count": bad} for bad in (NAN, INF, True, "5", 2.5, [])),
        *(
            {"preview_bytes": bad}
            for bad in (NAN, INF, True, "5", 2.5, -1, 10_000_001, [])
        ),
    ],
)
async def test_a_number_that_is_none_is_refused_before_any_connection(
    monkeypatch: pytest.MonkeyPatch, params: dict[str, Any]
) -> None:
    ssh = Ssh()
    result = await _tool(monkeypatch, OVERVIEW, ssh).execute(
        {"interface": "igb0", **params}
    )
    assert result["status"] == "error"
    assert ssh.connections == 0


async def test_whole_floats_and_a_null_preview_are_fine(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ssh = Ssh()
    result = await _tool(monkeypatch, OVERVIEW, ssh).execute(
        {"interface": "igb0", "count": 5.0, "duration": 1.5, "preview_bytes": None}
    )
    assert result["status"] == "success"
    assert ssh.captures == ["sudo timeout 1.5 tcpdump -nnevvv -i igb0 -c 5"]


@pytest.mark.parametrize(
    "numbers",
    [{"duration": "5"}, {"duration": NAN}, {"count": "5"}, {"preview_bytes": "5"}],
)
async def test_start_capture_checks_its_numbers_itself(
    monkeypatch: pytest.MonkeyPatch, numbers: dict[str, Any]
) -> None:
    ssh = Ssh()
    result = await _tool(monkeypatch, OVERVIEW, ssh).start_capture("igb0", **numbers)
    assert result["status"] == "error"
    assert ssh.connections == 0
