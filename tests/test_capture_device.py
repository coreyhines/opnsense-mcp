"""packet_capture never guesses which device to capture on.

With the interface list unread, a fixed table from one site turned `wan` into
`ax1`, so a capture could run on the wrong interface and report success. The
registry also built the tool without a client, so the list was never read.
"""

from __future__ import annotations

import io
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from opnsense_mcp.utils.api import RequestError
from opnsense_mcp.utils.registry import build_tools

if TYPE_CHECKING:
    from opnsense_mcp.tools.packet_capture import PacketCaptureTool2

OVERVIEW = [
    {"device": "igb0", "identifier": "wan", "description": "WAN", "enabled": True},
    {"device": "igb1", "identifier": "opt3", "description": "Servers"},
    {"device": "igb2", "identifier": "", "description": ""},
]
DEVICES = b"igb0 igb1 igb2 lo0 pflog0\n"
SITE_NAMES = ["wan", "lan", "wifi", "guest", "lab", "mgmt"]


class Ssh:
    """Records every command; only `ifconfig -l` and `which` have output."""

    def __init__(
        self, devices: bytes | Exception = DEVICES, failing: str | None = None
    ) -> None:
        self.devices = devices
        self.failing = failing
        self.commands: list[str] = []

    def exec_command(self, command: str) -> tuple[Any, Any, Any]:
        self.commands.append(command)
        answer: bytes = b""
        if command == "ifconfig -l":
            if isinstance(self.devices, Exception):
                raise self.devices
            answer = self.devices
        elif command.startswith("which"):
            answer = b"/usr/sbin/tcpdump\n"
        out = io.BytesIO(answer)
        out.channel = SimpleNamespace(  # type: ignore[attr-defined]
            settimeout=lambda _seconds: None,
            recv_exit_status=lambda: int(command == self.failing),
        )
        return None, out, io.BytesIO(b"")

    def close(self) -> None:
        """Nothing to close."""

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
    monkeypatch.setattr(tool, "_get_client", lambda: ssh)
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
    "name", ["1", "igb", "igb0 igb1", "igb9", "IGB0", "any", "", " ", "igb0;reboot"]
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
    assert ssh.commands[-1] == f"ifconfig {device}"


async def test_a_failed_ifconfig_is_not_a_working_interface(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FreeBSD says "does not exist", which the old text match missed."""
    tool = _tool(monkeypatch, OVERVIEW, Ssh(failing="ifconfig igb0"))
    result = await tool.execute({"action": "test_interface", "interface": "wan"})
    assert result["status"] == "error"
