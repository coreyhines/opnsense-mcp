"""A capture filter stays a filter and never becomes a tcpdump option.

Quoting keeps it one shell word, but it was the last argument with nothing
marking the end of options, and tcpdump runs as root on the firewall.
"""

from __future__ import annotations

import shlex
from typing import Any

import pytest

from opnsense_mcp.tools.packet_capture import PacketCaptureTool2
from tests.fake_ssh import FakeSsh


class Ssh(FakeSsh):
    """Every command succeeds; `igb0` is the only device."""

    def answer(self, script: str) -> tuple[bytes, bytes, int]:
        del script
        return b"igb0\n", b"", 0

    @property
    def captures(self) -> list[list[str]]:
        """The argv of each tcpdump, as /bin/sh would split it."""
        return [
            shlex.split(command)
            for command in self.commands
            if command.startswith("sudo") and "tcpdump" in command
        ]


@pytest.fixture
def ssh(monkeypatch: pytest.MonkeyPatch) -> Ssh:
    session = Ssh()
    monkeypatch.setattr(PacketCaptureTool2, "_get_client", lambda _self: session)
    monkeypatch.setattr(PacketCaptureTool2, "_dev_workspace", lambda _self: False)
    return session


@pytest.mark.parametrize("mode", ["text", "raw"])
@pytest.mark.parametrize("text", ["-n", "-", "--", "  -n", "\t\n-n", "--version", 5])
async def test_a_filter_that_looks_like_an_option_is_refused(
    ssh: Ssh, text: Any, mode: str
) -> None:
    result = await PacketCaptureTool2().execute(
        {"interface": "igb0", "filter": text, "mode": mode}
    )
    assert result["status"] == "error"
    assert ssh.captures == []


@pytest.mark.parametrize("mode", ["text", "raw"])
@pytest.mark.parametrize(("duration", "count"), [(5, None), (0, 3), (5, 3), (0, None)])
async def test_options_end_before_the_filter_in_every_command(
    ssh: Ssh, duration: int, count: int | None, mode: str
) -> None:
    wanted = "tcp port 443 and not host 192.0.2.1"
    result = await PacketCaptureTool2().start_capture(
        "igb0", f" {wanted} ", duration, count, mode=mode
    )
    assert result["status"] == "success"
    (argv,) = ssh.captures
    assert argv[-2:] == ["--", wanted]
    assert argv.count("--") == 1


@pytest.mark.parametrize("text", ["", "  ", None])
async def test_no_filter_adds_no_argument(ssh: Ssh, text: str | None) -> None:
    result = await PacketCaptureTool2().execute({"interface": "igb0", "filter": text})
    assert result["status"] == "success"
    assert ssh.captures[0][-2:] == ["-i", "igb0"]
