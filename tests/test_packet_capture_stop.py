"""Packet capture stop must not kill foreign tcpdump processes (#94)."""

from __future__ import annotations

from unittest.mock import patch

from opnsense_mcp.tools.packet_capture import PacketCaptureTool2
from tests.fake_ssh import FakeSsh


class _Ssh(FakeSsh):
    def __init__(self, exit_status: int) -> None:
        super().__init__()
        self.exit_status = exit_status

    def answer(self, script: str) -> tuple[bytes, bytes, int]:
        del script
        return b"", b"", self.exit_status


def test_stop_capture_scopes_pkill_to_tool_capture_file() -> None:
    """A bare ``tcpdump -i`` pattern kills every capture on the firewall."""
    tool = PacketCaptureTool2()
    client = _Ssh(0)

    with patch.object(tool, "_get_client", return_value=client):
        result = tool.stop_capture()

    (cmd,) = client.commands
    assert "mcp_capture.pcap" in cmd
    assert "tcpdump -i" not in cmd
    assert result["status"] == "success"
    assert result["stopped"] is True


def test_stop_capture_reports_not_stopped_when_pkill_matches_nothing() -> None:
    """pkill exit 1 means no tool-owned process; do not claim success."""
    tool = PacketCaptureTool2()
    client = _Ssh(1)

    with patch.object(tool, "_get_client", return_value=client):
        result = tool.stop_capture()

    assert result["status"] == "error"
    assert result["stopped"] is False
    assert result["exit_status"] == 1
