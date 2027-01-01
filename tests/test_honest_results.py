"""A tool reports only what it checked: failed, cut and partial reads say so."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

import pytest

from opnsense_mcp.tools.firewall_logs import FILTER_OVERFETCH_MIN
from opnsense_mcp.tools.get_logs import GetLogsTool
from opnsense_mcp.tools.packet_capture import PacketCaptureTool2
from opnsense_mcp.utils.dhcp_scope import (
    resolve_kea_scope,
    resolve_scope_from_selectors,
)
from tests.fake_ssh import FakeSsh

if TYPE_CHECKING:
    from pathlib import Path

LINE = b"12:00:00 IP 192.0.2.1.5 > 192.0.2.2.53: UDP\n"


class Ssh(FakeSsh):
    """Every capture answers with the given output and exit status."""

    def __init__(self, output: bytes, errors: bytes, status: int) -> None:
        super().__init__()
        self.result = output, errors, status

    def answer(self, script: str) -> tuple[bytes, bytes, int]:
        if script == "ifconfig -l":
            return b"igb0\n", b"", 0
        return self.result


async def _capture(
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    output: bytes = b"",
    errors: bytes = b"",
    status: int = 124,
    preview_bytes: int = 1000,
) -> dict[str, Any]:
    session = Ssh(output, errors, status)
    monkeypatch.setattr(PacketCaptureTool2, "_get_client", lambda _self: session)
    return await PacketCaptureTool2().start_capture(
        "igb0", "", 5, preview_bytes=preview_bytes, mode=mode
    )


@pytest.mark.parametrize("mode", ["text", "raw"])
@pytest.mark.parametrize("status", [1, 125, 126, 127, 137, -1])
async def test_a_failed_tcpdump_is_an_error(
    monkeypatch: pytest.MonkeyPatch, mode: str, status: int
) -> None:
    """It was a success whose reason stood only in stderr."""
    result = await _capture(monkeypatch, mode, LINE, b"tcpdump: syntax error\n", status)
    assert result["status"] == "error"
    assert result["exit_status"] == status
    assert "syntax error" in result["error"]
    # Packets from before the failure are kept.
    assert result.get("flows") or result.get("bytes")


@pytest.mark.parametrize("mode", ["text", "raw"])
@pytest.mark.parametrize("status", [0, 124])
async def test_a_capture_ends_normally_by_count_or_by_time(
    monkeypatch: pytest.MonkeyPatch, mode: str, status: int
) -> None:
    result = await _capture(monkeypatch, mode, status=status)
    assert result["status"] == "success"
    assert result["truncated"] is False
    assert "note" not in result


@pytest.mark.parametrize("mode", ["text", "raw"])
@pytest.mark.parametrize(("size", "cut"), [(99, False), (100, False), (101, True)])
async def test_cut_output_says_so(
    monkeypatch: pytest.MonkeyPatch, mode: str, size: int, cut: bool
) -> None:
    result = await _capture(monkeypatch, mode, b"x" * size, preview_bytes=100)
    shown = (
        result["tcpdump_output"]
        if mode == "text"
        else bytes.fromhex(result["pcap_preview"])
    )
    assert len(shown) == min(size, 100)
    assert result["truncated"] is cut
    assert ("note" in result) is cut


def _fetch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, stat: Any
) -> tuple[dict[str, Any], MagicMock]:
    monkeypatch.setenv("OPNSENSE_CAPTURE_DIR", str(tmp_path))
    session = MagicMock()
    sftp = session.open_sftp.return_value
    sftp.stat.side_effect = stat
    monkeypatch.setattr(PacketCaptureTool2, "_get_client", lambda _self: session)
    return PacketCaptureTool2().fetch_pcap("x.pcap"), sftp


def test_fetch_without_a_remote_file_keeps_the_local_one(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """start never writes the file, and a failed get() empties the local one."""
    result, sftp = _fetch(monkeypatch, tmp_path, FileNotFoundError())
    assert result["status"] == "error"
    assert result["reason"] == "no_capture_file"
    sftp.get.assert_not_called()


def test_fetch_gives_the_age_of_the_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    result, _sftp = _fetch(monkeypatch, tmp_path, [MagicMock(st_mtime=0x60000000)])
    assert result["status"] == "success"
    assert result["remote_modified"].startswith("2021-01-14T")


@pytest.mark.parametrize(
    ("status", "errors", "said"),
    [(1, b"", "No process"), (1, b"sudo: no", "sudo: no"), (3, b"", "exit 3")],
)
def test_stop_does_not_call_a_refusal_nothing_to_stop(
    monkeypatch: pytest.MonkeyPatch, status: int, errors: bytes, said: str
) -> None:
    session = Ssh(b"", errors, status)
    monkeypatch.setattr(PacketCaptureTool2, "_get_client", lambda _self: session)
    result = PacketCaptureTool2().stop_capture()
    assert result["stopped"] is False
    assert said in result["error"]


class LogClient:
    """A log of ``size`` rows, newest first; the last one is a block."""

    def __init__(self, size: int) -> None:
        self.rows = [{"action": "pass", "interface": "igb0"}] * (size - 1)
        self.rows.append({"action": "block", "interface": "igb0"})

    async def get_firewall_logs(self, limit: int | None = 100) -> list[dict[str, Any]]:
        """Without a limit the firewall answers with 1000 rows."""
        return self.rows[: limit or 1000]


@pytest.mark.parametrize(
    ("size", "limit", "found", "searched", "complete"),
    [
        (FILTER_OVERFETCH_MIN - 1, 5, 1, FILTER_OVERFETCH_MIN - 1, True),
        (FILTER_OVERFETCH_MIN, 5, 1, FILTER_OVERFETCH_MIN, False),
        (FILTER_OVERFETCH_MIN + 1, 5, 0, FILTER_OVERFETCH_MIN, False),
        (1001, 0, 0, 1000, False),
    ],
)
async def test_a_filtered_log_read_says_how_far_it_looked(
    size: int, limit: int, found: int, searched: int, complete: bool
) -> None:
    """No rows must not read as "never logged" when older rows exist."""
    result = await GetLogsTool(LogClient(size)).execute(
        {"limit": limit, "action": "block"}
    )
    assert result["status"] == "success"
    assert result["total_retrieved"] == found
    assert result["rows_searched"] == searched
    assert result["search_complete"] is complete
    assert ("note" in result) is not complete


async def test_matches_past_the_limit_are_mentioned() -> None:
    result = await GetLogsTool(LogClient(50)).execute({"limit": 5, "action": "pass"})
    assert result["total_retrieved"] == 5
    assert result["search_complete"] is True
    assert "49 rows matched" in result["note"]


async def test_an_unfiltered_log_read_has_no_search_report() -> None:
    result = await GetLogsTool(LogClient(50)).execute({"limit": 5})
    assert "rows_searched" not in result


async def _scope(request: Any, backend: str, **selectors: Any) -> Any:
    selectors = {"subnet": None, "interface": None} | selectors
    if backend == "kea":
        return await resolve_kea_scope(request, family="ipv4", **selectors)
    return await resolve_scope_from_selectors(
        request, range_search_endpoint="/ranges", **selectors
    )


@pytest.mark.parametrize("backend", ["kea", "dnsmasq"])
@pytest.mark.parametrize("answer", [TimeoutError("timed out"), [], {}, None])
async def test_an_unread_interface_list_is_not_an_unknown_interface(
    answer: Any, backend: str
) -> None:
    async def request(_method: str, _endpoint: str) -> Any:
        if isinstance(answer, Exception):
            raise answer
        return answer

    with pytest.raises(ValueError, match="could not be read"):
        await _scope(request, backend, interface="lan")


@pytest.mark.parametrize("backend", ["kea", "dnsmasq"])
async def test_an_interface_missing_from_a_read_list_is_unknown(backend: str) -> None:
    async def request(_method: str, _endpoint: str) -> Any:
        return [{"identifier": "wan", "device": "igb0"}]

    with pytest.raises(ValueError, match="Unknown interface"):
        await _scope(request, backend, interface="lan")


async def test_a_subnet_alone_needs_no_interface_list() -> None:
    async def request(_method: str, endpoint: str) -> Any:
        if "overview" in endpoint:
            raise TimeoutError
        return {"rows": [{"subnet": "192.0.2.0/24", "interface": "opt1"}]}

    scope = await _scope(request, "dnsmasq", subnet="192.0.2.0/24")
    assert scope.interface == "opt1"


@pytest.mark.parametrize("action", ["test", "test_tcpdump"])
@pytest.mark.parametrize(("status", "said"), [(0, "success"), (1, "error")])
async def test_a_failed_check_command_is_an_error(
    monkeypatch: pytest.MonkeyPatch, action: str, status: int, said: str
) -> None:
    session = Ssh(b"/usr/sbin/tcpdump\n", b"", status)
    monkeypatch.setattr(PacketCaptureTool2, "_get_client", lambda _self: session)
    result = await PacketCaptureTool2().execute({"action": action})
    assert result["status"] == said


@pytest.mark.parametrize(("status", "missing"), [(1, True), (-1, False)])
async def test_a_lost_check_does_not_say_that_tcpdump_is_missing(
    monkeypatch: pytest.MonkeyPatch, status: int, missing: bool
) -> None:
    session = Ssh(b"", b"", status)
    monkeypatch.setattr(PacketCaptureTool2, "_get_client", lambda _self: session)
    result = await PacketCaptureTool2().execute({"action": "test_tcpdump"})
    assert result["status"] == "error"
    assert ("exit_status" not in result) is missing
