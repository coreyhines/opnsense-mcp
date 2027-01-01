"""packet_capture never waits forever on a firewall that stops answering.

These run a real paramiko client against a paramiko server over a socket pair:
most of its waits ignore the channel timeout, which a fake cannot show.
"""

from __future__ import annotations

import contextlib
import threading
import time
from typing import TYPE_CHECKING, Any

import paramiko
import pytest

from opnsense_mcp.tools import packet_capture
from opnsense_mcp.tools.packet_capture import PacketCaptureTool2
from opnsense_mcp.utils.ssh_client import OPNsenseSSHClient
from tests import login_shell

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

BIG = 5_000_000


class Firewall(paramiko.ServerInterface):
    """Accepts a login and then stalls at the chosen step."""

    def __init__(self, stall: str) -> None:
        self.stall = stall
        self.released = threading.Event()

    def check_auth_none(self, _username: str) -> int:
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_request(self, _kind: str, _chanid: int) -> int:
        if self.stall == "open":
            self.released.wait(20)
        return paramiko.OPEN_SUCCEEDED

    def check_channel_exec_request(
        self, channel: paramiko.Channel, _command: bytes
    ) -> bool:
        if self.stall == "exec":
            self.released.wait(20)
        threading.Thread(target=self._answer, args=(channel,), daemon=True).start()
        return True

    def check_channel_subsystem_request(
        self, _channel: paramiko.Channel, _name: str
    ) -> bool:
        self.released.wait(20)
        return True

    def _answer(self, channel: paramiko.Channel) -> None:
        if self.stall in {"input", "output"}:
            self.released.wait(20)
        else:
            while channel.recv(65536):
                """Read the whole script first, as the real shell does."""
        # The client has closed the connection by the time a stall is released.
        with contextlib.suppress(OSError, EOFError):
            channel.sendall(b"x" * BIG if self.stall == "big" else b"igb0\n")
            if self.stall == "exit":
                channel.shutdown_write()
                self.released.wait(20)
            channel.send_exit_status(0)
            channel.close()


@pytest.fixture
def connect(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[str], Any]]:
    servers: list[Firewall] = []

    def start(stall: str) -> PacketCaptureTool2:
        firewall = Firewall(stall)
        servers.append(firewall)
        client = login_shell.connect(firewall)
        tool = PacketCaptureTool2()
        monkeypatch.setattr(tool, "_get_client", lambda: client)
        return tool

    yield start
    for firewall in servers:
        firewall.released.set()


def test_a_script_that_nobody_reads_ends_at_the_deadline(
    connect: Callable[[str], Any],
) -> None:
    began = time.monotonic()
    with pytest.raises(TimeoutError):
        connect("input")._run_remote("#" * BIG, 0.5)
    assert time.monotonic() - began < 5


def test_the_shared_helper_has_a_deadline_too(
    connect: Callable[[str], Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """flush_dns and set_interface_address use it."""
    client = connect("output")._get_client()
    ssh = OPNsenseSSHClient(ssh_host="192.0.2.1", ssh_user="nobody")
    monkeypatch.setattr(ssh, "get_ssh_client", lambda: client)
    began = time.monotonic()
    result = ssh.execute_command("true", 0.5)
    assert result["success"] is False
    assert "0.5 seconds" in result["stderr"]
    assert time.monotonic() - began < 5


@pytest.mark.parametrize("stall", ["open", "exec", "output", "exit"])
def test_a_stall_at_any_step_ends_at_the_deadline(
    connect: Callable[[str], Any], stall: str
) -> None:
    tool = connect(stall)
    began = time.monotonic()
    with pytest.raises(TimeoutError):
        tool._run_remote("ifconfig -l", 0.5)
    assert time.monotonic() - began < 5


def test_a_stalled_download_ends_at_the_deadline(
    connect: Callable[[str], Any],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    monkeypatch.setenv("OPNSENSE_CAPTURE_DIR", str(tmp_path))
    monkeypatch.setattr(packet_capture, "SSH_READ_TIMEOUT", 0.5)
    began = time.monotonic()
    result = connect("sftp").fetch_pcap("x.pcap")
    assert result["status"] == "error"
    assert "0.5 seconds" in result["error"]
    assert time.monotonic() - began < 5


def test_output_past_the_ssh_window_does_not_block_the_command(
    connect: Callable[[str], Any],
) -> None:
    """The remote writer waits until someone reads, so reading comes first."""
    out, err, status = connect("big")._run_remote("tcpdump", 15, 1000)
    assert (out, err, status) == (b"x" * 1000, "", 0)


def test_a_normal_answer_is_complete(connect: Callable[[str], Any]) -> None:
    assert connect("none")._run_remote("ifconfig -l") == (b"igb0\n", "", 0)
