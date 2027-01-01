"""Caller text reaches a program unchanged, whatever the login shell is.

sshd gives a command to the account's login shell first. On OPNsense that is
csh for root, where quoting made for a POSIX shell does not hold. These tests
run a real shell behind a real paramiko server.
"""

from __future__ import annotations

import ast
import os
import shlex
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock, MagicMock

import pytest

import opnsense_mcp
from opnsense_mcp.tools.interface_address import SetInterfaceAddressTool
from opnsense_mcp.tools.packet_capture import PacketCaptureTool2
from opnsense_mcp.utils import ssh_client
from opnsense_mcp.utils.ssh_client import OPNsenseSSHClient
from tests.login_shell import CSH, SH, LoginShell, connect

if TYPE_CHECKING:
    from collections.abc import Callable

FIXED = "/bin/sh -s"
SHELLS = [
    pytest.param(SH, id="sh"),
    pytest.param(
        CSH,
        id="csh",
        marks=pytest.mark.skipif(CSH is None, reason="no csh installed: apt tcsh"),
    ),
]
TEXTS = [
    "port 53 and !host 192.0.2.1",
    "!! and !# and !$",
    'it\'s "quoted"',
    "$HOME ${PATH} $$",
    "`echo marker`",
    "$(echo marker)",
    "100%s %d",
    r"back\slash \\ \n",
    "a;b|c&d>e<f*?[g]{h,i}~#^",
    "ünï ☃",
    "}",
]


@pytest.fixture(params=SHELLS)
def server(request: pytest.FixtureRequest, tmp_path: Path) -> LoginShell:
    return LoginShell(request.param, tmp_path)


@pytest.fixture
def remote(server: LoginShell, monkeypatch: pytest.MonkeyPatch) -> LoginShell:
    """Every SSH connection of the tools goes to ``server``."""

    def get(_self: Any) -> Any:
        return connect(server)

    monkeypatch.setattr(OPNsenseSSHClient, "get_ssh_client", get)
    monkeypatch.setattr(PacketCaptureTool2, "_dev_workspace", lambda _self: False)
    return server


@pytest.mark.skipif("CI" not in os.environ, reason="only CI must have a csh")
def test_ci_has_a_csh() -> None:
    assert CSH


@pytest.mark.skipif(CSH is None, reason="no csh installed: apt tcsh")
def test_the_csh_here_breaks_posix_quoting(tmp_path: Path) -> None:
    """Without this, the csh cases could pass on a shell that is no csh."""
    client = connect(LoginShell(str(CSH), tmp_path))
    _in, out, _err = client.exec_command(f"printf %s {shlex.quote('a !b')}", timeout=10)
    assert out.read() != b"a !b"
    client.close()


@pytest.mark.parametrize("mode", ["text", "raw"])
@pytest.mark.parametrize("text", TEXTS)
async def test_a_filter_arrives_as_one_argument(
    remote: LoginShell, text: str, mode: str
) -> None:
    result = await PacketCaptureTool2().execute(
        {"interface": "igb0", "filter": text, "mode": mode, "duration": 1}
    )
    assert result["status"] == "success"
    shown = (
        result["tcpdump_output"]
        if mode == "text"
        else bytes.fromhex(result["pcap_preview"]).decode()
    )
    assert shown.endswith(f"[--]\n[{text}]\n")
    assert set(remote.commands) == {FIXED}


@pytest.mark.parametrize("text", TEXTS)
async def test_a_reason_arrives_as_one_argument(remote: LoginShell, text: str) -> None:
    client = MagicMock()

    async def answer(_method: str, url: str, **_kwargs: Any) -> Any:
        if "search_item" in url:
            return {"rows": [{"uuid": "opt1", "if": "igb0"}]}
        return {"interface": {}}

    client._make_request = AsyncMock(side_effect=answer)
    result = await SetInterfaceAddressTool(client).execute(
        {
            "interface": "opt1",
            "address": "192.0.2.1",
            "subnet_bits": 24,
            "reason": text,
        }
    )
    # The stub runs no PHP, so nothing was saved and there is nothing to read.
    assert result["status"] == "error"
    assert set(remote.commands) == {FIXED}
    assert len(remote.commands) == 3
    assert list(remote.home.glob("opnsense-mcp-setaddr*")) == []
    sent = remote.home / "sent"
    assert sent.read_text().splitlines().count(f"[MCP_REASON={text}]") == 1


@pytest.mark.parametrize("text", [*TEXTS, "one\ntwo", "tab\there", "\r"])
def test_quoted_text_survives_the_helper(server: LoginShell, text: str) -> None:
    out, err, status = ssh_client.run_script(
        connect(server), f"printf %s {shlex.quote(text)}"
    )
    assert (out.decode(), err, status) == (text, "", 0)


def test_a_command_cannot_swallow_the_rest_of_the_script(server: LoginShell) -> None:
    out, err, status = ssh_client.run_script(
        connect(server), "cat\nread x\necho after\necho oops >&2\n(exit 7)"
    )
    assert (out, err, status) == (b"after\n", "oops\n", 7)


def test_large_output_on_both_streams_does_not_block(server: LoginShell) -> None:
    script = "head -c 5000000 /dev/zero >&2; head -c 5000000 /dev/zero; echo done"
    out, err, status = ssh_client.run_script(connect(server), script)
    assert (len(out), status) == (5_000_005, 0)
    assert len(err) == ssh_client.STDERR_LIMIT


def test_a_script_that_arrives_in_part_runs_nothing(server: LoginShell) -> None:
    """A connection lost halfway must not run the first half."""
    client = connect(server)
    channel = client.get_transport().open_session()
    channel.exec_command(FIXED)
    whole = ssh_client.wrap_script("echo one\necho two")
    channel.sendall(whole[: whole.index("two")].encode())
    channel.shutdown_write()
    assert channel.makefile("rb").read() == b""
    assert channel.recv_exit_status() != 0
    client.close()


@pytest.mark.parametrize("text", ["a\0b", "a\ud800b"])
def test_text_that_cannot_be_sent_is_refused(text: str) -> None:
    client = MagicMock()
    with pytest.raises(ValueError):  # noqa: PT011 - UnicodeEncodeError is one
        ssh_client.run_script(client, f"echo {shlex.quote(text)}")
    client.exec_command.assert_not_called()


CONTROL = [
    "\n",
    "a\n",
    "\ta",
    "a\nb",
    "a\rb",
    "a\tb",
    "a\0b",
    "a\x1bb",
    "a\x7fb",
    "a\x85b",
    "a\u2028b",
]


@pytest.mark.parametrize("text", CONTROL)
async def test_control_characters_are_refused(
    text: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    connects = MagicMock()
    monkeypatch.setattr(OPNsenseSSHClient, "get_ssh_client", connects)
    result = await PacketCaptureTool2().execute({"interface": "igb0", "filter": text})
    assert result["status"] == "error"
    assert "control character" in result["error"]
    client = MagicMock()
    result = await SetInterfaceAddressTool(client).execute(
        {
            "interface": "opt1",
            "address": "192.0.2.1",
            "subnet_bits": 24,
            "reason": text,
        }
    )
    assert result["status"] == "error"
    assert "control character" in result["error"]
    client._make_request.assert_not_called()
    connects.assert_not_called()


def test_one_place_runs_commands_and_sends_fixed_text() -> None:
    """Nothing else in the package may call exec_command."""
    calls = []
    for path in Path(next(iter(opnsense_mcp.__path__))).rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Attribute) and node.attr == "invoke_shell":
                calls.append((path.name, node.attr))
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "exec_command"
            ):
                calls.append((path.name, ast.unparse(node.args[0])))
    assert calls == [("ssh_client.py", "REMOTE_COMMAND")]
    assert ssh_client.REMOTE_COMMAND == FIXED


def test_a_failed_login_closes_its_client(monkeypatch: pytest.MonkeyPatch) -> None:
    client = MagicMock()
    client.connect.side_effect = OSError("refused")
    monkeypatch.setattr(ssh_client.paramiko, "SSHClient", lambda: client)
    with pytest.raises(OSError, match="refused"):
        OPNsenseSSHClient(ssh_host="192.0.2.1", ssh_user="nobody").get_ssh_client()
    client.close.assert_called_once()


def test_error_text_that_cannot_be_read_is_an_error() -> None:
    client, out, err = MagicMock(), MagicMock(), MagicMock()
    out.read.return_value = b""
    err.read.side_effect = OSError("gone")
    client.exec_command.return_value = (None, out, err)
    with pytest.raises(OSError, match="gone"):
        ssh_client.run_script(client, "true")


@pytest.mark.parametrize(
    "bad",
    [
        *({"subnet_bits": n} for n in (True, 24.5, float("nan"), float("inf"), "x")),
        *({"reason": r} for r in (False, [], 5)),
    ],
)
async def test_an_address_change_checks_its_types_first(bad: dict[str, Any]) -> None:
    client = MagicMock()
    result = await SetInterfaceAddressTool(client).execute(
        {"interface": "opt1", "address": "192.0.2.1", "subnet_bits": 24, **bad}
    )
    assert result["status"] == "error"
    client._make_request.assert_not_called()
