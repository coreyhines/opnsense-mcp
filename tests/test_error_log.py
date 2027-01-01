"""No log line may repeat what a caller passed, whatever goes wrong in a tool.

An argument can be a key or a password pasted into the wrong field, and an
exception message often quotes the value that caused it.
"""

from __future__ import annotations

import ast
import asyncio
import gc
import io
import json
import logging
import socket
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import paramiko
import pydantic
import pytest
import requests
from fastmcp.client import Client
from fastmcp.exceptions import ToolError

from opnsense_mcp import fastmcp_server, server
from opnsense_mcp.tools.alias_write import MkAliasTool
from opnsense_mcp.tools.interface_list import InterfaceListTool
from opnsense_mcp.tools.packet_capture import PacketCaptureTool2
from opnsense_mcp.tools.ula_dns_apply import ApplyDnsUlaTool
from opnsense_mcp.utils.api import OPNsenseClient
from opnsense_mcp.utils.apply import ApplyError
from opnsense_mcp.utils.safe_log import (
    NOT_SHOWN,
    install_safe_logging,
    shown_endpoint,
    shown_id,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

SECRET = "fake-secret-not-a-real-one"
UUID = "00000000-0000-4000-8000-000000000000"


class Answers:
    """Stands in for both HTTP sessions and repeats the request in each failure."""

    def __init__(self, kind: str) -> None:
        self.kind = kind

    def request(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        asked = f"{method} {url} {json.dumps(kwargs, default=str)} {SECRET}"
        if self.kind == "unreachable":
            raise requests.exceptions.ConnectionError(asked)
        response = requests.Response()
        response.url = url
        if self.kind == "refused":
            response.status_code = 400
            response._content = json.dumps({"errorMessage": asked}).encode()
        elif self.kind == "unapplied" and any(
            verb in url for verb in ("reconfigure", "apply", "restart")
        ):
            raise requests.exceptions.ReadTimeout(asked)
        elif self.kind == "unapplied":
            saved = {"result": "saved", "uuid": UUID, "rows": [], "total": 0}
            response.status_code = 200
            response._content = json.dumps(saved).encode()
        elif self.kind == "failed":
            response.status_code = 200
            response._content = json.dumps(
                {"result": "failed", "validations": {"field": asked}}
            ).encode()
        else:
            response.status_code = 200
            response._content = json.dumps({"rows": [], "total": 0}).encode()
        return response

    def get(self, url: str, **kwargs: Any) -> requests.Response:
        return self.request("GET", url, **kwargs)


KINDS = ("unreachable", "refused", "failed", "unapplied", "empty")


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every way out of the process fails, quoting the secret."""

    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise OSError(f"cannot reach {SECRET} {args} {kwargs}")

    async def no_wait(*_args: Any) -> None:
        return None

    monkeypatch.setattr(paramiko.SSHClient, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(asyncio, "sleep", no_wait)


def _client(kind: str) -> OPNsenseClient:
    client = OPNsenseClient(
        {"firewall_host": "firewall.invalid", "api_key": "k", "api_secret": "s"}
    )
    client.session = client.long_session = Answers(kind)  # type: ignore[assignment]
    client.ssh_config = {"host": "firewall.invalid", "user": "nobody", "key": None}
    return client


def _exposed(kind: str) -> dict[str, Any]:
    client = _client(kind)
    return fastmcp_server.build_groups(
        fastmcp_server.build_tools(
            client, extra=fastmcp_server.build_shaper_tools(client)
        )
    )


def _plausible(spec: dict[str, Any]) -> Any:
    if "default" in spec:
        return spec["default"]
    if spec.get("enum"):
        return spec["enum"][0]
    return {
        "integer": 1,
        "number": 1,
        "boolean": True,
        "array": ["192.0.2.1"],
        "object": {},
    }.get(spec.get("type"), "192.0.2.1")


def _calls(name: str, tool: Any) -> list[dict[str, Any]]:
    """Arguments for every action: the secret in each field, then in all."""
    calls = []
    members = getattr(tool, "members", None) or {None: tool}
    for action, member in members.items():
        aliases = tool._aliases_for(member) if action else {}
        fields = {
            aliases.get(field, field): spec
            for field, spec in (member.input_schema.get("properties") or {}).items()
        }
        base = {field: _plausible(spec) for field, spec in fields.items()}
        chosen = {"action": action} if action else {}
        calls.append({**base, **chosen})
        calls.append({**dict.fromkeys(fields, SECRET), **chosen})
        calls.extend({**base, field: SECRET, **chosen} for field in fields)
        calls.extend({**base, field: [SECRET], **chosen} for field in fields)
    calls.append({"action": SECRET})
    return calls


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("name", sorted(_exposed("empty")))
async def test_no_tool_logs_an_argument(
    name: str, kind: str, caplog: pytest.LogCaptureFixture, no_network: None
) -> None:
    """Every action, every field, at DEBUG, against five kinds of failure."""
    caplog.set_level(logging.DEBUG)
    tools = _exposed(kind)
    leaks = set()
    for arguments in _calls(name, tools[name]):
        caplog.clear()
        await server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            },
            tools,
        )
        for line in caplog.text.splitlines():
            if SECRET in line.lower():
                leaks.add(f"{arguments.get('action')}: {line.strip()[:160]}")
    assert not leaks, "\n".join(sorted(leaks))


def _run_stdio(
    monkeypatch: pytest.MonkeyPatch, lines: list[str], kind: str = "empty"
) -> None:
    monkeypatch.setattr(server, "require_live_credentials_or_mock_flag", lambda: None)
    monkeypatch.setattr(server, "get_opnsense_client", lambda _config: _client(kind))
    monkeypatch.setattr("sys.stdin", io.StringIO("\n".join(lines) + "\n"))
    server.main()


def _call(name: str, arguments: Any) -> str:
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    )


def test_stdio_names_the_tool_and_the_frames_but_not_the_value(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    _run_stdio(
        monkeypatch,
        [_call("config_backup", {"action": "list", "limit": SECRET})],
    )

    assert json.loads(capsys.readouterr().out)["id"] == 1
    assert SECRET not in caplog.text
    assert "Tool config_backup action list failed" in caplog.text
    assert "ValueError" in caplog.text
    assert "config_backup.py" in caplog.text
    assert "in execute" in caplog.text


@pytest.mark.parametrize(
    ("line", "answers"),
    [
        (f'{{"jsonrpc": "2.0", "id": 7, "method": "{SECRET}', 1),
        (json.dumps([SECRET]), 1),
        (json.dumps(SECRET), 1),
        (_call("config_backup", [SECRET]), 1),
        (_call(SECRET, {"action": SECRET}), 1),
        (_call("shaper", {"action": [SECRET]}), 1),
    ],
)
def test_stdio_survives_a_malformed_request_without_quoting_it(
    line: str,
    answers: int,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A JSON array as the first line used to end the process."""
    caplog.set_level(logging.DEBUG)
    _run_stdio(monkeypatch, [line, _call("system", {"action": "help"})])

    assert SECRET not in caplog.text
    assert len(capsys.readouterr().out.splitlines()) == answers + 1


def test_a_client_that_hangs_up_during_an_error_gets_no_traceback_printed(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The interpreter would print the chain, and with it the first error."""

    class Closed(io.StringIO):
        def write(self, text: str) -> int:
            raise BrokenPipeError(32, SECRET)

    monkeypatch.setattr("sys.stdout", Closed())
    with pytest.raises(SystemExit) as stopped:
        _run_stdio(monkeypatch, [_call("system", {"action": "help"})])

    assert stopped.value.code == 1
    assert stopped.value.__suppress_context__
    assert "Server stopped" in caplog.text
    assert "errno 32" in caplog.text
    assert SECRET not in caplog.text


HOST = {
    "uuid": SECRET,
    "hostname": SECRET,
    "domain": "example.com",
    "current": "2001:db8::1",
    "proposed": "2001:db8:1::1",
}


def _stored(**changes: Any) -> dict[str, Any]:
    """The plan record above as Unbound would return it."""
    return {
        "hostname": SECRET,
        "domain": "example.com",
        "server": "2001:db8::1",
        "rr": "AAAA",
        **changes,
    }


@pytest.mark.parametrize("failing", ["first read", "add", "read back", "delete"])
async def test_moving_a_host_override_never_logs_the_record(
    failing: str, caplog: pytest.LogCaptureFixture
) -> None:
    """The caller's text is nested in `records`, past four successful steps."""
    steps = {
        "first read": _stored(),
        "add": {"uuid": UUID},
        "read back": _stored(server="2001:db8:1::1"),
        "delete": {"result": "deleted"},
    }
    order = iter(steps)

    class Firewall:
        async def _make_request(self, _method: str, url: str, **_kw: Any) -> Any:
            if "search" in url.lower():
                return {"rows": [], "total": 0}
            if "reconfigure" in url:
                return {"status": "ok"}
            step = next(order)
            if step == failing:
                raise ConnectionError(f"{url} {SECRET}")
            answer = steps[step]
            return {"host": answer} if "server" in answer else answer

    tool = ApplyDnsUlaTool(Firewall())
    result = await tool.execute({"records": [HOST], "dry_run": False})

    assert result["status"] == "partial_failure"
    assert "ConnectionError" in caplog.text
    assert SECRET not in caplog.text


class WorkingSsh:
    """An SSH session on which every command succeeds."""

    def __init__(self, devices: str = "") -> None:
        self.devices = devices

    def exec_command(self, command: str, **_kwargs: Any) -> tuple[Any, Any, Any]:
        out = io.BytesIO(self.devices.encode() if command == "ifconfig -l" else b"")
        out.channel = SimpleNamespace(  # type: ignore[attr-defined]
            status_event=SimpleNamespace(wait=lambda _seconds: True),
            recv_exit_status=lambda: 0,
        )
        return None, out, io.BytesIO(b"")

    def close(self) -> None:
        """Nothing to close."""


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("known", [None, "resolved", "device"])
async def test_a_capture_over_working_ssh_never_logs_the_interface(
    kind: str,
    known: str | None,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    ssh = WorkingSsh(SECRET if known == "device" else "igb0")
    monkeypatch.setattr(PacketCaptureTool2, "_get_client", lambda _self: ssh)

    async def resolve(_self: Any, _params: dict[str, Any]) -> dict[str, Any]:
        return {"status": "success", "resolved_device": "igb0"}

    if known == "resolved":
        monkeypatch.setattr(InterfaceListTool, "execute", resolve)
    result = await PacketCaptureTool2(_client(kind)).start_capture(
        interface=SECRET, filter_expr=SECRET, duration=1
    )

    assert result["status"] == ("success" if known else "error")
    assert result["requested_interface"] == SECRET
    assert SECRET not in caplog.text


async def test_debug_output_of_the_libraries_shows_no_arguments(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """FASTMCP_LOG_LEVEL=DEBUG, or any level set after ours, changes nothing."""
    monkeypatch.setattr(
        fastmcp_server, "get_opnsense_client", lambda _config: _client("empty")
    )
    for name in ("fastmcp", "mcp", "sse_starlette", "urllib3"):
        library = logging.getLogger(name)
        monkeypatch.setattr(library, "level", logging.DEBUG)
        monkeypatch.setattr(library, "propagate", False)
        monkeypatch.setattr(library, "handlers", [caplog.handler])
    caplog.handler.setLevel(logging.DEBUG)
    logging.getLogger("fastmcp.server")._cache.clear()  # type: ignore[attr-defined]

    async with Client(fastmcp_server.build_mcp_server()) as client:
        await client.call_tool("system", {"action": "help", "other": SECRET})
    logging.getLogger("mcp.server.sse").debug(f"Received JSON: {SECRET}")
    logging.getLogger("urllib3.connectionpool").warning("full, discarding %s", SECRET)

    logging.getLogger("urllib3.connectionpool").warning(
        "retry %s after %r", SECRET, ConnectionRefusedError(111, SECRET)
    )

    assert "[ConnectionRefusedError (errno 111)]" in caplog.text
    assert "call_tool %s with %s" in caplog.text
    assert "full, discarding %s" in caplog.text
    assert SECRET not in caplog.text


async def test_http_names_the_action_but_not_the_value(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """FastMCP logs to its own handler, so that logger is captured as well."""
    monkeypatch.setattr(
        fastmcp_server, "get_opnsense_client", lambda _config: _client("empty")
    )
    caplog.set_level(logging.DEBUG)
    theirs = logging.getLogger("fastmcp")
    monkeypatch.setattr(theirs, "handlers", [caplog.handler])

    async with Client(fastmcp_server.build_mcp_server()) as client:
        with pytest.raises(ToolError):
            await client.call_tool("config_backup", {"action": "list", "limit": SECRET})

    assert SECRET not in caplog.text
    assert "Tool config_backup action list failed: ValueError" in caplog.text
    assert "config_backup.py" in caplog.text


class Model(pydantic.BaseModel):
    """Something that refuses text."""

    limit: int


def _chained() -> None:
    try:
        int(SECRET)
    except ValueError as exc:
        raise RuntimeError(f"wrapped {exc}") from exc


def _in_context() -> None:
    try:
        int(SECRET)
    except ValueError:
        {}[SECRET]  # noqa: B018


def _grouped() -> None:
    caught = []
    for call in (_chained, _in_context):
        try:
            call()
        except Exception as exc:  # noqa: BLE001
            caught.append(exc)
    raise ExceptionGroup(SECRET, [ExceptionGroup(SECRET, caught)])


def _with_note() -> None:
    error = ValueError(SECRET)
    error.add_note(SECRET)
    raise error


def _validated() -> None:
    Model(limit=SECRET)


def _source_line() -> None:
    raise ValueError("fake-secret-not-a-real-one")  # noqa: EM101


def _circular() -> None:
    first, second = ValueError(SECRET), TypeError(SECRET)
    first.__cause__, second.__cause__ = second, first
    raise first


def _hostile() -> None:
    class HostileError(Exception):
        @property
        def errno(self) -> int:
            raise ValueError(SECRET)

        def __str__(self) -> str:
            raise ValueError(SECRET)

    raise HostileError


@pytest.mark.parametrize(
    ("fail", "types"),
    [
        (_chained, ["RuntimeError", "caused by: ValueError"]),
        (_in_context, ["KeyError", "raised while handling: ValueError"]),
        (
            _grouped,
            ["ExceptionGroup", "group member: RuntimeError", "caused by: ValueError"],
        ),
        (_with_note, ["ValueError"]),
        (_validated, ["ValidationError"]),
        (_source_line, ["ValueError"]),
        (_circular, ["ValueError", "caused by: TypeError"]),
    ],
)
def test_every_shape_of_exception_is_reduced_to_types_and_frames(
    fail: Any, types: list[str], caplog: pytest.LogCaptureFixture
) -> None:
    log = logging.getLogger("some.library")
    try:
        fail()
    except Exception as exc:  # noqa: BLE001
        kept = exc
        log.exception("as a traceback")
        log.error("as an argument %s %r", exc, exc)
        log.error("in a list %s", [exc])
        log.error("by name %(e)s", {"e": exc})
        log.error(f"as text {exc} {exc!r}")
        log.error(exc)

    # Nothing is being handled now, so only the arguments can give it away.
    log.error("later %s %r", kept, kept)
    log.error("later in a list %s", [kept])
    log.error("later nested %s %s", {"e": [kept]}, (kept,))
    log.error("later by name %(e)s", {"e": kept})
    log.error(kept)

    assert SECRET not in caplog.text
    for name in types:
        assert name in caplog.text
    assert f" in {fail.__name__}" in caplog.text


def test_an_exception_that_cannot_be_printed_does_not_break_logging(
    caplog: pytest.LogCaptureFixture,
) -> None:
    try:
        _hostile()
    except Exception:  # noqa: BLE001
        logging.getLogger("some.library").exception("before %s", "after")

    assert len(caplog.records) == 1
    assert SECRET not in caplog.text


async def test_a_background_task_that_fails_unseen_is_not_quoted(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def fail() -> None:
        _chained()

    task = asyncio.create_task(fail(), name=SECRET)
    await asyncio.wait([task])
    del task
    gc.collect()

    def callback(_value: str) -> None:
        raise ValueError(SECRET)

    asyncio.get_running_loop().call_soon(callback, SECRET)
    await asyncio.sleep(0.01)

    assert SECRET not in caplog.text
    assert caplog.text.count("Unhandled error in a background task") == 2
    assert "in _chained" in caplog.text


def test_the_log_keeps_the_http_status_and_errno(
    caplog: pytest.LogCaptureFixture,
) -> None:
    response = requests.Response()
    response.status_code = 403
    log = logging.getLogger("some.library")
    log.error("%s", requests.HTTPError(SECRET, response=response))
    log.error("%s", ConnectionRefusedError(111, SECRET))

    assert "HTTP 403" in caplog.text
    assert "errno 111" in caplog.text
    assert SECRET not in caplog.text


def test_an_error_logged_on_one_line_keeps_its_cause_and_place(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Most tools log `"... failed: %s", exc` with a wrapper that says little."""

    def ask() -> None:
        response = requests.Response()
        response.status_code = 403
        raise requests.HTTPError(SECRET, response=response)

    def wrap() -> None:
        try:
            ask()
        except requests.HTTPError as exc:
            raise ApplyError(f"refused {exc}") from exc

    try:
        wrap()
    except ApplyError as exc:
        logging.getLogger("some.library").warning("not applied: %s", exc)

    line = caplog.messages[0]
    assert "\n" not in line
    assert "ApplyError at test_error_log.py:" in line
    assert "in wrap, caused by requests.exceptions.HTTPError (HTTP 403)" in line
    assert line.endswith("in ask")
    assert SECRET not in line


def test_an_unapplied_alias_is_identified_by_what_the_firewall_answered(
    caplog: pytest.LogCaptureFixture,
) -> None:
    tool = MkAliasTool(_client("unapplied"))
    result = asyncio.run(
        tool.execute({"name": SECRET, "type": "host", "content": ["192.0.2.1"]})
    )

    assert result["status"] == "success"
    assert f"Alias {UUID} written but not applied" in caplog.text
    assert SECRET not in caplog.text


@pytest.mark.parametrize("body", [[SECRET], SECRET, 5, None])
def test_stdio_answers_invalid_request_to_json_that_is_no_object(
    body: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _run_stdio(monkeypatch, [json.dumps(body)])

    answer = json.loads(capsys.readouterr().out)
    assert answer["error"]["code"] == -32600
    assert answer["id"] is None


# What our own code may hand to a log besides exceptions, counts and the
# `safe_log` helpers: constants of the code, settings, and answers of the
# firewall. A caller's argument never belongs here.
ALLOWED = {
    "server.py": {
        "len(tools) + len(shaper_tools)",
        "MOCK_FLAG",
        "os.getenv(MOCK_FLAG, '')",
        "ssh_host",
        "ssh_user",
    }
    | {"ssh_key", "describe_call(registered, tool_name, arguments)"}
    | {"describe_message(message, exposed)"},
    "fastmcp_server.py": {"call"},
    "tools/bgp.py": {"endpoint"},
    "tools/gif_stack.py": {"what"},
    "tools/interface_list.py": {"'\\n'.join(debug_lines)", "iface"},
    "tools/nat_outbound.py": {"endpoint"},
    "tools/packet_capture.py": {"type(duration)", "resolved_iface"},
    "tools/routing_stack.py": {"what"},
    "tools/shaper_cake.py": {"self.name"},
    "tools/ula_migration.py": {"domain"},
    "tools/wireguard.py": {"what", "', '.join(unknown)"},
    "utils/errors.py": {"exc"},
    "utils/api.py": {
        "len(rows) if isinstance(rows, list) else 0",
        "method",
        "data.get('total')",
        "response",
        "status",
        "endpoint",
    }
    | {"total", "current", "name", "url", "ep", "msg"},
    "utils/dhcp_provider.py": {"provider.name", "probe_endpoint", "provider_cls.name"},
    "utils/env.py": {"deploy_env", "p", "env_path"},
    "utils/mock_api.py": {"method", "mock_path", "file_path", "data", "key"}
    | {"file_path.stem", "file_path.name", "log_keys"}
    | {"list(self.mock_data.keys())", "list(self.mock_data[key].keys())"},
    "utils/paramiko_ssh.py": {"_TRUST_UNKNOWN_ENV", "hostname", "name"},
    "utils/shaper_mutation.py": {"resource"},
    "utils/shaper_snapshot_store.py": {"snapshot_id"},
    "utils/ssh_client.py": {"key_path", "private_path", "resolved_ip"}
    | {"self.ssh_host", "self.ssh_user", "self.ssh_key", "self.ssh_port"}
    | {"self.connect_timeout", "self.address_family"},
}
SAFE_CALLS = {"len", "shown_id", "shown_endpoint", "exception_name"}
SAFE_CALLS |= {"exception_summary"}
LOG_METHODS = {"debug", "info", "warning", "error", "exception", "critical", "log"}


def _logged_values(tree: ast.AST) -> Iterator[tuple[int, ast.expr]]:
    """Every expression that a log call puts into its line."""
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in LOG_METHODS
            and "log" in ast.unparse(node.func.value).lower()
        ):
            for value in [*node.args, *(k.value for k in node.keywords)]:
                parts = value.values if isinstance(value, ast.JoinedStr) else [value]
                for part in parts:
                    if isinstance(part, ast.FormattedValue):
                        part = part.value
                    if not isinstance(part, ast.Constant):
                        yield node.lineno, part


def test_our_own_log_lines_name_only_reviewed_values() -> None:
    """A new log line with anything else in it has to be looked at."""
    package = Path(server.__file__).parent
    found = []
    for path in sorted(package.rglob("*.py")):
        name = path.relative_to(package).as_posix()
        tree = ast.parse(path.read_text())
        caught = {
            node.name for node in ast.walk(tree) if isinstance(node, ast.ExceptHandler)
        }
        for line, value in _logged_values(tree):
            text = ast.unparse(value)
            safe_call = (
                isinstance(value, ast.Call) and ast.unparse(value.func) in SAFE_CALLS
            )
            if not (safe_call or text in caught or text in ALLOWED.get(name, ())):
                found.append(f"{name}:{line} {text}")
    assert not found, "\n".join(found)


def test_a_log_without_an_exception_is_left_alone(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO)
    logging.getLogger("some.library").info("%s has %d", "this", 3)

    assert caplog.records[0].args == ("this", 3)
    assert caplog.messages == ["this has 3"]


def test_installing_twice_cleans_once() -> None:
    before = logging.getLogRecordFactory()
    install_safe_logging()
    assert logging.getLogRecordFactory() is before


@pytest.mark.parametrize(
    "value",
    [SECRET, f"fe80::1%{SECRET}", f"{UUID}{SECRET}", f"{UUID}\n", [SECRET], None, 5],
)
def test_only_a_uuid_or_an_address_is_shown_as_an_id(value: Any) -> None:
    shown = shown_id(value)
    assert shown in (NOT_SHOWN, "fe80::1")
    assert shown_id(UUID) == UUID
    assert shown_id("192.0.2.7") == "192.0.2.7"


@pytest.mark.parametrize(
    ("endpoint", "shown"),
    [
        (f"/api/firewall/filter/setRule/{SECRET}", "/api/firewall/filter/setRule/..."),
        (f"/firewall/filter/setRule/{SECRET}", "/firewall/filter/setRule/..."),
        (f"/api/firewall/filter/get?x={SECRET}", "/api/firewall/filter/get/..."),
        ("/api/firewall/filter/searchRule", "/api/firewall/filter/searchRule"),
    ],
)
def test_an_endpoint_is_shown_without_its_parameters(endpoint: str, shown: str) -> None:
    assert shown_endpoint(endpoint) == shown
