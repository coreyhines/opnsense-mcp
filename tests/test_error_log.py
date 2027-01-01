"""No log line may repeat what a caller passed, whatever goes wrong in a tool.

An argument can be a key or a password pasted into the wrong field, and an
exception message often quotes the value that caused it.
"""

from __future__ import annotations

import asyncio
import gc
import io
import json
import logging
import socket
from typing import Any

import paramiko
import pydantic
import pytest
import requests
from fastmcp.client import Client
from fastmcp.exceptions import ToolError

from opnsense_mcp import fastmcp_server, server
from opnsense_mcp.utils.api import OPNsenseClient
from opnsense_mcp.utils.safe_log import (
    NOT_SHOWN,
    install_safe_logging,
    shown_endpoint,
    shown_id,
)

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
