"""Keep what a caller passed out of the log when something goes wrong.

An exception message often quotes the value that caused it, and a tool argument
can be a key or a password. A log line therefore shows an exception as its type,
a status code and its frames (file, line, function), never its message and never
source text.

This works on every log record in the process rather than at each of the many
places that log an exception, so FastMCP, uvicorn and asyncio are covered too.

It knows exceptions, not arguments: a line that logs an argument itself, or
text saved from an exception handled earlier, must leave it out on its own. Use
`shown_id` and `shown_endpoint` there. tests/test_error_log.py looks for misses.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import sys
import traceback
from collections.abc import Iterator, Mapping
from pathlib import PurePath
from typing import Any

MAX_FRAMES = 40
MAX_EXCEPTIONS = 20

# A shorter message is no secret, and replacing it would garble other words.
SHORTEST_QUOTE = 4

NOT_SHOWN = "<not shown>"

# A one-line summary stops here; a traceback goes on to MAX_EXCEPTIONS.
MAX_SUMMARY = 8

# These write whole requests, arguments, responses or URLs below the given level.
PAYLOAD_LOGGERS = {
    "fastmcp": logging.INFO,
    "mcp": logging.INFO,
    "sse_starlette": logging.INFO,
    "urllib3": logging.ERROR,
}

_UUID = re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


def _number(owner: Any, name: str) -> int | None:
    """An integer attribute, or None for anything else, including a raise."""
    try:
        value = getattr(owner, name, None)
    except Exception:  # noqa: BLE001 - a property of a foreign exception
        return None
    return int(value) if isinstance(value, int) else None


def exception_name(exc: BaseException) -> str:
    """The type of *exc* plus the numbers that help, never its message."""
    kind = type(exc)
    name = kind.__qualname__
    if kind.__module__ != "builtins":
        name = f"{kind.__module__}.{name}"
    facts = []
    status = _number(getattr(exc, "response", None), "status_code")
    if status is not None:
        facts.append(f"HTTP {status}")
    errno = _number(exc, "errno")
    if errno is not None:
        facts.append(f"errno {errno}")
    return f"{name} ({', '.join(facts)})" if facts else name


def _linked(exc: BaseException) -> Iterator[tuple[str, BaseException]]:
    """The exceptions a traceback of *exc* would also print."""
    if exc.__cause__ is not None:
        yield "caused by", exc.__cause__
    elif exc.__context__ is not None and not exc.__suppress_context__:
        yield "raised while handling", exc.__context__
    if isinstance(exc, BaseExceptionGroup):
        for member in exc.exceptions:
            yield "group member", member


def describe_exception(exc: BaseException) -> str:
    """A traceback without messages, source lines or values."""
    lines: list[str] = []
    seen: set[int] = set()
    waiting: list[tuple[str, BaseException]] = [("", exc)]
    while waiting:
        relation, current = waiting.pop(0)
        if id(current) in seen:
            continue
        if len(seen) == MAX_EXCEPTIONS:
            lines.append("more exceptions not shown")
            break
        seen.add(id(current))
        name = exception_name(current)
        lines.append(f"{relation}: {name}" if relation else name)
        frames = [
            (frame.f_code.co_filename, line, frame.f_code.co_name)
            for frame, line in traceback.walk_tb(current.__traceback__)
        ]
        if len(frames) > MAX_FRAMES:
            lines.append(f"  {len(frames) - MAX_FRAMES} outer frames not shown")
        lines.extend(
            f"  {file}:{line} in {function}"
            for file, line, function in frames[-MAX_FRAMES:]
        )
        waiting.extend(_linked(current))
    return "\n".join(lines)


def exception_summary(exc: BaseException) -> str:
    """One line: each exception of the chain, and where it was raised."""
    parts: list[str] = []
    seen: set[int] = set()
    waiting: list[tuple[str, BaseException]] = [("", exc)]
    while waiting and len(seen) < MAX_SUMMARY:
        relation, current = waiting.pop(0)
        if id(current) in seen:
            continue
        seen.add(id(current))
        part = f"{relation} {exception_name(current)}".lstrip()
        frames = list(traceback.walk_tb(current.__traceback__))
        if frames:
            frame, line = frames[-1]
            file = PurePath(frame.f_code.co_filename).name
            part += f" at {file}:{line} in {frame.f_code.co_name}"
        parts.append(part)
        waiting.extend(_linked(current))
    return ", ".join(parts)


def shown_id(value: Any) -> str:
    """*value* when it is a UUID or an IP address, which a secret seldom is."""
    text = str(value)
    if _UUID.fullmatch(text):
        return text
    try:
        # Without the scope: `fe80::1%anything` parses.
        return str(ipaddress.ip_address(text.partition("%")[0]))
    except ValueError:
        return NOT_SHOWN


def shown_endpoint(endpoint: str) -> str:
    """An API path up to its command; what follows is taken from arguments."""
    parts = endpoint.partition("?")[0].strip("/").split("/")
    keep = 4 if parts[0] == "api" else 3
    shown = "/" + "/".join(parts[:keep])
    return f"{shown}/..." if len(parts) > keep or "?" in endpoint else shown


def _safe_argument(value: Any) -> Any:
    """A log argument with any exception in it reduced to a summary."""
    if isinstance(value, BaseException):
        return exception_summary(value)
    if type(value) is dict:
        return {key: _safe_argument(item) for key, item in value.items()}
    if type(value) in (list, tuple):
        return type(value)(_safe_argument(item) for item in value)
    return value


def _without_quotes(message: str, exc: BaseException) -> str:
    """*message* with the text of *exc*, or of one linked to it, replaced."""
    texts: dict[str, str] = {}
    seen: set[int] = set()
    waiting = [exc]
    while waiting and len(seen) < MAX_EXCEPTIONS:
        current = waiting.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        for text in (str(current), repr(current)):
            if len(text) >= SHORTEST_QUOTE:
                texts.setdefault(text, exception_summary(current))
        waiting.extend(linked for _, linked in _linked(current))
    if not texts:
        return message
    # Longest first: a wrapper usually quotes what it wraps. In one pass, so that
    # a summary put in is not searched again.
    quoted = "|".join(re.escape(t) for t in sorted(texts, key=len, reverse=True))
    return re.sub(quoted, lambda found: texts[found.group()], message)


def _hide_payload(record: logging.LogRecord) -> None:
    """Reduce a record that a library fills with what it sends or receives.

    Done here and not with a level, which the library or an environment variable
    such as FASTMCP_LOG_LEVEL can set again.
    """
    if record.levelno >= PAYLOAD_LOGGERS.get(record.name.partition(".")[0], 0):
        return
    # With arguments the text is still a template. Without, it may be an f-string.
    values = record.args or ()
    if not values:
        record.msg = f"{record.funcName}: text {NOT_SHOWN}"
    elif isinstance(values, Mapping):
        values = tuple(values.values())
    errors = [exception_summary(v) for v in values if isinstance(v, BaseException)]
    if errors:
        record.msg = f"{record.msg} [{'; '.join(errors)}]"
    record.args = ()


def _clean(record: logging.LogRecord) -> None:
    """Take every exception message out of *record*."""
    _hide_payload(record)
    exc = record.exc_info[1] if record.exc_info else None

    if isinstance(record.args, Mapping):
        record.args = {k: _safe_argument(v) for k, v in record.args.items()}
    elif record.args:
        record.args = tuple(_safe_argument(value) for value in record.args)

    if exc is not None and record.name == "asyncio":
        # Its text holds the repr of the task, its result and callback arguments.
        record.msg, record.args = "Unhandled error in a background task", ()

    if isinstance(record.msg, BaseException):
        record.msg = exception_summary(record.msg)

    # An f-string has put the exception in the text before we see it.
    handled = exc if exc is not None else sys.exception()
    if handled is not None:
        message = record.getMessage()
        cleaned = _without_quotes(message, handled)
        if cleaned != message:
            record.msg, record.args = cleaned, ()

    if exc is not None:
        # Formatters append exc_text as it is when there is no exc_info.
        record.exc_text = describe_exception(exc)
    record.exc_info = None


class _SafeRecordFactory:
    """Makes log records through the previous factory, then cleans them."""

    def __init__(self, previous: Any) -> None:
        self.previous = previous

    def __call__(self, *args: Any, **kwargs: Any) -> logging.LogRecord:
        record = self.previous(*args, **kwargs)
        try:
            _clean(record)
        except Exception as failure:  # noqa: BLE001 - logging must not raise
            record.msg = f"Log record {NOT_SHOWN}: {exception_name(failure)}"
            record.args, record.exc_info, record.exc_text = (), None, None
        return record


def install_safe_logging() -> None:
    """Clean every log record made from now on. Calling it again is harmless."""
    previous = logging.getLogRecordFactory()
    if not isinstance(previous, _SafeRecordFactory):
        logging.setLogRecordFactory(_SafeRecordFactory(previous))
