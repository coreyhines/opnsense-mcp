"""An SSH client without a server, for tools that send scripts to /bin/sh."""

from __future__ import annotations

import io
from types import SimpleNamespace
from typing import Any

from opnsense_mcp.utils.ssh_client import REMOTE_COMMAND


class FakeSsh:
    """Records every script; subclasses override ``answer``."""

    def __init__(self) -> None:
        self.commands: list[str] = []
        self.opened = 0
        self.connections = 0

    def answer(self, script: str) -> tuple[bytes, bytes, int]:
        """Output, error output and exit status of a script."""
        del script
        return b"", b"", 0

    def exec_command(
        self, command: str, timeout: float | None = None
    ) -> tuple[Any, Any, Any]:
        """Take the one fixed command; the script follows on standard input."""
        assert command == REMOTE_COMMAND
        assert timeout
        sent: list[bytes] = []
        out, err = io.BytesIO(), io.BytesIO()
        status = [-1]

        def run() -> None:
            text = b"".join(sent).decode()
            script = text.removeprefix("{\n").removesuffix("\n} </dev/null\n")
            assert len(text) == len(script) + len("{\n\n} </dev/null\n")
            self.commands.append(script)
            output, errors, status[0] = self.answer(script)
            out.write(output)
            err.write(errors)
            out.seek(0)
            err.seek(0)

        out.channel = SimpleNamespace(  # type: ignore[attr-defined]
            sendall=sent.append,
            shutdown_write=run,
            recv_exit_status=lambda: status[0],
        )
        return None, out, err

    def close(self) -> None:
        """Count, so that a test can find a session left open."""
        self.opened -= 1
