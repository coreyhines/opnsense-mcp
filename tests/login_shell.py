"""A local SSH server that hands commands to a real login shell, as sshd does."""

from __future__ import annotations

import shutil
import socket
import subprocess
import threading
import time
from typing import TYPE_CHECKING

import paramiko

if TYPE_CHECKING:
    from pathlib import Path

CSH = shutil.which("tcsh") or shutil.which("csh")
SH = "/bin/sh"

# Stands in for the programs on the firewall: prints the arguments it was
# given, one per line, and then tries to read standard input.
STUBS = {
    "sudo": (
        '#!/bin/sh\nfor word in "$@"; do printf \'[%s]\\n\' "$word"; done'
        ' | tee -a "$HOME/sent"\ncat\n'
    ),
    "ifconfig": "#!/bin/sh\necho igb0\n",
    "tcpdump": "#!/bin/sh\n",
    "b64decode": "#!/bin/sh\nexec base64 -d\n",
}


class LoginShell(paramiko.ServerInterface):
    """Runs each command as ``<shell> -c <command>`` and records it."""

    def __init__(self, shell: str, home: Path) -> None:
        self.shell = shell
        self.home = home
        self.commands: list[str] = []
        stubs = home / "bin"
        stubs.mkdir(exist_ok=True)
        for name, text in STUBS.items():
            (stubs / name).write_text(text)
            (stubs / name).chmod(0o755)

    def check_auth_none(self, _username: str) -> int:
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_request(self, _kind: str, _chanid: int) -> int:
        return paramiko.OPEN_SUCCEEDED

    def check_channel_exec_request(
        self, channel: paramiko.Channel, command: bytes
    ) -> bool:
        self.commands.append(command.decode())
        threading.Thread(target=self._run, args=(channel, command), daemon=True).start()
        return True

    def _run(self, channel: paramiko.Channel, command: bytes) -> None:
        # paramiko accepts the request only after the caller has returned. A
        # shell that ends before that would close the channel under the client.
        time.sleep(0.05)
        process = subprocess.Popen(
            [self.shell, "-c", command],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=self.home,
            env={
                "HOME": str(self.home),
                "TMPDIR": str(self.home),
                "PATH": f"{self.home / 'bin'}:/usr/bin:/bin",
            },
        )

        def feed() -> None:
            try:
                while data := channel.recv(65536):
                    process.stdin.write(data)
                    process.stdin.flush()
                process.stdin.close()
            except OSError:
                """The shell ended before it read everything."""

        def copy(stream: object, send: object) -> None:
            while data := stream.read1(65536):  # type: ignore[attr-defined]
                send(data)  # type: ignore[operator]

        threads = [
            threading.Thread(target=feed, daemon=True),
            threading.Thread(target=copy, args=(process.stdout, channel.sendall)),
            threading.Thread(
                target=copy, args=(process.stderr, channel.sendall_stderr)
            ),
        ]
        for thread in threads:
            thread.daemon = True
            thread.start()
        for thread in threads[1:]:
            thread.join()
        channel.send_exit_status(process.wait())
        channel.close()


def connect(server: paramiko.ServerInterface) -> paramiko.SSHClient:
    """A logged-in client of ``server`` over a socket pair, without a network."""
    ours, theirs = socket.socketpair()
    remote = paramiko.Transport(theirs)
    remote.add_server_key(paramiko.ECDSAKey.generate())
    remote.start_server(event=threading.Event(), server=server)
    link = paramiko.Transport(ours)
    link.start_client(timeout=10)
    link.auth_none("nobody")
    client = paramiko.SSHClient()
    client._transport = link  # type: ignore[attr-defined]
    return client
