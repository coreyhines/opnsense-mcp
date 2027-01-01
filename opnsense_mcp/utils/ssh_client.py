"""Common SSH client utility for OPNsense tools."""

from __future__ import annotations

import logging
import os
import socket
import threading
import unicodedata
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any

import paramiko
from paramiko.config import SSHConfig

from opnsense_mcp.utils.env import load_opnsense_env
from opnsense_mcp.utils.paramiko_ssh import apply_paramiko_host_key_policy

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from collections.abc import Iterator

# The only command line this server ever sends. sshd hands it to the account's
# login shell, which is csh for root on OPNsense, and there POSIX quoting does
# not hold: `!` and a line break keep their meaning inside single quotes. The
# script goes to standard input instead, where only /bin/sh reads it.
REMOTE_COMMAND = "/bin/sh -s"

# Seconds to wait for a remote command that answers at once. The connection has
# its own timeout; without this one, a session that stalls after connecting
# would block the whole server.
SSH_READ_TIMEOUT = 15

READ_SIZE = 65536
STDERR_LIMIT = 1_000_000

_VALID_ADDRESS_FAMILIES = {"inet", "inet6", "any"}


def has_control_characters(text: str) -> bool:
    """Whether text holds a line break, NUL, tab or another control character."""
    return any(unicodedata.category(c) in {"Cc", "Cs", "Zl", "Zp"} for c in text)


@contextmanager
def ssh_deadline(client: paramiko.SSHClient, seconds: float) -> Iterator[None]:
    """Close the connection when the block takes longer than ``seconds``.

    Most paramiko waits, such as the one for a command's exit status, ignore
    the channel timeout. Closing the connection ends every one of them.
    """
    expired = threading.Event()

    def expire() -> None:
        expired.set()
        client.close()

    timer = threading.Timer(seconds, expire)
    timer.daemon = True
    timer.start()
    try:
        yield
    except Exception as exc:
        if expired.is_set():
            raise TimeoutError(f"no answer over SSH within {seconds} seconds") from exc
        raise
    finally:
        timer.cancel()
    if expired.is_set():
        raise TimeoutError(f"no answer over SSH within {seconds} seconds")


def wrap_script(script: str) -> str:
    """Make sh read all of the script before it runs any of it.

    The script arrives on the same standard input that its commands would
    read, so they get /dev/null. A script cut off before its closing brace is
    a syntax error and runs nothing. Cut off after the brace, it is complete and
    can run, with the spent standard input in place of /dev/null.
    """
    return f"{{\n{script}\n}} </dev/null\n"


def _read_all(stream: Any, limit: int | None) -> bytes:
    """Read a stream to its end and keep the first ``limit`` bytes.

    What is past the limit must be read too: left alone, it would fill the SSH
    window and keep the command from ending.
    """
    kept = bytearray()
    while chunk := stream.read(READ_SIZE):
        kept += chunk if limit is None else chunk[: max(limit - len(kept), 0)]
    return bytes(kept)


def run_script(
    client: paramiko.SSHClient,
    script: str,
    seconds: float = SSH_READ_TIMEOUT,
    limit: int | None = None,
) -> tuple[bytes, str, int]:
    """Run a /bin/sh script; return its output, error text and exit status.

    Every remote command of this server goes through here. Values inside the
    script still need shlex.quote.

    Raises:
        ValueError: If the script cannot be sent as text.
        TimeoutError: If it has not ended after ``seconds``.

    """
    if "\0" in script:
        raise ValueError("a script cannot hold a NUL character")
    data = wrap_script(script).encode()
    errors: list[bytes] = []
    failures: list[Exception] = []

    with ssh_deadline(client, seconds):
        _stdin, stdout, stderr = client.exec_command(REMOTE_COMMAND, timeout=seconds)  # nosec B601 — fixed text
        channel = stdout.channel
        channel.sendall(data)
        channel.shutdown_write()

        def read_errors() -> None:
            try:
                errors.append(_read_all(stderr, STDERR_LIMIT))
            except Exception as exc:  # noqa: BLE001 - raised below
                failures.append(exc)

        # Both streams share one SSH window, so neither may wait for the other.
        reader = threading.Thread(target=read_errors, daemon=True)
        reader.start()
        out = _read_all(stdout, limit)
        reader.join()
        if failures:
            raise failures[0]
        status = channel.recv_exit_status()
    return out, b"".join(errors).decode(errors="replace"), status


def known_hosts_names(host: str, port: int) -> list[str]:
    """Names a known_hosts entry for this host may be filed under.

    On a port other than 22, OpenSSH writes and paramiko looks up
    ``[host]:port``, so the bare hostname alone never matched and the
    documented remedy failed whenever ``OPNSENSE_SSH_PORT`` was set.
    """
    if not host:
        return []
    names = [host]
    if int(port) != 22:
        names.insert(0, f"[{host}]:{int(port)}")
    return names


def _parse_positive_int(name: str, default: int) -> int:
    """Parse a positive integer from an environment variable."""
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        v = int(raw)
        return v if v > 0 else default
    except ValueError:
        return default


def _fix_public_key_path(key_path: str) -> str:
    """If the user accidentally points at a .pub file, use the private key instead."""
    if not key_path.endswith(".pub"):
        return key_path
    private_path = key_path[:-4]
    if Path(private_path).is_file():
        logger.warning(
            "OPNSENSE_SSH_KEY points to public key %s; using private key %s instead",
            key_path,
            private_path,
        )
        return private_path
    return key_path


def _resolve_host_ip(hostname: str, port: int, address_family: str) -> str:
    """Resolve hostname to a routable IP, respecting address-family preference.

    Paramiko's ``SSHClient.connect`` passes the hostname straight to
    ``socket.create_connection`` which calls ``getaddrinfo`` and tries
    addresses in order.  When the hostname resolves to many IPv6 addresses
    (most unreachable) before a reachable IPv4 address, the connection
    attempt burns the entire timeout on the first unreachable IPv6 address.

    This helper resolves the hostname ourselves and returns a single IP so
    paramiko connects immediately to a reachable address.
    """
    if address_family == "inet":
        af = socket.AF_INET
    elif address_family == "inet6":
        af = socket.AF_INET6
    else:
        af = socket.AF_UNSPEC

    try:
        results = socket.getaddrinfo(hostname, port, af, socket.SOCK_STREAM)
    except socket.gaierror:
        return hostname

    if not results:
        return hostname

    if af != socket.AF_UNSPEC:
        return results[0][4][0]

    # "any" — prefer IPv4 to avoid unreachable-IPv6-first problem
    ipv4 = [r for r in results if r[0] == socket.AF_INET]
    if ipv4:
        return ipv4[0][4][0]
    return results[0][4][0]


class OPNsenseSSHClient:
    """Common SSH client for OPNsense tools."""

    def __init__(
        self,
        client: Any = None,
        *,
        ssh_host: str | None = None,
        ssh_user: str | None = None,
        ssh_key: str | None = None,
    ) -> None:
        """
        Initialize SSH client with configuration from environment and SSH config.

        Args:
            client: OPNsense client instance (optional, for compatibility)
            ssh_host: Override hostname (else OPNSENSE_SSH_HOST / OPNSENSE_FIREWALL_HOST)
            ssh_user: Override username (else OPNSENSE_SSH_USER / ~/.ssh/config / $USER)
            ssh_key: Override path to private key (else OPNSENSE_SSH_KEY / IdentityFile)
        """
        self.client = client

        load_opnsense_env()

        env_ssh_host = os.getenv("OPNSENSE_SSH_HOST")
        env_host = os.getenv("OPNSENSE_FIREWALL_HOST")
        config_host = ssh_host or env_ssh_host or env_host or "opnsense"
        self.ssh_host = config_host
        self.ssh_user = (
            ssh_user
            or os.getenv("OPNSENSE_SSH_USER")
            or self._get_ssh_config("user", config_host)
            or os.getenv("USER")
            or "root"
        )
        raw_key = (
            ssh_key
            or os.getenv("OPNSENSE_SSH_KEY")
            or self._get_ssh_config("identityfile", config_host)
        )
        expanded = os.path.expanduser(raw_key) if raw_key else None
        self.ssh_key = _fix_public_key_path(expanded) if expanded else None
        self.ssh_port = _parse_positive_int("OPNSENSE_SSH_PORT", 22)
        self.connect_timeout = _parse_positive_int("OPNSENSE_SSH_TIMEOUT", 15)

        af_raw = os.getenv("OPNSENSE_SSH_ADDRESS_FAMILY", "inet").strip().lower()
        self.address_family = af_raw if af_raw in _VALID_ADDRESS_FAMILIES else "inet"

        logger.info(
            "SSH Config: host=%s, user=%s, key=%s, port=%s, timeout=%ss, af=%s",
            self.ssh_host,
            self.ssh_user,
            self.ssh_key,
            self.ssh_port,
            self.connect_timeout,
            self.address_family,
        )

    def _get_ssh_config(self, key: str, config_host: str) -> str | None:
        """Get SSH configuration from ~/.ssh/config file."""
        ssh_config_path = os.path.expanduser("~/.ssh/config")
        if not os.path.exists(ssh_config_path):
            return None
        try:
            with open(ssh_config_path) as f:
                config = SSHConfig()
                config.parse(f)
                host = config.lookup(config_host)
                return host.get(key)
        except OSError as e:
            logger.warning("Failed to read SSH config: %s", e)
            return None

    def get_ssh_client(self) -> paramiko.SSHClient:
        """
        Get a configured Paramiko SSH client.

        Returns:
            Configured paramiko SSH client.

        Raises:
            Exception: If SSH connection fails.
        """
        resolved_ip = _resolve_host_ip(
            self.ssh_host, self.ssh_port, self.address_family
        )
        if resolved_ip != self.ssh_host:
            logger.info(
                "Resolved %s -> %s (address_family=%s)",
                self.ssh_host,
                resolved_ip,
                self.address_family,
            )

        client = paramiko.SSHClient()
        # Connect to the resolved IP, but let the host-key check also consider
        # the hostname: a normal `ssh user@firewall` records only the hostname
        # (CheckHostIP defaults to no), so an IP-keyed lookup never matched it.
        apply_paramiko_host_key_policy(
            client, alternates=known_hosts_names(self.ssh_host, self.ssh_port)
        )
        try:
            client.connect(
                hostname=resolved_ip,
                username=self.ssh_user,
                key_filename=self.ssh_key,
                port=self.ssh_port,
                timeout=self.connect_timeout,
                banner_timeout=self.connect_timeout,
                auth_timeout=self.connect_timeout,
            )
        except BaseException:
            # The caller never gets this client, so nobody else can close it.
            client.close()
            raise
        return client

    def execute_command(
        self, command: str, seconds: float = SSH_READ_TIMEOUT
    ) -> dict[str, Any]:
        """
        Execute a /bin/sh script via SSH.

        Args:
            command: Script to execute, with its values quoted by shlex.quote.
            seconds: How long the script may take.

        Returns:
            Dictionary with command results.
        """
        ssh = None
        try:
            ssh = self.get_ssh_client()
            out, err, exit_code = run_script(ssh, command, seconds)
            return {
                "exit_code": exit_code,
                "stdout": out.decode(errors="replace").strip(),
                "stderr": err.strip(),
                "success": exit_code == 0,
            }

        except Exception as e:
            logger.error("SSH command execution failed: %s", e)
            return {
                "exit_code": -1,
                "stdout": "",
                "stderr": str(e),
                "success": False,
            }
        finally:
            if ssh:
                ssh.close()

    def get_config(self) -> dict[str, Any]:
        """Get SSH configuration for debugging."""
        return {
            "host": self.ssh_host,
            "user": self.ssh_user,
            "key": self.ssh_key,
            "port": self.ssh_port,
            "timeout": self.connect_timeout,
            "address_family": self.address_family,
        }
