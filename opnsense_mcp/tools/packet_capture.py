from __future__ import annotations

import logging
import math
import os
import shlex
import shutil
import subprocess  # nosec B404 — subprocess required for local process management
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from opnsense_mcp.tools.interface_list import InterfaceListTool
from opnsense_mcp.utils.env import load_opnsense_env
from opnsense_mcp.utils.ssh_client import (
    SSH_READ_TIMEOUT,
    OPNsenseSSHClient,
    has_control_characters,
    run_script,
    ssh_deadline,
)

if TYPE_CHECKING:
    import paramiko

logger = logging.getLogger(__name__)


DEFAULT_CAPTURE_NAME = "mcp_capture.pcap"

ACTIONS = (
    "start",
    "stop",
    "fetch",
    "test",
    "test_tcpdump",
    "test_interface",
    "diagnose",
)

MAX_PREVIEW_BYTES = 10_000_000


def _is_number(value: Any) -> bool:
    """A finite number. NaN passes every comparison, and True counts as 1."""
    if isinstance(value, float):
        return math.isfinite(value)
    return isinstance(value, int) and not isinstance(value, bool)


def _filter_problem(value: Any) -> dict[str, Any] | None:
    """Why a capture filter is refused, as a tool answer, or None.

    tcpdump runs as root and takes an option anywhere among its arguments, so
    the filter must not be one. The ``--`` before it ends the options for
    anything this check could miss.
    """
    guidance = "Give a BPF expression on one line, such as 'tcp port 443'."
    if value is None:
        return None
    if not isinstance(value, str):
        error = "filter must be text"
    elif value.strip().startswith("-"):
        error = "filter must not start with '-'"
    elif has_control_characters(value):
        error = "filter must not hold a line break, tab or other control character"
    else:
        return None
    return {"status": "error", "error": error, "guidance": guidance}


def _capture_failure(exit_status: int, err: str) -> dict[str, Any] | None:
    """What a capture that did not run to its end adds to the answer, or None.

    timeout(1) exits 124 when it ended tcpdump after the duration, which is the
    normal end. tcpdump exits 0 when it reached the packet count.
    """
    if exit_status in (0, 124):
        return None
    how = (
        "without an exit status"
        if exit_status == -1
        else f"with exit status {exit_status}"
    )
    return {
        "status": "error",
        "error": f"The capture ended {how}: {err.strip()[-500:]}",
        "exit_status": exit_status,
        "guidance": "Output from before the failure is included, if any.",
    }


def _cut_note(truncated: bool, preview_bytes: int) -> dict[str, Any]:
    """Say whether the output was cut, and how to get more of it."""
    answer: dict[str, Any] = {"truncated": truncated}
    if truncated:
        answer["note"] = (
            f"Only the first {preview_bytes} bytes of the output are here, so the "
            f"last packet may be incomplete and later ones are missing. Raise "
            f"preview_bytes (at most {MAX_PREVIEW_BYTES}) or narrow the filter."
        )
    return answer


class NoDeviceError(Exception):
    """No single device can be named for an interface."""

    def __init__(self, reason: str, message: str) -> None:
        """Keep a fixed reason word next to the text."""
        super().__init__(message)
        self.reason = reason


def capture_dir() -> Path:
    """Where fetched captures land.

    OPNSENSE_CAPTURE_DIR, else ``captures/`` under OPNSENSE_BACKUP_DIR (the
    deployed unit's rw mount), else ``~/mcp-captures`` for a local stdio run.
    """
    explicit = os.environ.get("OPNSENSE_CAPTURE_DIR", "").strip()
    if explicit:
        return Path(explicit).expanduser()
    backups = os.environ.get("OPNSENSE_BACKUP_DIR", "").strip()
    if backups:
        return Path(backups).expanduser() / "captures"
    return Path.home() / "mcp-captures"


def resolve_capture_path(name: str | None) -> Path:
    """A bare filename inside the capture dir, or ValueError.

    Separators, ``..`` and absolute paths are refused, and the resolved
    result must still sit inside the directory, which also catches a symlink
    planted there pointing elsewhere.
    """
    name = (name or DEFAULT_CAPTURE_NAME).strip()
    if not name or name in {".", ".."} or "/" in name or "\\" in name:
        raise ValueError(
            f"local_path must be a bare filename (got {name!r}); captures are "
            f"written to {capture_dir()}"
        )
    directory = capture_dir()
    directory.mkdir(parents=True, exist_ok=True)
    root = directory.resolve()
    target = (root / name).resolve()
    if target.parent != root:
        raise ValueError(f"{name!r} resolves outside {root}; refusing to write")
    return target


class PacketCaptureTool2:
    """Tool for running packet captures on OPNsense via SSH with automatic error detection and correction."""

    name = "packet_capture"
    description = "Start, stop, or fetch a packet capture file"
    input_schema = {
        "properties": {
            "action": {
                "description": "start, stop, or fetch (default: start)",
                "optional": True,
                "type": "string",
            },
            "count": {
                "description": "Packet count limit (optional)",
                "optional": True,
                "type": "number",
            },
            "duration": {
                "description": "Duration in seconds (default: 30)",
                "optional": True,
                "type": "number",
            },
            "filter": {
                "description": "BPF filter expression (optional)",
                "optional": True,
                "type": "string",
            },
            "interface": {
                "description": "Interface to capture on (default: wan)",
                "optional": True,
                "type": "string",
            },
            "local_path": {
                "description": (
                    "File name to save the PCAP as (optional), written to the "
                    "server's capture directory; paths are refused"
                ),
                "optional": True,
                "type": "string",
            },
            "mode": {
                "description": (
                    "text (default): readable tcpdump output; raw: pcap bytes"
                ),
                "optional": True,
                "type": "string",
            },
            "preview_bytes": {
                "description": "Number of bytes to preview (default: 1000)",
                "optional": True,
                "type": "number",
            },
            "raw": {
                "description": "Return raw PCAP file if true (default: false)",
                "optional": True,
                "type": "boolean",
            },
            "stream": {
                "description": "If true, stream pcap data to chat (hex preview)",
                "optional": True,
                "type": "boolean",
            },
        },
        "required": [],
        "type": "object",
    }

    def __init__(
        self,
        client=None,
        ssh_host: str = None,
        ssh_user: str = None,
        ssh_key: str = None,
    ):
        self.client = client

        load_opnsense_env()

        self._ssh = OPNsenseSSHClient(
            client,
            ssh_host=ssh_host,
            ssh_user=ssh_user,
            ssh_key=ssh_key,
        )
        _cfg = self._ssh.get_config()
        self.ssh_host = _cfg["host"]
        self.ssh_user = _cfg["user"]
        self.ssh_key = _cfg["key"]
        self.ssh_port = _cfg["port"]
        self.capture_file = "/tmp/mcp_capture.pcap"  # nosec B108 — remote path on OPNsense firewall, not local temp usage

    def _get_client(self) -> paramiko.SSHClient:
        return self._ssh.get_ssh_client()

    def _dev_workspace(self) -> bool:
        """True when running from a local git checkout (not a deployed container image)."""
        if os.getenv("OPNSENSE_MCP_INSTALL_ROOT"):
            return False
        cwd = Path.cwd()
        return (cwd / "pyproject.toml").is_file() and (cwd / "opnsense_mcp").is_dir()

    def _detect_mcp_server_issues(self) -> dict[str, Any]:
        """Detect common MCP server issues and provide solutions."""
        issues = []
        solutions = []

        # Dev-only: local MCP server process (containers often lack pgrep).
        if self._dev_workspace() and shutil.which("pgrep"):
            try:
                result = subprocess.run(
                    ["pgrep", "-f", "opnsense_mcp/server.py"],
                    capture_output=True,
                    text=True,
                )  # nosec B603 B607 — hardcoded command, no user input
                if result.returncode != 0:
                    result2 = subprocess.run(
                        ["ps", "aux"],
                        capture_output=True,
                        text=True,
                    )  # nosec B603 B607 — hardcoded command, no user input
                    if "opnsense_mcp/server.py" not in result2.stdout:
                        issues.append("OPNsense MCP server is not running")
                        solutions.append("Restart the MCP server using: ./mcp_start.sh")
            except Exception as e:
                issues.append(f"Could not check MCP server status: {e}")
                solutions.append("Manually check if the MCP server is running")

        # Dev-only: uv/venv layout for local Cursor stdio runs.
        if self._dev_workspace():
            venv_path = Path.cwd() / ".venv"
            if not venv_path.exists():
                issues.append("Virtual environment (.venv) is missing")
                solutions.append(
                    "Recreate virtual environment: python3 -m venv .venv && "
                    "source .venv/bin/activate && pip install -r requirements.txt"
                )

        # Check if required dependencies are installed
        try:
            import dotenv  # noqa: F401 — dependency check for diagnostics
        except ImportError as e:
            issues.append(f"Missing dependency: {e}")
            solutions.append("Install dependencies: pip install -r requirements.txt")

        # Check SSH connectivity
        try:
            client = self._get_client()
            client.close()
        except Exception as e:
            issues.append(f"SSH connection failed: {e}")
            solutions.append(
                "Set OPNSENSE_SSH_HOST (or OPNSENSE_FIREWALL_HOST), OPNSENSE_SSH_USER, "
                "OPNSENSE_SSH_KEY, optional OPNSENSE_SSH_PORT and OPNSENSE_SSH_TIMEOUT. "
                "Ensure this machine can reach the firewall on that TCP port (firewall rule, "
                "SSH enabled on LAN/management, correct route). "
                "See examples/.env.example."
            )

        return {
            "has_issues": len(issues) > 0,
            "issues": issues,
            "solutions": solutions,
            "status": "healthy" if len(issues) == 0 else "needs_attention",
        }

    def _auto_correct_issues(self) -> dict[str, Any]:
        """Attempt to automatically correct detected issues (dev workspace only)."""
        corrections: list[str] = []
        errors: list[str] = []

        if not self._dev_workspace():
            return {
                "corrections_applied": corrections,
                "errors": errors,
                "success": True,
            }

        if shutil.which("pgrep"):
            try:
                result = subprocess.run(
                    ["pgrep", "-f", "opnsense_mcp/server.py"],
                    capture_output=True,
                    text=True,
                )  # nosec B603 B607 — hardcoded command, no user input
                if result.returncode != 0:
                    result2 = subprocess.run(
                        ["ps", "aux"],
                        capture_output=True,
                        text=True,
                    )  # nosec B603 B607 — hardcoded command, no user input
                    if "opnsense_mcp/server.py" not in result2.stdout:
                        try:
                            subprocess.run(
                                ["./mcp_start.sh"],
                                cwd=Path.cwd(),
                                timeout=10,
                                capture_output=True,
                            )  # nosec B603 B607 — hardcoded command, no user input
                            corrections.append("Attempted to restart MCP server")
                            time.sleep(2)
                        except Exception as e:
                            errors.append(f"Failed to restart MCP server: {e}")
            except Exception as e:
                errors.append(f"Could not check MCP server status: {e}")

        venv_path = Path.cwd() / ".venv"
        if not venv_path.exists():
            try:
                subprocess.run(
                    ["python3", "-m", "venv", ".venv"],
                    cwd=Path.cwd(),
                    timeout=30,
                    capture_output=True,
                )  # nosec B603 B607 — hardcoded command, no user input
                corrections.append("Recreated virtual environment")
                try:
                    subprocess.run(
                        [
                            str(Path.cwd() / ".venv" / "bin" / "pip"),
                            "install",
                            "-r",
                            "requirements.txt",
                        ],
                        cwd=Path.cwd(),
                        timeout=60,
                        capture_output=True,
                    )  # nosec B603 B607 — hardcoded command, no user input
                    corrections.append("Installed dependencies")
                except Exception as e:
                    errors.append(f"Failed to install dependencies: {e}")
            except Exception as e:
                errors.append(f"Failed to recreate virtual environment: {e}")

        return {
            "corrections_applied": corrections,
            "errors": errors,
            "success": len(errors) == 0,
        }

    def _run_remote(
        self,
        command: str,
        seconds: float = SSH_READ_TIMEOUT,
        limit: int | None = None,
    ) -> tuple[bytes, str, int]:
        """Run one command; return its output, error text and exit status."""
        client = self._get_client()
        try:
            return run_script(client, command, seconds, limit)
        finally:
            client.close()

    async def _resolve_device(self, interface: str) -> str:
        """Find the OS device a caller's interface name means, never by guessing.

        The firewall's own device list comes first: an exact device name must
        win over another interface's description, and it needs no API. tcpdump
        is no such check: it reads ``-i 1`` as the first device of its own
        list, and its failure would look like a capture without packets.

        Raises:
            NoDeviceError: If the name does not mean one existing device.

        """
        if not isinstance(interface, str) or not interface.strip():
            raise NoDeviceError("not_found", "No interface name given")

        try:
            out, err, exit_status = self._run_remote("ifconfig -l")
        except Exception as e:
            logger.warning("Failed to read the device list: %s", e)
            raise NoDeviceError(
                "list_unread", f"The firewall's device list could not be read: {e}"
            ) from e
        if exit_status != 0:
            raise NoDeviceError(
                "list_unread",
                f"ifconfig -l failed with exit {exit_status}: {err.strip()}",
            )
        devices = out.decode(errors="replace").split()
        if interface in devices:
            return interface

        listing = await InterfaceListTool(self.client).execute({"resolve": interface})
        if "matching_devices" in listing:
            raise NoDeviceError("ambiguous", str(listing.get("error")))
        if listing.get("status") != "success":
            raise NoDeviceError(
                "list_unread",
                f"The interface list could not be read, so {interface!r} cannot "
                f"be matched to a device: {listing.get('error')}",
            )
        device = listing.get("resolved_device")
        if not device:
            raise NoDeviceError(
                "not_found",
                f"{interface!r} is neither in the interface list nor a device",
            )
        if device not in devices:
            raise NoDeviceError(
                "not_found",
                f"Interface {interface!r} is {device}, which does not exist now",
            )
        return device

    @staticmethod
    def _unresolved(interface: str, problem: NoDeviceError) -> dict[str, Any]:
        """The answer when no device can be chosen; nothing was run on one."""
        return {
            "status": "error",
            "reason": problem.reason,
            "error": str(problem),
            "requested_interface": interface,
            "guidance": (
                "Use diagnostics(action='interfaces') to see the interfaces, or "
                "pass the exact device name."
            ),
        }

    async def start_capture(
        self,
        interface: str = "wan",
        filter_expr: str = "",
        duration: int = 5,
        count: int = None,
        stream: bool = False,
        preview_bytes: int = 1000,
        mode: str = "raw",
    ) -> dict[str, Any]:
        """
        Start a packet capture on the given interface.
        - mode: 'raw' (default) streams pcap data; 'text' streams human-readable tcpdump output (-nnevvvi).
        Always resolves logical interface names to OS device names. Returns error if resolution fails.
        """
        # These become part of the script as they are. None and 0 mean "not given".
        if not all(_is_number(n) for n in (duration or 0, count or 0, preview_bytes)):
            return {
                "status": "error",
                "error": "duration, count and preview_bytes must be numbers",
            }
        problem = _filter_problem(filter_expr)
        if problem:
            return problem
        filter_expr = (filter_expr or "").strip()

        requested_iface = interface
        try:
            resolved_iface = await self._resolve_device(interface)
        except NoDeviceError as problem:
            return self._unresolved(interface, problem)

        safe_iface = shlex.quote(resolved_iface)

        count_arg = ["-c", str(count)] if count else []
        filter_arg = ["--", shlex.quote(filter_expr)] if filter_expr else []

        # tcpdump stops after `duration`, or after 5 seconds without one.
        wait_seconds = max((duration or 5) + 10, 15)

        if mode == "raw":
            # Raw pcap output (binary/hex preview)
            if count and not duration:
                cmd_parts = (
                    ["sudo", "timeout", "5", "tcpdump", "-U", "-i", safe_iface]
                    + count_arg
                    + ["-w", "-"]
                    + filter_arg
                )
            elif duration and not count:
                cmd_parts = [
                    "sudo",
                    "timeout",
                    str(duration),
                    "tcpdump",
                    "-U",
                    "-i",
                    safe_iface,
                    "-w",
                    "-",
                ] + filter_arg
            elif duration and count:
                cmd_parts = (
                    [
                        "sudo",
                        "timeout",
                        str(duration),
                        "tcpdump",
                        "-U",
                        "-i",
                        safe_iface,
                    ]
                    + count_arg
                    + ["-w", "-"]
                    + filter_arg
                )
            else:
                cmd_parts = [
                    "sudo",
                    "timeout",
                    "5",
                    "tcpdump",
                    "-U",
                    "-i",
                    safe_iface,
                    "-w",
                    "-",
                ] + filter_arg
            cmd = " ".join(cmd_parts)
            try:
                # One byte more than asked for shows whether there was more.
                pcap_data, err, exit_status = self._run_remote(
                    cmd, wait_seconds, preview_bytes + 1
                )
                truncated = len(pcap_data) > preview_bytes
                pcap_data = pcap_data[:preview_bytes]
                return {
                    "status": "success",
                    "mode": "raw",
                    "pcap_preview": pcap_data.hex(),
                    "bytes": len(pcap_data),
                    "requested_interface": requested_iface,
                    "resolved_interface": resolved_iface,
                    "command": cmd,
                    "stderr": err,
                    **_cut_note(truncated, preview_bytes),
                    **(_capture_failure(exit_status, err) or {}),
                }
            except Exception as e:
                return {
                    "status": "error",
                    "error": str(e),
                    "requested_interface": requested_iface,
                    "resolved_interface": resolved_iface,
                    "command": cmd,
                    "guidance": "Raw mode capture failed. Try 'text' mode for human-readable output, or check if the interface is active and has traffic.",
                }
        elif mode == "text":
            # Human-readable tcpdump output (-nnevvv)
            vflags = "-nnevvv"
            if count and not duration:
                cmd_parts = (
                    [
                        "sudo",
                        "timeout",
                        "5",
                        "tcpdump",
                        vflags,
                        "-i",
                        safe_iface,
                    ]
                    + count_arg
                    + filter_arg
                )
            elif duration and not count:
                cmd_parts = [
                    "sudo",
                    "timeout",
                    str(duration),
                    "tcpdump",
                    vflags,
                    "-i",
                    safe_iface,
                ] + filter_arg
            elif duration and count:
                cmd_parts = (
                    [
                        "sudo",
                        "timeout",
                        str(duration),
                        "tcpdump",
                        vflags,
                        "-i",
                        safe_iface,
                    ]
                    + count_arg
                    + filter_arg
                )
            else:
                cmd_parts = [
                    "sudo",
                    "timeout",
                    "5",
                    "tcpdump",
                    vflags,
                    "-i",
                    safe_iface,
                ] + filter_arg
            cmd = " ".join(cmd_parts)
            try:
                raw_out, err, exit_status = self._run_remote(
                    cmd, wait_seconds, preview_bytes + 1
                )
                truncated = len(raw_out) > preview_bytes
                text_out = raw_out[:preview_bytes].decode(errors="replace")
                flows = []
                for line in text_out.splitlines():
                    if " > " in line:
                        flows.append(line.strip())
                return {
                    "status": "success",
                    "mode": "text",
                    "tcpdump_output": text_out,
                    "flows": flows,
                    "requested_interface": requested_iface,
                    "resolved_interface": resolved_iface,
                    "command": cmd,
                    "stderr": err,
                    **_cut_note(truncated, preview_bytes),
                    **(_capture_failure(exit_status, err) or {}),
                }
            except Exception as e:
                return {
                    "status": "error",
                    "error": str(e),
                    "requested_interface": requested_iface,
                    "resolved_interface": resolved_iface,
                    "command": cmd,
                    "guidance": "Text mode capture failed. Check if the interface is active, try a different interface, or verify SSH permissions.",
                }
        else:
            return {
                "status": "error",
                "error": f"Unknown mode: {mode}",
                "requested_interface": requested_iface,
                "resolved_interface": resolved_iface,
                "guidance": "Valid modes are 'raw' (binary data) or 'text' (human-readable output).",
            }

    def stop_capture(self) -> dict[str, Any]:
        """Stop only the tcpdump writing this tool's capture file.

        A bare ``tcpdump -i`` pattern matches every capture on the firewall,
        including ones this tool did not start. Scope to ``capture_file`` so
        foreign captures survive. ``pkill`` exit 1 means nothing matched, but
        sudo exits 1 too when it refuses, with a reason on stderr.

        ``start`` does not write that file: it waits for its capture and
        returns the packets, so there is normally nothing to stop.
        """
        # Full remote path is unique enough; do not match bare ``tcpdump -i``.
        cmd = f"sudo pkill -f {shlex.quote(self.capture_file)}"
        try:
            _out, err, exit_status = self._run_remote(cmd)
            if exit_status != 0:
                none_found = exit_status == 1 and not err.strip()
                return {
                    "status": "error",
                    "stopped": False,
                    "error": (
                        f"No process that writes {self.capture_file} was found. A "
                        "capture by start does not write it and ends by itself."
                        if none_found
                        else f"pkill failed with exit {exit_status}: {err.strip()}"
                    ),
                    "exit_status": exit_status,
                    "command": cmd,
                    "stderr": err,
                }
            return {
                "status": "success",
                "stopped": True,
                "message": "Packet capture stopped successfully",
                "command": cmd,
            }
        except Exception as e:
            logger.exception("Failed to stop packet capture")
            return {
                "status": "error",
                "stopped": False,
                "error": str(e),
                "guidance": (
                    "Failed to stop packet capture. This may be normal if no "
                    "capture was running."
                ),
            }

    def fetch_pcap(self, local_path: str = None) -> dict[str, Any]:
        """Download the pcap file from the OPNsense host into the capture dir.

        The caller names the file, never the directory. ``local_path`` went
        straight to ``sftp.get``, so any bearer holder could overwrite any
        file the server could write, including its own code in the image.

        ``start`` never writes the remote file, so the answer gives the file's
        age and does not present it as the last capture.
        """
        try:
            local_path = str(resolve_capture_path(local_path))
        except ValueError as exc:
            return {"status": "error", "error": str(exc)}
        try:
            client = self._get_client()
            try:
                with ssh_deadline(client, SSH_READ_TIMEOUT):
                    sftp = client.open_sftp()
                # The download may take longer, but not without any progress.
                sftp.get_channel().settimeout(SSH_READ_TIMEOUT)
                # Before get(), which empties the local file first.
                try:
                    found = sftp.stat(self.capture_file)
                except FileNotFoundError:
                    return {
                        "status": "error",
                        "reason": "no_capture_file",
                        "error": f"{self.capture_file} does not exist on the firewall",
                        "guidance": (
                            "start does not write this file; it returns the packets "
                            "in its own answer. Use start with mode=raw and a "
                            "larger preview_bytes to get pcap data."
                        ),
                    }
                sftp.get(self.capture_file, local_path)
                sftp.close()
            finally:
                client.close()
            return {
                "status": "success",
                "local_file": local_path,
                "message": f"PCAP file downloaded to {local_path}",
                "remote_file": self.capture_file,
                "remote_modified": (
                    datetime.fromtimestamp(found.st_mtime, tz=UTC).isoformat()
                    if found.st_mtime
                    else None
                ),
                "note": (
                    "start does not write the remote file, so this is not the "
                    "last capture made with start. Check remote_modified."
                ),
            }
        except Exception as e:
            logger.exception("Failed to fetch pcap file")
            return {
                "status": "error",
                "error": str(e),
                "guidance": "Failed to download the PCAP file. Check SSH connectivity and permissions.",
            }

    async def execute(self, params: dict[str, Any]) -> dict[str, Any]:
        """Execute packet capture operations with automatic error detection and correction."""
        action = params.get("action", "start")
        if action not in ACTIONS:
            return {
                "status": "error",
                "error": f"Unknown action: {action}",
                "guidance": f"Valid actions are: {', '.join(ACTIONS)}",
            }

        logger.debug("Packet capture execute called with %d params", len(params))

        # Special action for diagnostics
        if action == "diagnose":
            return await self._diagnose_and_fix()

        # Validate parameters and provide guidance
        if action == "start":
            # Validate required parameters before any issue detection
            interface = params.get("interface", "wan")
            duration = params.get("duration", 30)
            count = params.get("count")
            preview_bytes = params.get("preview_bytes")
            mode = params.get(
                "mode", "text"
            )  # Default to text mode for better user experience
            stream = params.get(
                "stream", True
            )  # Default to stream for immediate results

            logger.debug("Packet capture duration type=%s", type(duration))

            # Validate duration
            if not _is_number(duration) or duration <= 0 or duration > 3600:
                logger.debug("Duration validation failed")
                return {
                    "status": "error",
                    "error": f"Invalid duration: {duration}. Must be between 1 and 3600 seconds.",
                    "guidance": "Try a duration between 10-300 seconds for best results.",
                }

            # Validate count if provided
            if count is not None and (
                not _is_number(count)
                or count != int(count)
                or count <= 0
                or count > 10000
            ):
                return {
                    "status": "error",
                    "error": f"Invalid count: {count}. Must be between 1 and 10000 packets.",
                    "guidance": "Try a count between 50-1000 packets for best results.",
                }

            if preview_bytes is None:
                preview_bytes = 1000
            if (
                not _is_number(preview_bytes)
                or preview_bytes != int(preview_bytes)
                or not 0 <= preview_bytes <= MAX_PREVIEW_BYTES
            ):
                return {
                    "status": "error",
                    "error": f"Invalid preview_bytes: {preview_bytes}. Must be a "
                    f"whole number from 0 to {MAX_PREVIEW_BYTES}.",
                }

            problem = _filter_problem(params.get("filter"))
            if problem:
                return problem

            # Validate mode
            if mode not in ["raw", "text"]:
                return {
                    "status": "error",
                    "error": f"Invalid mode: {mode}. Must be 'raw' or 'text'.",
                    "guidance": "Use 'text' mode for human-readable output, 'raw' for binary data.",
                }

            # Detect infrastructure issues (SSH is blocking; dev-only checks are advisory).
            issues = self._detect_mcp_server_issues()
            if issues["has_issues"]:
                corrections = self._auto_correct_issues()
                issues = self._detect_mcp_server_issues()
                if issues["has_issues"]:
                    return {
                        "status": "error",
                        "error": "MCP server issues detected and auto-correction failed",
                        "detected_issues": issues["issues"],
                        "suggested_solutions": issues["solutions"],
                        "auto_correction_attempts": corrections["corrections_applied"],
                        "auto_correction_errors": corrections["errors"],
                        "guidance": "Please manually fix the issues above, then try again.",
                    }

            # Test SSH connection first
            try:
                client = self._get_client()
                client.close()
            except Exception as e:
                return {
                    "status": "error",
                    "error": f"SSH connection failed: {str(e)}",
                    "guidance": (
                        "Configure OPNSENSE_SSH_HOST, OPNSENSE_SSH_USER, OPNSENSE_SSH_KEY in ~/.env; "
                        "optional OPNSENSE_SSH_PORT (default 22), OPNSENSE_SSH_TIMEOUT (default 15s). "
                        "From the machine running the MCP server, test: "
                        "ssh -i $KEY -p $PORT $USER@$HOST. "
                        "Allow SSH from that client IP on OPNsense (Firewall → Rules → relevant interface)."
                    ),
                }

            # Test tcpdump availability
            try:
                out, _err, _status = self._run_remote("which tcpdump")
                if not out.strip():
                    return {
                        "status": "error",
                        "error": "tcpdump not found on the firewall.",
                        "guidance": "tcpdump may not be installed. Try installing it via the OPNsense package manager.",
                    }
            except Exception as e:
                return {
                    "status": "error",
                    "error": f"Failed to check tcpdump availability: {str(e)}",
                    "guidance": "There may be an SSH or permission issue.",
                }

            # If all validations pass, proceed with capture
            return await self.start_capture(
                interface,
                params.get("filter", ""),
                duration,
                None if count is None else int(count),
                stream,
                int(preview_bytes),
                mode,
            )

        if action == "test":
            # Run a simple SSH command for debugging
            cmd = "ls /tmp"
            try:
                raw_out, err, exit_status = self._run_remote(cmd)
                out = raw_out.decode(errors="replace")
                if exit_status != 0:
                    return {
                        "status": "error",
                        "error": f"{cmd} failed with exit {exit_status}: {err.strip()}",
                        "command": cmd,
                        "exit_status": exit_status,
                        "stdout": out,
                        "stderr": err,
                    }
                return {
                    "status": "success",
                    "command": cmd,
                    "stdout": out,
                    "stderr": err,
                }
            except Exception as e:
                return {
                    "status": "error",
                    "error": str(e),
                    "command": cmd,
                    "guidance": "SSH connection test failed. Check your SSH configuration and firewall connectivity.",
                }

        elif action == "test_tcpdump":
            # Test tcpdump availability and basic functionality
            cmd = "which tcpdump && tcpdump --version"
            try:
                raw_out, err, exit_status = self._run_remote(cmd)
                out = raw_out.decode(errors="replace")
                # `which` exits 1, without output, when there is no tcpdump.
                if exit_status != 0 and (out.strip() or exit_status != 1):
                    return {
                        "status": "error",
                        "error": (
                            f"the check failed with exit {exit_status}: {err.strip()}"
                        ),
                        "command": cmd,
                        "exit_status": exit_status,
                    }
                if not out.strip():
                    return {
                        "status": "error",
                        "error": "tcpdump not found",
                        "guidance": "tcpdump may not be installed on the firewall. Install it via the OPNsense package manager.",
                    }
                return {
                    "status": "success",
                    "command": cmd,
                    "stdout": out,
                    "stderr": err,
                }
            except Exception as e:
                return {
                    "status": "error",
                    "error": str(e),
                    "command": cmd,
                    "guidance": "Failed to test tcpdump. Check SSH connectivity and permissions.",
                }

        elif action == "test_interface":
            # Test interface availability directly
            interface = params.get("interface", "wan")
            try:
                device = await self._resolve_device(interface)
            except NoDeviceError as problem:
                return self._unresolved(interface, problem)
            cmd = f"ifconfig {shlex.quote(device)}"
            answer = {
                "requested_interface": interface,
                "resolved_interface": device,
                "command": cmd,
            }
            try:
                raw_out, err, exit_status = self._run_remote(cmd)
            except Exception as e:
                return {
                    "status": "error",
                    "reason": "command_failed",
                    "error": str(e),
                    **answer,
                    "guidance": "Failed to test interface. Check SSH connectivity and permissions.",
                }
            if exit_status != 0:
                # FreeBSD's ifconfig exits 1 for every failure; only the text
                # says that the device is gone.
                gone = "does not exist" in err
                return {
                    "status": "error",
                    "reason": "not_found" if gone else "command_failed",
                    "error": f"ifconfig failed with exit {exit_status}: {err.strip()}",
                    **answer,
                    "exit_status": exit_status,
                }
            return {
                "status": "success",
                **answer,
                "stdout": raw_out.decode(errors="replace"),
                "stderr": err,
            }

        elif action == "stop":
            return self.stop_capture()

        # The only action left is "fetch".
        return self.fetch_pcap(params.get("local_path"))

    async def _diagnose_and_fix(self) -> dict[str, Any]:
        """Comprehensive diagnostics and automatic fixing."""
        # Detect issues
        issues = self._detect_mcp_server_issues()

        # Attempt auto-correction
        corrections = self._auto_correct_issues()

        # Re-detect after corrections
        issues_after = self._detect_mcp_server_issues()

        return {
            "status": (
                "success" if not issues_after["has_issues"] else "partial_success"
            ),
            "initial_issues": issues,
            "auto_corrections": corrections,
            "issues_after_correction": issues_after,
            "summary": f"Found {len(issues['issues'])} initial issues, applied {len(corrections['corrections_applied'])} corrections, {len(issues_after['issues'])} issues remain",
            "recommendation": (
                "Try your packet capture again"
                if not issues_after["has_issues"]
                else "Manual intervention may be required"
            ),
        }

    async def _retry_after_correction(self, params: dict[str, Any]) -> dict[str, Any]:
        """Retry the original operation after auto-correction."""
        # Wait a moment for corrections to take effect
        time.sleep(2)

        # Re-detect issues
        issues = self._detect_mcp_server_issues()
        if issues["has_issues"]:
            return {
                "status": "error",
                "error": "Auto-correction applied but issues persist",
                "remaining_issues": issues["issues"],
                "guidance": "Please manually resolve the remaining issues and try again.",
            }

        # If no issues remain, retry the original operation
        return await self.execute(params)
