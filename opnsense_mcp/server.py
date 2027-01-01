#!/usr/bin/env python3
"""OPNsense MCP Server - Main entry point for the MCP server.

Who may call it: over HTTP the server itself checks one shared bearer token,
MCP_SECRET_KEY (`http_auth_from_env`, wired up in main.py). Caddy only
terminates TLS. Whoever holds the token can use every tool, writes included;
callers are not told apart. Over stdio there is no check: the process that
started the server is the caller. See "Who authorizes callers" in
deploy/README.md.
"""

from __future__ import annotations

import logging
import os
import subprocess  # nosec B404
import sys
from pathlib import Path
from typing import Any


def _discover_project_root() -> Path | None:
    """Return repo root (directory with pyproject.toml and opnsense_mcp/), if any."""
    here = Path(__file__).resolve()
    for d in here.parents:
        if (d / "pyproject.toml").is_file() and (d / "opnsense_mcp").is_dir():
            return d
    return None


def _ensure_runtime_deps() -> None:
    """Install third-party deps when the interpreter has no venv packages (hosted MCP)."""
    try:
        import pydantic  # noqa: F401
    except ImportError:
        pass
    else:
        return

    # Installers print to stdout, which is the MCP channel under stdio, so every
    # install below sends its output to stderr.
    pip = [sys.executable, "-m", "pip"]
    try:
        subprocess.run(  # nosec B603
            [*pip, "--version"], check=True, capture_output=True
        )
    except (subprocess.CalledProcessError, FileNotFoundError):
        subprocess.run(  # nosec B603
            [sys.executable, "-m", "ensurepip", "--upgrade", "--default-pip"],
            check=True,
            stdout=sys.stderr,
        )

    install = [*pip, "install", "--no-cache-dir"]
    root = _discover_project_root()
    if root is not None:
        req = root / "requirements.txt"
        if req.is_file():
            subprocess.run(  # nosec B603
                [*install, "-r", str(req)],
                cwd=str(root),
                check=True,
                stdout=sys.stderr,
            )
            return
        subprocess.run(  # nosec B603
            [*install, str(root)],
            cwd=str(root),
            check=True,
            stdout=sys.stderr,
        )
        return

    # Last resort: no requirements.txt on disk, so take the pins from this
    # package's own metadata rather than a third hand-maintained copy. The
    # copy that used to live here had drifted to `fastmcp>=0.1.0`, which
    # cannot speak any protocol this server implements.
    try:
        from importlib.metadata import requires as _requires

        pins = [
            spec.split(";")[0].strip()
            for spec in (_requires("opnsense-mcp") or [])
            if "extra ==" not in spec
        ]
    except Exception:  # noqa: BLE001 - bootstrap must not fail on metadata
        pins = []

    if not pins:
        # This runs at import, before logging is configured, so stderr it is.
        print(
            "opnsense-mcp: cannot bootstrap dependencies, no requirements.txt "
            "found and package metadata is unavailable; install the package "
            "first",
            file=sys.stderr,
        )
        return

    subprocess.run(  # nosec B603
        [*install, *pins], check=True, stdout=sys.stderr
    )


_ensure_runtime_deps()

import asyncio
import hmac
import json
import re

from fastmcp.server.auth import AccessToken, TokenVerifier

from opnsense_mcp.build_info import get_build_info
from opnsense_mcp.tools.aliases import AliasesTool
from opnsense_mcp.tools.arp import ARPTool
from opnsense_mcp.tools.dhcp import DHCPTool
from opnsense_mcp.tools.dhcp_host_move import MoveDhcpHostTool
from opnsense_mcp.tools.dhcp_hosts import ListDhcpHostsTool
from opnsense_mcp.tools.dhcp_lease_delete import DHCPLeaseDeleteTool
from opnsense_mcp.tools.dhcp_subnet_dns import (
    ListDhcpSubnetDnsTool,
    SetDhcpSubnetDnsTool,
)
from opnsense_mcp.tools.dns import DNSTool
from opnsense_mcp.tools.firewall_logs import FirewallLogsTool
from opnsense_mcp.tools.flush_dns import FlushDnsTool
from opnsense_mcp.tools.fw_rules import FwRulesTool
from opnsense_mcp.tools.gateway_status import GatewayStatusTool
from opnsense_mcp.tools.interface_health import InterfaceHealthTool
from opnsense_mcp.tools.interface_list import InterfaceListTool
from opnsense_mcp.tools.lldp import LLDPTool
from opnsense_mcp.tools.mk_dhcp_host import MkDhcpHostTool
from opnsense_mcp.tools.mkdns import MkdnsTool
from opnsense_mcp.tools.mkfw_rule import MkfwRuleTool
from opnsense_mcp.tools.packet_capture import PacketCaptureTool2 as PacketCaptureTool
from opnsense_mcp.tools.pf_diagnostics import PfStatesTool, PfStatisticsTool
from opnsense_mcp.tools.rm_dhcp_host import RmDhcpHostTool
from opnsense_mcp.tools.rmdns import RmdnsTool
from opnsense_mcp.tools.rmfw_rule import RmfwRuleTool
from opnsense_mcp.tools.set_fw_rule import SetFwRuleTool
from opnsense_mcp.tools.shaper_audit import (
    AuditShaperConfigTool,
    ExplainShaperConfigTool,
)
from opnsense_mcp.tools.shaper_pipes import (
    AddShaperPipeTool,
    DeleteShaperPipeTool,
    GetShaperPipeTool,
    ListShaperPipesTool,
    SetShaperPipeTool,
    ToggleShaperPipeTool,
)
from opnsense_mcp.tools.shaper_presets import ApplyShaperPresetTool
from opnsense_mcp.tools.shaper_queues import (
    AddShaperQueueTool,
    DeleteShaperQueueTool,
    GetShaperQueueTool,
    ListShaperQueuesTool,
    SetShaperQueueTool,
    ToggleShaperQueueTool,
)
from opnsense_mcp.tools.shaper_rules import (
    AddShaperRuleTool,
    DeleteShaperRuleTool,
    GetShaperRuleTool,
    ListShaperRulesTool,
    SetShaperRuleTool,
    ToggleShaperRuleTool,
)
from opnsense_mcp.tools.shaper_service import (
    ApplyShaperTool,
    FlushReloadShaperTool,
    ShaperStatisticsTool,
)
from opnsense_mcp.tools.shaper_settings import GetShaperSettingsTool
from opnsense_mcp.tools.shaper_snapshot import RestoreShaperSnapshotTool
from opnsense_mcp.tools.system import SystemTool
from opnsense_mcp.tools.toggle_dhcp_range import ToggleDhcpRangeTool
from opnsense_mcp.tools.toggle_fw_rule import ToggleFwRuleTool
from opnsense_mcp.utils.api import OPNsenseClient, TLSVerificationError
from opnsense_mcp.utils.env import load_opnsense_env
from opnsense_mcp.utils.mock_api import MockOPNsenseClient
from opnsense_mcp.utils.registry import build_tools, dispatch, list_tools_payload
from opnsense_mcp.utils.safe_log import install_safe_logging
from opnsense_mcp.utils.tool_groups import build_groups

logger = logging.getLogger(__name__)

# Every transport imports this module before it serves a call.
install_safe_logging()

# Load credentials from home dotenv files (see utils/env.load_opnsense_env)
load_opnsense_env()


MOCK_FLAG = "OPNSENSE_USE_MOCK"
CREDENTIAL_VARS = ("OPNSENSE_FIREWALL_HOST", "OPNSENSE_API_KEY", "OPNSENSE_API_SECRET")
SECRET_VAR = "MCP_SECRET_KEY"  # nosec B105 — env var name, not a value

# Values that shipped in examples or as a hardcoded default. A server started
# with one of these is as open as one started with none. Keep old ones, and
# write them in lower case: is_placeholder_secret() compares that way.
PLACEHOLDER_SECRETS = frozenset(
    {
        "...",
        "<long-random-secret>",
        "change-me-long-random",
        "development-secret-key",
        "replace_me",
        "your-secret",
        "your-secret-key-here",
        "your_jwt_secret_key",
        "your_jwt_secret_key_here",
    }
)


def is_placeholder_secret(secret: str) -> bool:
    """Return True when *secret* is blank or a published example value.

    Case and one pair of surrounding quotes are ignored for this comparison
    only, not for the secret that callers must send.
    """
    value = secret.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1].strip()
    return not value or value.lower() in PLACEHOLDER_SECRETS


def missing_credentials() -> list[str]:
    """Return the OPNsense credential variables that are unset or blank."""
    return [v for v in CREDENTIAL_VARS if not os.getenv(v, "").strip()]


def mock_requested() -> bool:
    """Return True only when the operator explicitly asked for the mock client."""
    return os.getenv(MOCK_FLAG, "").strip().lower() in {"1", "true", "yes"}


def require_live_credentials_or_mock_flag() -> None:
    """Refuse to start when credentials are blank and mock was not asked for.

    Without this, a deploy whose environment file still had empty credentials
    started, served examples/mock_data, and answered every call with fixture
    data indistinguishable from the live firewall (#99).

    Raises:
        SystemExit: when any credential is blank and OPNSENSE_USE_MOCK is unset.

    """
    missing = missing_credentials()
    if missing and not mock_requested():
        raise SystemExit(
            f"Refusing to start: {', '.join(missing)} unset or blank. "
            f"Set the credentials, or set {MOCK_FLAG}=1 to serve mock data."
        )


class SharedSecretVerifier(TokenVerifier):
    """Accept exactly one bearer token: the configured MCP_SECRET_KEY."""

    def __init__(self, secret: str) -> None:
        """Store the secret the Authorization header must match."""
        super().__init__()
        self._secret = secret.encode()

    async def verify_token(self, token: str) -> AccessToken | None:
        """Return an access token when *token* equals the secret, else None."""
        if hmac.compare_digest(token.encode(), self._secret):
            return AccessToken(token=token, client_id="mcp-secret-key", scopes=[])
        return None


def http_auth_from_env() -> SharedSecretVerifier:
    """Build the bearer verifier for HTTP transports, failing closed.

    MCP_SECRET_KEY used to be defaulted to a fixed string and then never read,
    so the HTTP listener served every tool to anyone who could reach it (#100).

    Raises:
        SystemExit: when MCP_SECRET_KEY is unset, blank, or a shipped placeholder.

    """
    secret = os.getenv(SECRET_VAR, "").strip()
    if is_placeholder_secret(secret):
        raise SystemExit(
            f"Refusing to start an HTTP transport: {SECRET_VAR} is unset or a "
            "placeholder. Set it to a long random value; clients send it as "
            "'Authorization: Bearer <value>'."
        )
    return SharedSecretVerifier(secret)


def warn_if_tls_opt_out_is_set() -> None:
    """Tell an operator whose OPNSENSE_SSL_VERIFY still says no that it is ignored."""
    value = os.getenv("OPNSENSE_SSL_VERIFY", "").strip().lower()
    if value not in {"", "1", "true", "yes", "on"}:
        logger.warning(
            "OPNSENSE_SSL_VERIFY no longer turns verification off and is ignored: "
            "the firewall's certificate is always verified. Remove the setting. "
            "For a private CA or a self-signed certificate set OPNSENSE_CA_BUNDLE."
        )


def get_opnsense_client(config: dict[str, Any]) -> Any:
    """Get an OPNsense client instance based on environment variables."""
    host = os.getenv("OPNSENSE_FIREWALL_HOST")  # Use correct env var name
    api_key = os.getenv("OPNSENSE_API_KEY")
    api_secret = os.getenv("OPNSENSE_API_SECRET")

    # SSH configuration
    ssh_host = os.getenv("OPNSENSE_SSH_HOST", host)  # Default to firewall host
    ssh_user = os.getenv("OPNSENSE_SSH_USER", "root")
    ssh_key = os.getenv("OPNSENSE_SSH_KEY")

    if not missing_credentials():
        logger.info("Using real OPNsense client")
        warn_if_tls_opt_out_is_set()
        try:
            client = OPNsenseClient(
                {
                    "firewall_host": host,
                    "api_key": api_key,
                    "api_secret": api_secret,
                }
            )
        except TLSVerificationError as exc:
            raise SystemExit(f"Refusing to start: {exc}") from exc

        # Add SSH configuration to the client
        client.ssh_config = {
            "host": ssh_host,
            "user": ssh_user,
            "key": ssh_key,
        }

        logger.info(f"SSH Config: host={ssh_host}, user={ssh_user}, key={ssh_key}")

        return client

    logger.warning(
        "OPNSENSE_* connection settings are blank; using mock client (%s=%s)",
        MOCK_FLAG,
        os.getenv(MOCK_FLAG, ""),
    )
    workspace_root = Path(__file__).parent.parent
    mock_data_path = workspace_root / "examples" / "mock_data"
    config = {"development": {"mock_data_path": str(mock_data_path)}}
    return MockOPNsenseClient(config)


def format_log_response(logs: list) -> dict[str, Any]:
    """Format logs into an MCP protocol response."""
    log_entries = []
    for log in logs:
        description = f"{log.action.upper()} {log.protocol} "
        description += f"{log.src_ip}:{log.src_port} -> "
        description += f"{log.dst_ip}:{log.dst_port}"
        if log.description:
            description += f" ({log.description})"

        log_entries.append(
            {
                "text": description,
                "type": "text",
                "timestamp": log.timestamp.isoformat(),
                "metadata": {
                    "src_ip": log.src_ip,
                    "dst_ip": log.dst_ip,
                    "action": log.action,
                    "protocol": log.protocol,
                },
            }
        )

    return {
        "jsonrpc": "2.0",
        "result": {
            "type": "log_entries",
            "entries": log_entries,
        },
    }


def _post_process(tool_name: str, arguments: dict[str, Any], result: Any) -> Any:
    """Tool-specific handling the generic dispatch cannot cover.

    Only packet_capture needs this: when asked for raw output it attaches a
    preview of the captured file. Kept out of the tool so the tool stays a
    plain execute(), and kept here so the dispatch loop stays uniform.
    """
    if tool_name != "packet_capture":
        return result

    if result is None:
        return {
            "status": "error",
            "error": "Tool returned no response",
            "guidance": (
                "The packet capture tool failed to return a response. "
                "This may indicate an internal error."
            ),
        }

    wants_raw = arguments.get("raw")
    fetched = (
        isinstance(result, dict)
        and arguments.get("action") == "fetch"
        and result.get("status") == "success"
    )
    if wants_raw and fetched:
        try:
            with open(result["local_file"], "rb") as handle:
                result["raw_preview"] = handle.read(1000).hex()
        except Exception as exc:  # noqa: BLE001 - preview is best effort
            result["raw_preview_error"] = str(exc)
    return result


# Newest first: a client picking from `server/discover` should land on
# 2026-07-28. The older two stay listed because clients still open with
# `initialize` during the deprecation window.
SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = (
    "2026-07-28",
    "2025-11-25",
    "2025-03-26",
)


async def handle_message(
    message: dict[str, Any],
    tools: dict[str, Any] | None = None,
    shaper_tools: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Handle incoming MCP messages and route them to appropriate tools.

    ``shaper_tools`` maps traffic-shaper tool names to instances so the stdio
    server exposes the same surface as the FastMCP/HTTP server. It is keyword
    optional for backward compatibility with existing direct callers/tests.
    """
    method = message.get("method")
    msg_id = message.get("id")

    # MCP 2026-07-28 replaces the initialize/initialized handshake with an
    # on-demand `server/discover`. `initialize` is kept below because clients on
    # 2025-11-25 still open with it throughout the deprecation window, and this
    # dispatcher holds no session state either way: every request is answered
    # from the registry, so nothing here needs a handshake to have happened.
    if method == "server/discover":
        build_info = get_build_info()
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "supportedVersions": list(SUPPORTED_PROTOCOL_VERSIONS),
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": build_info["name"],
                    "version": build_info["package_version"],
                    "git_commit": build_info["git_commit"],
                    "git_ref": build_info["git_ref"],
                    "build_time": build_info["build_time"],
                },
                "instructions": (
                    "OPNsense firewall management. Most tools are grouped by "
                    "resource and take an `action`: pick the object, then the "
                    "verb. Call action='help' on any of them for that "
                    "resource's per-action fields, defaults and rules."
                ),
            },
        }

    # Forgiving protocolVersion handling
    if method == "initialize":
        protocol_version = message.get("params", {}).get("protocolVersion")
        if not protocol_version or protocol_version == "undefined":
            protocol_version = "2024-11-05"
        build_info = get_build_info()
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": protocol_version,
                "serverInfo": {
                    "name": build_info["name"],
                    "version": build_info["package_version"],
                    "git_commit": build_info["git_commit"],
                    "git_ref": build_info["git_ref"],
                    "build_time": build_info["build_time"],
                },
                "capabilities": {"tools": {"listChanged": False}},
            },
        }

    # Handle notifications/initialized to prevent red indicator
    if method == "notifications/initialized":
        # Do not respond to notifications (no id)
        if msg_id is None:
            return None

    # Handle initialized notification properly
    if method == "initialized":
        # This is a notification, not a request, so no response needed
        # Just log it and continue
        logger.info("Received initialized notification")
        return None

    # Support both tools/list and ListOfferings
    if method in ("tools/list", "ListOfferings"):
        registered = dict(tools or {})
        if shaper_tools:
            registered.update(shaper_tools)
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"tools": list_tools_payload(registered)},
        }

    # Support both tools/call and tool/call
    if method in ("tools/call", "tool/call"):
        params = message.get("params", {})
        if not params:
            # For tool/call, some clients may use top-level keys
            params = message
        tool_name = params.get("name") or params.get("tool") or ""
        arguments = params.get("arguments") or params.get("args") or {}

        registered = dict(tools or {})
        if shaper_tools:
            registered.update(shaper_tools)

        if tool_name not in registered:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {
                    "code": -32601,
                    "message": f"Tool not found: {tool_name}",
                },
            }

        try:
            result = await dispatch(registered, tool_name, arguments)
        except Exception as exc:  # noqa: BLE001 - surfaced to the caller as text
            logger.exception(
                "%s failed", describe_call(registered, tool_name, arguments)
            )
            result = {
                "status": "error",
                "error": f"{tool_name} failed: {exc}",
            }

        result = _post_process(tool_name, arguments, result)
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"content": [{"type": "text", "text": str(result)}]},
        }

    return None


def error_response(
    code: int, message: str, msg_id: str | None = None
) -> dict[str, Any]:
    """Create a JSON-RPC error response."""
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {
            "code": code,
            "message": message,
        },
    }


def describe_message(message: dict[str, Any], tools: dict[str, Any]) -> str:
    """The id, method and tool of a request, safe to write to a log.

    All three are caller text. The id and method are shown only when short and
    plain, which a key or a line break is not, and the tool only when it exists.
    """

    def plain(value: Any) -> str:
        text = str(value)
        return text if re.fullmatch(r"[A-Za-z0-9_./-]{1,40}", text) else "<not shown>"

    shown = f"{plain(message.get('id'))}: {plain(message.get('method'))}"
    params = message.get("params") or message
    tool = (
        params.get("name") or params.get("tool") if isinstance(params, dict) else None
    )
    if tool is None:
        return shown
    known = isinstance(tool, str) and tool in tools
    return f"{shown} {tool if known else '<unknown tool>'}"


def describe_call(tools: dict[str, Any], name: Any, arguments: Any) -> str:
    """The tool and action of a call, each only if this server defines it."""
    if not isinstance(name, str) or name not in tools:
        return "<unknown tool>"
    actions = getattr(tools[name], "members", {})
    action = arguments.get("action") if isinstance(arguments, dict) else None
    if isinstance(action, str) and action in actions:
        return f"Tool {name} action {action}"
    return f"Tool {name}"


def main() -> None:
    """Main entry point for the MCP server."""
    # Configure logging
    log_level = os.environ.get("LOG_LEVEL", "INFO")
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(message)s",
        stream=sys.stderr,
    )

    require_live_credentials_or_mock_flag()
    client = get_opnsense_client({})

    # Every non-shaper tool comes from the registry.
    tools = build_tools(client)

    # Traffic-shaper tool surface (parity with FastMCP/HTTP server).
    shaper_tool_instances: list[Any] = [
        ListShaperPipesTool(client),
        GetShaperPipeTool(client),
        AddShaperPipeTool(client),
        SetShaperPipeTool(client),
        ToggleShaperPipeTool(client),
        DeleteShaperPipeTool(client),
        ListShaperQueuesTool(client),
        GetShaperQueueTool(client),
        AddShaperQueueTool(client),
        SetShaperQueueTool(client),
        ToggleShaperQueueTool(client),
        DeleteShaperQueueTool(client),
        ListShaperRulesTool(client),
        GetShaperRuleTool(client),
        AddShaperRuleTool(client),
        SetShaperRuleTool(client),
        ToggleShaperRuleTool(client),
        DeleteShaperRuleTool(client),
        GetShaperSettingsTool(client),
        ShaperStatisticsTool(client),
        ApplyShaperTool(client),
        FlushReloadShaperTool(client),
        RestoreShaperSnapshotTool(client),
        ApplyShaperPresetTool(client),
        AuditShaperConfigTool(client),
        ExplainShaperConfigTool(client),
    ]
    shaper_tools: dict[str, Any] = {t.name: t for t in shaper_tool_instances}

    # One operation per class, but a smaller surface: most are exposed grouped by
    # resource with an `action`. See utils/tool_groups.
    exposed = build_groups({**tools, **shaper_tools})
    logger.info(
        "Exposing %d tools from %d operations",
        len(exposed),
        len(tools) + len(shaper_tools),
    )

    # Handle stdin/stdout communication
    async def process_messages() -> None:
        """Process incoming messages from the MCP client."""
        while True:
            msg_id = None  # The handlers below answer with it.
            try:
                # Read a line and handle EOF
                line = sys.stdin.readline()
                if not line:
                    break

                # Remove trailing newlines and skip empty lines
                line = line.strip()
                if not line:
                    continue

                # Never the text itself: a caller can paste a private key into
                # a field, and this runs before any tool can refuse it.
                logger.debug("Received a line of %d characters", len(line))

                # Parse the JSON message
                message = json.loads(line)
                if not isinstance(message, dict):
                    err = error_response(
                        -32600, "Invalid Request: a JSON object is required"
                    )
                    sys.stdout.write(json.dumps(err) + "\n")
                    sys.stdout.flush()
                    continue
                msg_id = message.get("id")
                logger.debug("Parsed message %s", describe_message(message, exposed))

                # Validate required fields
                if "jsonrpc" not in message or message["jsonrpc"] != "2.0":
                    err = error_response(
                        -32600, "Invalid Request: jsonrpc 2.0 required", msg_id
                    )
                    sys.stdout.write(json.dumps(err) + "\n")
                    sys.stdout.flush()
                    continue

                if "method" not in message:
                    err = error_response(
                        -32600, "Invalid Request: method required", msg_id
                    )
                    sys.stdout.write(json.dumps(err) + "\n")
                    sys.stdout.flush()
                    continue

                # Handle the message
                response = await handle_message(message, exposed)
                if response is not None:
                    sys.stdout.write(json.dumps(response) + "\n")
                    sys.stdout.flush()
                    # Not the response: an error in it can quote the request.
                    logger.debug("Sent a response")
                elif msg_id is not None:
                    err = error_response(
                        -32601,
                        f"Method '{message.get('method')}' not found",
                        msg_id,
                    )
                    sys.stdout.write(json.dumps(err) + "\n")
                    sys.stdout.flush()

            except json.JSONDecodeError:
                logger.exception("Invalid JSON")
                err = error_response(-32700, "Parse error")
                sys.stdout.write(json.dumps(err) + "\n")
                sys.stdout.flush()
            except Exception as e:
                logger.exception("Error handling message")
                err_msg = f"Internal error: {str(e)}"
                err = error_response(-32603, err_msg, msg_id)
                sys.stdout.write(json.dumps(err) + "\n")
                sys.stdout.flush()

    try:
        asyncio.run(process_messages())
    except Exception:
        # Left to the interpreter, this would print every message in the chain.
        logger.exception("Server stopped")
        raise SystemExit(1) from None


if __name__ == "__main__":
    try:
        main()
    except Exception:
        logger.exception("Fatal error")
        sys.exit(1)
