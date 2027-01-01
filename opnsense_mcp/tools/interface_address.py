"""Set an interface's address over SSH, because the API cannot.

This is the only place the project writes configuration outside the API, so the
reasoning matters as much as the code.

`NetworkInterface.xml` on the 26.7 series defines six fields — descr,
identifier, icon, optgroup, if, lock — and `AssignmentController` exposes
whatever the model defines. An address posted to `set_item` returns
`{"result": "saved"}` and is discarded. Confirmed against the OPNsense source
and against a live firewall.

That is a different case from `ssh_fw_rule`, which this project removed. There
the API worked and three separate bugs made it look broken; a fallback was the
wrong answer to a diagnosis problem. Here the API genuinely cannot do the
thing. A fallback is for what the API cannot do, not for what it appears to do
badly.

The addressing fields exist in OPNsense master, so this tool has a known
expiry. It checks the live model and refuses when they appear, rather than
quietly remaining the path of least resistance on firmware that has outgrown
it.

Safety, given this runs PHP as root:

* the interface identifier must appear in the API's own assignment list;
* the address is parsed by `ipaddress`, never pattern-matched, so an injection
  attempt fails to parse rather than being escaped;
* the prefix is an int bounded by the parsed address's family;
* none of those values are interpolated into the PHP. The script is a fixed
  constant and the values arrive as environment variables, named explicitly:
  ``sudo -E`` would pass the whole SSH environment into a root interpreter, and
  PHP honours ``PHPRC``, which selects a php.ini, which can set
  ``auto_prepend_file``;
* success needs two things: the script's own line that the configuration was
  saved, and the address read back off the interface. The exit code is no
  evidence, because `interface_configure()` throws after applying the address.
  The address alone is none either: it may have been there before.
"""

from __future__ import annotations

import base64
import ipaddress
import logging
import shlex
from typing import Any

from opnsense_mcp.utils.ssh_client import OPNsenseSSHClient, has_control_characters

logger = logging.getLogger(__name__)

ASSIGNMENT_SEARCH = "/api/interfaces/assignment/search_item"
ASSIGNMENT_BLANK = "/api/interfaces/assignment/get_item/"

# If the model grows any of these, the API can do this and the tool should not.
API_ADDRESS_FIELDS = ("ipaddr", "ipaddrv6", "type4", "type6")

# The remote path comes from mktemp rather than being fixed. A predictable
# name in a world-writable directory is something another local user can
# pre-create or symlink, and the file briefly holds the configuration change.
REMOTE_TEMPLATE = "opnsense-mcp-setaddr.XXXXXXXX"

# Applying an address reconfigures the interface and can restart services on it.
WRITE_TIMEOUT = 60

# Lines of their own in the script's output. Without SAVING nothing was written.
SAVING = "mcp-saving"
NOT_SAVED = "mcp-not-saved"
SAVED = "mcp-saved"

# A fixed constant. Values arrive through the environment, so nothing the
# caller supplies is ever part of the program text.
PHP_SCRIPT = """<?php
require_once("config.inc");
require_once("util.inc");      // write_config() needs shell_safe() from here
require_once("interfaces.inc");
global $config;
$if = getenv("MCP_IF");
if (!isset($config["interfaces"][$if])) {
    fwrite(STDERR, "interface $if is not assigned\\n");
    exit(1);
}
$config["interfaces"][$if]["enable"] = "1";
$config["interfaces"][$if][getenv("MCP_FIELD")] = getenv("MCP_ADDR");
$config["interfaces"][$if][getenv("MCP_BITS_FIELD")] = getenv("MCP_BITS");
echo "\\nmcp-saving\\n";
$saved = write_config(getenv("MCP_REASON"));
// It answers -1 or false, without an exception, when it could not save.
if ($saved === -1 || $saved === false) {
    echo "\\nmcp-not-saved\\n";
    exit(1);
}
echo "\\nmcp-saved\\n";
interface_configure(false, $if);
echo "done\\n";
"""


def _has_exact_address(
    observed: str, address: ipaddress.IPv4Address | ipaddress.IPv6Address, bits: int
) -> bool:
    """Is exactly this address, with exactly this prefix, on the interface?

    A substring test reports success for 198.51.100.1 when the interface carries
    198.51.100.10, which turned a failed root write into a success. Tokens are
    compared as parsed networks so neither the address nor the prefix can be
    satisfied by a coincidence of digits.
    """
    want = ipaddress.ip_interface(f"{address}/{bits}")
    for raw in observed.replace(",", " ").split():
        # ifconfig always prints a scope on a link-local (fe80::1%lo0/64), which
        # does not parse and would fail a write that succeeded. The scope
        # identifies the interface, not the address, so drop it before compare.
        token = (
            raw.split("%", 1)[0] + ("/" + raw.split("/", 1)[1] if "/" in raw else "")
            if "%" in raw
            else raw
        )
        # The token must carry a prefix of its own. A bare "172.16.99.2" parses
        # as /32, which would satisfy a /32 request from output that never
        # stated a prefix — so an ifconfig without CIDR formatting would look
        # like confirmation instead of failing safe.
        if "/" not in token:
            continue
        try:
            if ipaddress.ip_interface(token) == want:
                return True
        except ValueError:
            continue
    return False


class SetInterfaceAddressTool:
    """Give an assigned interface a static address."""

    name = "set_interface_address"
    description = (
        "Set a static IPv4 or IPv6 address on an assigned interface, enabling "
        "the interface if it is disabled. Uses SSH, because the 26.7 API model "
        "has no address field and discards one silently"
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "interface": {
                "type": "string",
                "description": "Interface identifier, e.g. opt12, from the assignment list",
            },
            "address": {"type": "string", "description": "IPv4 or IPv6 address"},
            "subnet_bits": {
                "type": "number",
                "description": (
                    "Prefix length; 32 or 128 for a loopback. 0 is refused: it "
                    "would claim the whole address space on the interface"
                ),
            },
            "reason": {
                "type": "string",
                "description": "Recorded in the configuration history",
                "optional": True,
            },
        },
        "required": ["interface", "address", "subnet_bits"],
    }

    def __init__(self, client: Any) -> None:
        """Store the API client and prepare an SSH client."""
        self.client = client
        self._ssh = OPNsenseSSHClient(client)

    def _run(self, command: str) -> dict[str, Any]:
        return self._ssh.execute_command(command, WRITE_TIMEOUT)

    async def _api_can_do_this(self) -> bool:
        """Has the model gained address fields since 26.7?"""
        blank = await self.client._make_request("GET", ASSIGNMENT_BLANK)
        node = blank.get("interface", {}) if isinstance(blank, dict) else {}
        return any(field in node for field in API_ADDRESS_FIELDS)

    async def _assigned_identifiers(self) -> set[str]:
        rows = await self.client._make_request(
            "POST", ASSIGNMENT_SEARCH, json={"current": 1, "rowCount": 500}
        )
        return {
            r.get("uuid", "")
            for r in (rows.get("rows", []) if isinstance(rows, dict) else [])
        }

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Validate everything, write it, then confirm by reading it back."""
        params = params or {}
        if not self.client:
            return {"status": "error", "error": "No client available"}

        interface = (params.get("interface") or "").strip()
        raw_address = (params.get("address") or "").strip()
        reason = params.get("reason")
        if reason is None:
            reason = ""
        if not isinstance(reason, str) or has_control_characters(reason):
            return {
                "status": "error",
                "error": "reason must be text without a line break, tab or other "
                "control character",
            }
        raw_bits = params.get("subnet_bits")
        try:
            bits = int(raw_bits)
            whole = not isinstance(raw_bits, bool) and (
                not isinstance(raw_bits, float) or raw_bits == bits
            )
        except (TypeError, ValueError, OverflowError):
            whole = False
        if not whole:
            return {"status": "error", "error": "subnet_bits must be a whole number"}

        try:
            if await self._api_can_do_this():
                return {
                    "status": "error",
                    "error": (
                        "the assignment API now exposes address fields, so this "
                        "firmware can set an address without SSH. Use the API "
                        "path and retire this tool."
                    ),
                }

            assigned = await self._assigned_identifiers()
            if interface not in assigned:
                return {
                    "status": "error",
                    "error": (
                        f"{interface!r} is not an assigned interface. Known: "
                        f"{', '.join(sorted(assigned)) or 'none'}."
                    ),
                }

            # Parsed, not matched. Anything shell-shaped fails here — with one
            # exception that the first version of this docstring got wrong:
            # ipaddress accepts an arbitrary IPv6 scope id after "%", so
            # fe80::1%$(reboot) parses cleanly and str() reproduces it. The
            # value would persist in config.xml and be reapplied on every boot.
            try:
                address = ipaddress.ip_address(raw_address)
            except ValueError:
                return {
                    "status": "error",
                    "error": f"{raw_address!r} is not an IP address",
                }
            if getattr(address, "scope_id", None):
                return {
                    "status": "error",
                    "error": (
                        f"{raw_address!r} carries an IPv6 scope id, which is not "
                        f"validated by address parsing and has no place in a "
                        f"static interface address"
                    ),
                }

            limit = 32 if address.version == 4 else 128
            # A /0 is syntactically fine and operationally never what was meant:
            # it claims the entire address space on the interface.
            if not 1 <= bits <= limit:
                return {
                    "status": "error",
                    "error": (
                        f"subnet_bits must be between 1 and {limit} for "
                        f"IPv{address.version}"
                    ),
                }
        except Exception as exc:  # noqa: BLE001
            logger.exception("Failed to validate the address change")
            return {"status": "error", "error": str(exc)}

        field = "ipaddr" if address.version == 4 else "ipaddrv6"
        bits_field = "subnet" if address.version == 4 else "subnetv6"
        reason = reason or f"mcp: set {interface} to {address}/{bits}"

        target = {"interface": interface, "address": f"{address}/{bits}"}
        run: dict[str, Any] | None = None
        blob = base64.b64encode(PHP_SCRIPT.encode()).decode()
        remote = ""
        try:
            made = self._run(
                f"f=$(mktemp -t {REMOTE_TEMPLATE}) && "
                f'echo {blob} | b64decode -r > "$f" && echo "$f"'
            )
            remote = str(made.get("stdout", "")).strip().splitlines()[-1:] or [""]
            remote = remote[0].strip()
            if not remote.startswith("/"):
                return {
                    "status": "error",
                    "error": f"could not stage the script remotely: {made}",
                }

            env = " ".join(
                f"{k}={shlex.quote(str(v))}"
                for k, v in (
                    ("MCP_IF", interface),
                    ("MCP_ADDR", str(address)),
                    ("MCP_BITS", bits),
                    ("MCP_FIELD", field),
                    ("MCP_BITS_FIELD", bits_field),
                    ("MCP_REASON", reason),
                )
            )
            run = self._run(f"sudo /usr/bin/env {env} php {shlex.quote(remote)} 2>&1")

            lines = str(run.get("stdout", "")).splitlines()
            output = (
                f"{str(run.get('stdout', ''))[:150]}{str(run.get('stderr', ''))[:150]}"
            )
            # -1 means that no exit status arrived: the deadline passed or the
            # connection was lost. The script may still be running.
            ended = run.get("exit_code") != -1
            if ended and (SAVING not in lines or NOT_SAVED in lines):
                return {
                    "status": "error",
                    **target,
                    "error": f"the configuration was not changed. Output: {output}",
                }
            if SAVED not in lines:
                return {
                    "status": "unknown",
                    **target,
                    "error": (
                        f"no confirmation that the configuration was saved. The "
                        f"change may have landed or may still be running; check "
                        f"before retrying. Output: {output}"
                    ),
                }

            # interface_configure() throws after applying the address, so the
            # exit code is not evidence either way. Read the interface instead.
            device = await self._device_for(interface)
            # -f ...:cidr prints "inet 198.51.100.1/32" rather than a netmask in
            # hex, so the prefix can be compared rather than ignored.
            check = self._run(
                f"ifconfig -f inet:cidr,inet6:cidr {shlex.quote(device)} 2>&1"
            )
            if not check.get("success", True):
                return {
                    "status": "unknown",
                    **target,
                    "error": (
                        f"the configuration was saved but the address could not "
                        f"be read back: {str(check.get('stderr', ''))[:200]}. "
                        f"Check the interface before retrying."
                    ),
                }
            observed = str(check.get("stdout", "")) + str(check.get("stderr", ""))
            verified = _has_exact_address(observed, address, bits)
        except Exception as exc:  # noqa: BLE001
            logger.exception("Failed to set the interface address")
            if run is None:
                return {"status": "error", "error": str(exc)}
            return {
                "status": "unknown",
                **target,
                "error": f"the write was sent but could not be checked: {exc}",
            }
        finally:
            if remote:
                self._run(f"rm -f {shlex.quote(remote)}")

        if not verified:
            return {
                # Without an exit status the script may still be applying it.
                "status": "error" if ended else "unknown",
                **target,
                "error": (
                    f"the configuration was saved, but {address}/{bits} is not on "
                    f"{interface}; the prefix is checked as well as the address. "
                    f"Observed: {observed.strip()[:200]!r}. Script output: {output}"
                ),
            }
        return {
            "status": "success",
            **target,
            "verified": True,
            "note": (
                "Saved to the configuration, as the script reported, and the "
                "address was read back off the interface."
            ),
        }

    async def _device_for(self, identifier: str) -> str:
        """Map opt12 to lo1, so the read-back looks at the right device."""
        rows = await self.client._make_request(
            "POST", ASSIGNMENT_SEARCH, json={"current": 1, "rowCount": 500}
        )
        for row in rows.get("rows", []) if isinstance(rows, dict) else []:
            if row.get("uuid") == identifier:
                return str(row.get("if") or identifier)
        return identifier
