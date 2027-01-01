#!/usr/bin/env python3
"""OPNsense API client for managing firewall operations and diagnostics."""

import asyncio
import base64
import ipaddress
import json
import logging
import os
import re
import socket
import threading
import urllib.parse
from collections.abc import Awaitable, Callable
from typing import Any

import requests

from opnsense_mcp.utils.dhcp_provider import (
    DHCPProvider,
    detect_dhcp_backend,
    require_dnsmasq_provider,
    require_host_provider,
    require_subnet_dns_provider,
)
from opnsense_mcp.utils.dhcp_subnet_dns import Family, merge_slot_update
from opnsense_mcp.utils.mvc_merge import merge_for_set
from opnsense_mcp.utils.safe_log import shown_endpoint, shown_id
from opnsense_mcp.utils.tls import (
    ca_bundle_problem,
    explain_verification_error,
    verification_error,
)

logger = logging.getLogger(__name__)

# Bootgrid search pagination. The page size is a transport detail; callers get
# every row. The page cap only bounds a server that keeps returning full pages
# without ever reaching its own reported total.
SEARCH_PAGE_SIZE = 500
SEARCH_MAX_PAGES = 100


def _api_error_detail(payload: Any) -> str:
    """The most specific thing a failed OPNsense response body can tell us.

    Order: an explicit `message`, then `validations` field by field, then the
    body itself. The body fallback matters: `del_item` returning 500 was once
    declared undoable because the caller only saw "Unknown API error", while
    the body said "Interface locked, unset lock first before removal".
    Discarding the body is what turns a three-command fix into a wrong answer.
    """
    if not isinstance(payload, dict):
        return str(payload) if payload else "Unknown API error"

    message = payload.get("message")
    if message:
        return str(message)

    validations = payload.get("validations")
    if validations:
        try:
            return json.dumps(validations, sort_keys=True)
        except (TypeError, ValueError):
            return str(validations)

    # Nothing named; hand back what the firewall actually said, minus the
    # `result: failed` marker that carries no information of its own.
    rest = {k: v for k, v in payload.items() if k != "result"}
    if rest:
        try:
            return json.dumps(rest, sort_keys=True)
        except (TypeError, ValueError):
            return str(rest)
    return "Unknown API error"


_MAC_RE = re.compile(r"^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$", re.IGNORECASE)


def _matching_neighbours(
    table: list[dict[str, Any]], query: str
) -> list[dict[str, Any]]:
    """Rows of an ARP/NDP table a free-text query matches.

    Only reached on firmware whose bootgrid search endpoint is missing, so it
    has to approximate what the firewall would have matched. `intf` and
    `intf_description` are included for that reason: the endpoint searches every
    rendered column, so leaving them out would make the fallback answer a
    query like an interface description with nothing while the primary path
    answers it with rows.

    An address or MAC is compared whole. A substring match on `172.20.5.1` also
    matches `172.20.5.10`, which is the same off-by-one-address mistake a
    read-back once made here.
    """
    query_lc = query.lower()
    try:
        ipaddress.ip_address(query_lc)
        is_ip_query = True
    except ValueError:
        is_ip_query = False
    is_mac_query = bool(_MAC_RE.match(query_lc))
    mac_query = query_lc.replace("-", ":")

    def matches(entry: dict[str, Any]) -> bool:
        ip = str(entry.get("ip", "")).lower()
        mac = str(entry.get("mac", "")).lower().replace("-", ":")
        if is_ip_query:
            if ip == query_lc:
                return True
        elif query_lc in ip:
            return True
        if is_mac_query:
            if mac == mac_query:
                return True
        elif query_lc in mac:
            return True
        return any(
            query_lc in str(entry.get(field, "")).lower()
            for field in ("hostname", "intf", "intf_description")
        )

    return [entry for entry in table if matches(entry)]


def _record_type_for_server(server: str) -> str:
    """Return Unbound host-override record type (A or AAAA) for an IP address."""
    addr = ipaddress.ip_address(server.strip())
    return "AAAA" if addr.version == 6 else "A"


def _reverse_name_matches_query(reverse_name: str, query: str) -> bool:
    """Return True when PTR reverse name confirms a hostname query."""
    q = query.lower().strip(".")
    n = reverse_name.lower().strip(".")
    if not q or not n:
        return False
    return n == q or n.startswith(f"{q}.") or n.split(".", 1)[0] == q


ENDPOINTS = {
    "system": {
        "status": "/core/system/status",
        "health": "/api/diagnostics/system/health",
        "information": "/api/diagnostics/system/system_information",
    },
    "interface": {
        "get_interfaces": "/api/diagnostics/interface/get_interface_names",
        "get_configuration": "/api/diagnostics/interface/get_interface_config",
        "get_statistics": "/api/diagnostics/interface/get_interface_statistics",
    },
    "firewall": {
        "get_rules": "/api/firewall/filter/getRule",
        "search_rules": "/api/firewall/filter/searchRule",
        "add_rule": "/api/firewall/filter/addRule",
        "del_rule": "/api/firewall/filter/delRule",
        "set_rule": "/api/firewall/filter/setRule",
        "toggle_rule": "/api/firewall/filter/toggleRule",
    },
    "diagnostics": {
        "arp": "/api/diagnostics/interface/get_arp",
        "ndp": "/api/diagnostics/interface/get_ndp",
        "pf_states": "/api/diagnostics/firewall/pf_states",
        "query_states": "/api/diagnostics/firewall/query_states",
        "pf_stats": "/api/diagnostics/firewall/pf_statistics",
    },
    "unbound": {
        "search": "/api/unbound/settings/searchHostOverride",
        "add": "/api/unbound/settings/addHostOverride",
        "set": "/api/unbound/settings/setHostOverride",
        "delete": "/api/unbound/settings/delHostOverride",
        "reconfigure": "/api/unbound/service/reconfigure",
        "restart": "/api/unbound/service/restart",
    },
    "alias": {
        "search": "/api/firewall/alias/searchItem",
    },
    "routes": {
        "gateway_status": "/api/routes/gateway/status",
    },
}


_SET_SCALAR_FIELDS = (
    "description",
    "interface",
    "direction",
    "ipprotocol",
    "protocol",
    "gateway",
    "action",
    "enabled",
    "sequence",
    "log",
    "quick",
    "source_not",
    "destination_not",
    "interfacenot",
)


def _firewall_rule_overrides_for_set(rule_data: dict[str, Any]) -> dict[str, Any]:
    """Map agent-facing rule fields onto flat ``setRule`` keys.

    Only keys the caller actually supplied are returned. Everything else is
    left to :func:`merge_for_set`, which preserves the fetched value.
    """
    overrides: dict[str, Any] = {}
    for key in _SET_SCALAR_FIELDS:
        if key in rule_data and rule_data[key] is not None:
            overrides[key] = rule_data[key]

    for side, prefix in (("source", "source"), ("destination", "destination")):
        block = rule_data.get(side)
        if isinstance(block, dict):
            if block.get("net") is not None:
                overrides[f"{prefix}_net"] = block["net"]
            if block.get("port") is not None:
                overrides[f"{prefix}_port"] = block["port"]
        for suffix in ("net", "port"):
            flat_key = f"{prefix}_{suffix}"
            if rule_data.get(flat_key) is not None:
                overrides[flat_key] = rule_data[flat_key]

    return overrides


# Request call classes.
#
# Every request used to share one 5s timeout, which is fine for reads and wrong
# for everything else: `reconfigure` and `apply` routinely run longer, so the
# client reported failure while the firewall carried on applying, and a retry
# duplicated the object. Callers name the class; the timeout follows from it.
CALL_CLASS_TIMEOUTS: dict[str, int] = {
    "read": 5,
    "write": 30,
    "apply": 120,
    "download": 60,
}
DEFAULT_CALL_CLASS = "read"
# Classes routed onto the second session so a long call cannot block reads.
LONG_CALL_CLASSES = frozenset({"write", "apply", "download"})


def _firewall_rule_inner_for_add_api(rule_data: dict[str, Any]) -> dict[str, Any]:
    """
    Build the JSON object posted under the ``rule`` key for ``/api/firewall/filter/addRule``.

    OPNsense ``addRuleAction`` uses ``addBase('rule', ...)``, which only reads POST data from
    the ``rule`` field. Nested ``source`` / ``destination`` dicts from our tools are flattened
    to ``source_net``, ``source_port``, ``destination_net``, ``destination_port``.
    """
    inner: dict[str, Any] = {}
    desc = (rule_data.get("description") or "").strip()
    if desc:
        inner["description"] = desc
    iface = rule_data.get("interface")
    if iface not in (None, ""):
        inner["interface"] = str(iface)
    for key in ("direction", "ipprotocol", "protocol"):
        val = rule_data.get(key)
        if val not in (None, ""):
            inner[key] = val
    gw = rule_data.get("gateway")
    if gw not in (None, ""):
        inner["gateway"] = str(gw)
    act = rule_data.get("action")
    if act not in (None, ""):
        inner["action"] = str(act)
    if "enabled" in rule_data:
        en = rule_data["enabled"]
        inner["enabled"] = "1" if en is True else "0" if en is False else str(en)
    src = rule_data.get("source")
    if not isinstance(src, dict):
        src = {}
    dst = rule_data.get("destination")
    if not isinstance(dst, dict):
        dst = {}
    inner["source_net"] = str(src.get("net") or "any")
    inner["destination_net"] = str(dst.get("net") or "any")
    sport, dport = src.get("port"), dst.get("port")
    if sport not in (None, "", "any"):
        inner["source_port"] = str(sport)
    if dport not in (None, "", "any"):
        inner["destination_port"] = str(dport)
    if "log" in rule_data:
        inner["log"] = "1" if rule_data["log"] is True else "0"
    seq = rule_data.get("sequence", 0)
    if isinstance(seq, int) and seq > 0:
        inner["sequence"] = seq
    elif isinstance(seq, str) and seq.isdigit() and int(seq) > 0:
        inner["sequence"] = int(seq)
    return inner


class APIError(Exception):
    """Base exception for OPNsense API errors."""


class FirewallLogsFetchError(APIError):
    """Raised when firewall logs cannot be retrieved."""


class ConnectionError(APIError):
    """Raised when connection to OPNsense fails."""


class TLSVerificationError(ConnectionError):
    """Raised when the firewall's certificate, or the CA file for it, is no good."""


class AuthenticationError(APIError):
    """Raised when authentication fails."""


class RequestError(APIError):
    """Raised when request fails."""


class ResponseError(APIError):
    """Raised when response parsing fails."""


# Every tool builds its endpoint by interpolating an identifier the model
# supplied. `requests` normalises dot segments before sending, so "../" in one
# of those is not a server-side traversal to be defended by the server — the
# request simply arrives somewhere else. Guarding here rather than at ~45 call
# sites is the difference between a rule and a habit: a tool written later
# cannot forget to call a validator it never saw.
#
# The first version enumerated encodings and a review defeated it in one
# character: requests un-quotes %2e to "." while preparing the URL, so ".%2e/"
# reached the wire as "../". Enumeration is the wrong shape for this. The guard
# now decodes first — repeatedly, to catch double-encoding — and then judges the
# decoded path, so a segment is either a dot segment or it is not, regardless of
# how it was spelled.
_ALWAYS_UNSAFE = ("?", "#", "\\")


def _reject_unsafe_endpoint(endpoint: str) -> None:
    """Refuse an endpoint that could resolve somewhere other than it reads."""
    decoded = endpoint
    for _ in range(5):  # unwrap multiply-encoded forms; 5 is far past any real depth
        nxt = urllib.parse.unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt

    reason = None
    if decoded.startswith("//"):
        reason = "a protocol-relative path points at another host"
    elif any(token in decoded for token in _ALWAYS_UNSAFE):
        reason = "a query string, fragment, or backslash does not belong in an API path"
    elif any(ord(c) < 0x20 for c in decoded):
        reason = "a control character does not belong in an API path"
    else:
        # A dot segment anywhere, after decoding, means the path resolves
        # somewhere other than it reads.
        segments = decoded.replace("\\", "/").split("/")
        if any(seg in ("..", ".") for seg in segments):
            reason = "a relative path segment would resolve elsewhere"

    if reason:
        raise RequestError(
            f"refusing to request {endpoint!r}: {reason}. Identifiers are "
            f"interpolated into API paths, so this is rejected before the "
            f"request is built."
        )


def _http_error_detail(error: requests.exceptions.HTTPError) -> str:
    """Build a message from the response body, not just the status line.

    OPNsense answers a rejected write with a specific reason, for example
    "Interface locked, unset lock first before removal", or a per-field
    validations map. Reporting only "500 Server Error" hides the one part of
    the response that says what to do, which is how a three-command fix became
    a dead end and left an orphaned interface behind.
    """
    response = getattr(error, "response", None)
    status = getattr(response, "status_code", "")
    prefix = f"HTTP {status}" if status else "HTTP error"

    if response is None:
        return f"{prefix}: {error}"

    try:
        body = response.json()
    except (ValueError, AttributeError):
        text = (getattr(response, "text", "") or "").strip()
        return f"{prefix}: {text[:400]}" if text else f"{prefix}: {error}"

    if isinstance(body, dict):
        for key in ("errorMessage", "message", "error"):
            if body.get(key):
                return f"{prefix}: {body[key]}"
        if body.get("validations"):
            try:
                detail = json.dumps(body["validations"], sort_keys=True)
            except (TypeError, ValueError):
                detail = str(body["validations"])
            return f"{prefix}: {detail}"
    return f"{prefix}: {str(body)[:400]}"


def _redirect_target(response: requests.Response) -> str:
    """The scheme and host a redirect points at, without path or user info."""
    target = urllib.parse.urlsplit(response.headers.get("Location", ""))
    if not target.hostname:
        return "another path"
    return f"{target.scheme or 'https'}://{target.hostname}"


class OPNsenseClient:
    """OPNsense API client for firewall management and diagnostics."""

    def __init__(self, config: dict[str, Any]) -> None:
        """
        Initialize the OPNsense API client.

        Args:
            config: Configuration dictionary containing API credentials and host info.

        """
        # Use env vars if not provided in config
        self.config = config.copy()
        self.config["api_key"] = self.config.get("api_key") or os.getenv(
            "OPNSENSE_API_KEY",
        )
        self.config["api_secret"] = self.config.get("api_secret") or os.getenv(
            "OPNSENSE_API_SECRET",
        )
        self.ca_bundle = (
            self.config.get("ca_bundle") or os.getenv("OPNSENSE_CA_BUNDLE", "").strip()
        ) or None
        if self.ca_bundle and (problem := ca_bundle_problem(self.ca_bundle)):
            raise TLSVerificationError(problem)
        self.base_url = f"https://{self.config['firewall_host']}"
        self.api_base_url = f"{self.base_url}/api"

        # Set up basic auth headers
        self.headers = {"Authorization": f"Basic {self._get_basic_auth()}"}

        # Persistent session — reuses TCP/TLS connections across calls
        self.session = requests.Session()
        self.session.headers.update(self.headers)
        self._session_lock = threading.Lock()

        # Writes, applies and downloads run on their own session and lock, so a
        # 120s apply does not serialise every read sharing this client.
        self.long_session = requests.Session()
        self.long_session.headers.update(self.headers)
        self._long_session_lock = threading.Lock()

        # DHCP provider is detected lazily on first DHCP operation.
        self._dhcp_provider: DHCPProvider | None = None
        self._dhcp_provider_lock = asyncio.Lock()

        # Store candidates; actual probe deferred to first get_firewall_logs call
        self._firewall_log_endpoint_candidates: list[str | None] = [
            os.getenv("OPNSENSE_FIREWALL_LOG_ENDPOINT"),
            "/api/diagnostics/firewall/log",
            "/api/firewall/log",
            "/api/diagnostics/firewall/pf_log",
        ]
        self.firewall_log_endpoint: str | None = None
        self._firewall_log_endpoint_detected: bool = False
        self._firewall_log_endpoint_lock = asyncio.Lock()

        logger.info("Successfully initialized OPNsense clients")

    async def _ensure_firewall_log_endpoint(self) -> None:
        """Detect and cache the working firewall log endpoint on first use."""
        if self._firewall_log_endpoint_detected:
            return
        async with self._firewall_log_endpoint_lock:
            # Double-check inside the lock (another coroutine may have completed detection)
            if self._firewall_log_endpoint_detected:
                return
            loop = asyncio.get_running_loop()
            self.firewall_log_endpoint = await loop.run_in_executor(
                None,
                lambda: self._detect_endpoint(
                    "Firewall logs", self._firewall_log_endpoint_candidates
                ),
            )
            self._firewall_log_endpoint_detected = True

    async def _ensure_dhcp_provider(self) -> None:
        """Detect and cache the DHCP backend provider on first use."""
        if self._dhcp_provider is not None:
            return
        async with self._dhcp_provider_lock:
            if self._dhcp_provider is not None:
                return
            self._dhcp_provider = await detect_dhcp_backend(self._make_request)

    def _get_basic_auth(self: "OPNsenseClient") -> str:
        """Create basic auth header from api key and secret."""
        auth_str = f"{self.config['api_key']}:{self.config['api_secret']}"
        return base64.b64encode(auth_str.encode()).decode()

    def _raise_unexpected_response_format(self: "OPNsenseClient") -> None:
        """Raise error for unexpected response format."""
        raise TypeError("Unexpected response format from firewall API")

    def _raise_invalid_create_response(self: "OPNsenseClient") -> None:
        """Raise error for invalid create response format."""
        raise ResponseError("Failed to create firewall rule, invalid response format")

    def _raise_create_rule_failed(self: "OPNsenseClient", error_msg: str) -> None:
        """Raise error for failed rule creation."""
        raise ResponseError(f"Failed to create firewall rule: {error_msg}")

    def _raise_update_rule_failed(self: "OPNsenseClient", error_msg: str) -> None:
        """Raise error for failed rule update."""
        raise ResponseError(f"Failed to update firewall rule: {error_msg}")

    def _raise_delete_rule_failed(self: "OPNsenseClient", error_msg: str) -> None:
        """Raise error for failed rule deletion."""
        raise ResponseError(f"Failed to delete firewall rule: {error_msg}")

    def _raise_toggle_rule_failed(self: "OPNsenseClient", error_msg: str) -> None:
        """Raise error for failed rule toggle."""
        raise ResponseError(f"Failed to toggle firewall rule: {error_msg}")

    def _raise_apply_changes_failed(self: "OPNsenseClient", error_msg: str) -> None:
        """Raise error for failed firewall changes apply."""
        raise ResponseError(f"Failed to apply firewall changes: {error_msg}")

    def _timeout_for(self: "OPNsenseClient", call_class: str) -> int:
        """Return the timeout for *call_class*, rejecting unknown names.

        A typo must not silently fall back to the read timeout and cut an apply
        short at 5s.
        """
        try:
            return CALL_CLASS_TIMEOUTS[call_class]
        except KeyError:
            known = ", ".join(sorted(CALL_CLASS_TIMEOUTS))
            raise ValueError(
                f"unknown call_class {call_class!r}; expected one of: {known}"
            ) from None

    def _session_for(self: "OPNsenseClient", call_class: str) -> requests.Session:
        """Return the session a call of *call_class* should use."""
        return self.long_session if call_class in LONG_CALL_CLASSES else self.session

    def _lock_for(self: "OPNsenseClient", call_class: str) -> threading.Lock:
        """Return the lock guarding the session for *call_class*."""
        return (
            self._long_session_lock
            if call_class in LONG_CALL_CLASSES
            else self._session_lock
        )

    def _send(
        self: "OPNsenseClient",
        session: requests.Session,
        method: str,
        url: str,
        **kwargs: Any,
    ) -> requests.Response:
        """Send one request, always verified and never redirected.

        ``verify`` is a path on each request because ``requests`` lets
        REQUESTS_CA_BUNDLE override both ``True`` and the value set on a
        session. Redirects are off because the body of a write, which may hold
        a key, would go along.
        """
        try:
            return session.request(
                method,
                url,
                verify=self.ca_bundle or requests.certs.where(),
                allow_redirects=False,
                **kwargs,
            )
        except requests.exceptions.SSLError as e:
            error = verification_error(e)
            if error is None:
                raise
            raise TLSVerificationError(
                explain_verification_error(
                    self.config["firewall_host"], error, self.ca_bundle
                )
            ) from e
        except requests.exceptions.RequestException:
            raise
        except OSError as e:
            # requests raises a bare OSError when a CA file is gone.
            problem = self.ca_bundle and ca_bundle_problem(self.ca_bundle)
            raise TLSVerificationError(
                problem or f"Cannot load the CA certificates: {e}"
            ) from e

    async def _make_request(
        self,
        method: str,
        endpoint: str,
        call_class: str = DEFAULT_CALL_CLASS,
        raw: bool = False,
        **kwargs: str | dict[str, str] | list[str] | int | bool | None,
    ) -> Any:
        """Make a non-blocking request to the OPNsense API.

        ``call_class`` selects the timeout and which session carries the call.
        An explicit ``timeout`` in *kwargs* still wins.

        ``raw`` returns the response body as bytes without parsing it. Needed
        for ``core/backup/download``, which serves XML; parsing every 200 as
        JSON is why that endpoint could not be fetched at all.
        """
        _reject_unsafe_endpoint(endpoint)

        if not endpoint.startswith("/api") and not endpoint.startswith("/core"):
            endpoint = f"/api{endpoint}"

        url = f"{self.base_url}{endpoint}"
        kwargs.setdefault("timeout", self._timeout_for(call_class))
        session = self._session_for(call_class)
        lock = self._lock_for(call_class)

        def _do_request() -> dict[str, Any]:
            try:
                with lock:
                    response = self._send(session, method, url, **kwargs)

                if response.status_code == 200 and raw:
                    return response.content

                if response.status_code == 200:
                    try:
                        json_data = response.json()
                    except ValueError as e:
                        raise ResponseError(f"Invalid JSON response: {e!s}") from e
                    if (
                        isinstance(json_data, dict)
                        and json_data.get("result") == "failed"
                    ):
                        raise RequestError(f"API error: {_api_error_detail(json_data)}")
                    return json_data

                if 300 <= response.status_code < 400:
                    raise RequestError(
                        f"HTTP {response.status_code}: the firewall redirects to "
                        f"{_redirect_target(response)}. Redirects are not followed, "
                        "so that the API key stays here. Check OPNSENSE_FIREWALL_HOST."
                    )

                response.raise_for_status()
                try:
                    return response.json()
                except ValueError as e:
                    raise ResponseError(f"Invalid JSON response: {e!s}") from e

            except requests.exceptions.ConnectionError as e:
                raise ConnectionError(f"Connection failed: {e!s}") from e
            except requests.exceptions.Timeout as e:
                raise RequestError(f"Request timed out: {e!s}") from e
            except requests.exceptions.HTTPError as e:
                raise RequestError(_http_error_detail(e)) from e
            except requests.exceptions.RequestException as e:
                raise RequestError(f"Request failed: {e!s}") from e

        logger.debug("Making %s request to %s", method, shown_endpoint(endpoint))
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, _do_request)

    async def get_arp_table(self) -> list[dict[str, Any]]:
        """Get ARP table from OPNsense."""
        response = await self._make_request("GET", "/api/diagnostics/interface/get_arp")
        return response if isinstance(response, list) else []

    # Keep this alias — used by search_arp_table
    _get_arp_table = get_arp_table

    async def get_ndp_table(self) -> list[dict[str, Any]]:
        """Get NDP table from OPNsense."""
        response = await self._make_request("GET", "/api/diagnostics/interface/get_ndp")
        return response if isinstance(response, list) else []

    # Keep this alias — used by search_ndp_table
    _get_ndp_table = get_ndp_table

    async def search_firewall_rules(
        self: "OPNsenseClient",
        *,
        row_count: int = 1000,
    ) -> dict[str, Any]:
        """POST firewall/filter/searchRule and return the whole response.

        Callers that report a rule count need the API's own `total`, not just
        the rows: a count taken from the rows cannot tell an empty ruleset from
        rows that were lost on the way (#113).
        """
        try:
            logger.debug("Fetching firewall rules...")
            data = await self._make_request(
                "POST",
                "/api/firewall/filter/searchRule",
                json={"current": 1, "rowCount": row_count},
            )

            if not isinstance(data, dict):
                self._raise_unexpected_response_format()
        except Exception as e:
            logger.exception("Failed to get firewall rules")
            raise RequestError(f"Firewall rules error: {e!s}") from e
        else:
            rows = data.get("rows")
            logger.debug(
                "Retrieved %d of %s firewall rules",
                len(rows) if isinstance(rows, list) else 0,
                data.get("total"),
            )
            return data

    async def get_firewall_rules(
        self: "OPNsenseClient",
        *,
        row_count: int = 1000,
    ) -> list[dict[str, Any]]:
        """Get firewall rules from OPNsense (Firewall Automation searchRule rows)."""
        data = await self.search_firewall_rules(row_count=row_count)
        return list(data.get("rows") or [])

    async def get_system_status(self: "OPNsenseClient") -> dict[str, Any]:
        """Get system version and info from OPNsense."""
        try:
            logger.debug(
                "Fetching system information from system_information endpoint..."
            )
            response = await self._make_request(
                "GET", "/api/diagnostics/system/system_information"
            )
            name = response.get("name", "")
            versions = response.get("versions", [])
            opnsense_version = ""
            kernel_version = ""
            for v in versions:
                if v.startswith("OPNsense"):
                    opnsense_version = v
                elif v.startswith("FreeBSD"):
                    kernel_version = v
        except Exception as e:
            logger.exception("Failed to get system status")
            return {
                "error": f"Failed to get system status: {e!s}",
                "status": "error",
            }
        else:
            return {
                "hostname": name,
                "versions": {
                    "opnsense": opnsense_version,
                    "kernel": kernel_version,
                },
                "status": "success",
            }

    async def get_interfaces(self: "OPNsenseClient") -> list[dict[str, Any]]:
        """Get all interfaces from OPNsense using diagnostics interface."""
        try:
            # Get both ARP and NDP tables in parallel to extract interface information
            interfaces = []
            arp_table, ndp_table = await asyncio.gather(
                self.get_arp_table(),
                self.get_ndp_table(),
            )

            # Build interface list from ARP and NDP data
            seen_interfaces = set()
            for entry in arp_table + ndp_table:
                if "intf" in entry and entry["intf"] not in seen_interfaces:
                    interfaces.append(
                        {
                            "name": entry["intf"],
                            # We know it's active if it has ARP/NDP entries
                            "status": "active",
                            "addresses": [],
                        },
                    )
                    seen_interfaces.add(entry["intf"])

        except Exception as e:
            raise RuntimeError(f"Failed to get interfaces: {e!s}") from e
        else:
            return interfaces

    async def get_interface(self: "OPNsenseClient", name: str) -> dict[str, Any] | None:
        """Get specific interface configuration."""
        interfaces = await self.get_interfaces()
        return next((iface for iface in interfaces if iface["name"] == name), None)

    async def get_firewall_interface_list(self: "OPNsenseClient") -> dict[str, Any]:
        """
        Get available interface names for firewall rules.

        Args:
        ----
        self: OPNsenseClient instance.

        """
        try:
            logger.debug("Fetching firewall interface list...")
            response = await self._make_request(
                "GET",
                "/api/firewall/filter/get_interface_list",
            )

            if not isinstance(response, dict):
                logger.error("Unexpected response format from interface list API")
                return {}

            logger.debug(f"Successfully retrieved interface list: {response}")
        except Exception as e:
            logger.exception("Failed to get firewall interface list")
            raise RequestError(f"Failed to get interface list: {e!s}") from e
        else:
            return response

    # New methods for firewall rule management
    async def add_firewall_rule(
        self: "OPNsenseClient", rule_data: dict[str, Any]
    ) -> dict[str, Any]:
        """Add a new firewall rule."""
        try:
            logger.debug("Creating firewall rule with %d fields", len(rule_data))
            payload = {"rule": _firewall_rule_inner_for_add_api(rule_data)}
            response = await self._make_request(
                "POST",
                ENDPOINTS["firewall"]["add_rule"],
                call_class="write",
                json=payload,
            )

            if not isinstance(response, dict):
                self._raise_invalid_create_response()

            # Check for successful creation
            if response.get("result") != "saved" or "uuid" not in response:
                error_msg = _api_error_detail(response)
                self._raise_create_rule_failed(error_msg)

            # Get the rule UUID
            rule_uuid = response.get("uuid")

        except APIError:
            raise
        except Exception as e:
            logger.exception("Failed to add firewall rule")
            raise RequestError(f"Failed to add firewall rule: {e!s}") from e
        else:
            logger.info("Successfully created firewall rule %s", shown_id(rule_uuid))
            return {"uuid": rule_uuid, "result": "success"}

    async def get_firewall_rule(self: "OPNsenseClient", uuid: str) -> dict[str, Any]:
        """Fetch the full MVC node for one firewall rule."""
        response = await self._make_request(
            "GET",
            f"{ENDPOINTS['firewall']['get_rules']}/{uuid}",
        )
        node = response.get("rule")
        if not isinstance(node, dict):
            raise ResponseError(f"getRule returned no rule node for {uuid}")
        return node

    async def update_firewall_rule(
        self: "OPNsenseClient", uuid: str, rule_data: dict[str, Any]
    ) -> dict[str, Any]:
        """Update an existing firewall rule, preserving unspecified fields.

        A ``setRule`` POST replaces the whole node, so this fetches the current
        rule and overlays only the caller's changes. Posting an add-shaped
        payload here would reset every field the caller did not restate.
        """
        try:
            logger.debug(
                "Updating firewall rule %s with %d fields",
                shown_id(uuid),
                len(rule_data),
            )
            node = await self.get_firewall_rule(uuid)
            merged = merge_for_set(node, _firewall_rule_overrides_for_set(rule_data))
            response = await self._make_request(
                "POST",
                f"{ENDPOINTS['firewall']['set_rule']}/{uuid}",
                call_class="write",
                json={"rule": merged},
            )

            if response.get("result") != "saved":
                error_msg = _api_error_detail(response)
                self._raise_update_rule_failed(error_msg)

        except APIError:
            raise
        except Exception as e:
            logger.exception("Failed to update firewall rule")
            raise RequestError(f"Failed to update firewall rule: {e!s}") from e
        else:
            logger.info("Successfully updated firewall rule %s", shown_id(uuid))
            return {"uuid": uuid, "result": "success"}

    async def delete_firewall_rule(self: "OPNsenseClient", uuid: str) -> dict[str, Any]:
        """Delete a firewall rule."""
        try:
            logger.debug("Deleting firewall rule %s", shown_id(uuid))
            response = await self._make_request(
                "POST",
                f"{ENDPOINTS['firewall']['del_rule']}/{uuid}",
                call_class="write",
            )

            if not isinstance(response, dict) or response.get("result") != "deleted":
                error_msg = _api_error_detail(response)
                self._raise_delete_rule_failed(f"Delete failed: {error_msg}")

        except APIError:
            raise
        except Exception as e:
            logger.exception("Failed to delete firewall rule")
            raise RequestError(f"Failed to delete firewall rule: {e!s}") from e
        else:
            logger.info("Successfully deleted firewall rule %s", shown_id(uuid))
            return {"result": "success"}

    async def toggle_firewall_rule(
        self: "OPNsenseClient", uuid: str, enabled: bool
    ) -> dict[str, Any]:
        """Enable or disable a firewall rule."""
        try:
            status = "1" if enabled else "0"
            logger.debug("Setting firewall rule %s enabled=%s", shown_id(uuid), status)
            response = await self._make_request(
                "POST",
                f"{ENDPOINTS['firewall']['toggle_rule']}/{uuid}/{status}",
                call_class="write",
            )

            # toggleRule answers with the resulting state rather than "ok":
            # {"result": "Disabled", "changed": true} is a success. Requiring
            # "ok" made every toggle report failure while having flipped the
            # rule, which is the same shape as the savepoint bug.
            if not isinstance(response, dict):
                self._raise_toggle_rule_failed(f"Toggle failed: {response!r}")
            outcome = str(response.get("result", "")).strip().lower()
            if (
                outcome not in ("ok", "enabled", "disabled")
                and "changed" not in response
            ):
                error_msg = response.get("message", f"unexpected result {outcome!r}")
                self._raise_toggle_rule_failed(f"Toggle failed: {error_msg}")

        except APIError:
            raise
        except Exception as e:
            logger.exception("Failed to toggle firewall rule")
            raise RequestError(f"Failed to toggle firewall rule: {e!s}") from e
        else:
            logger.info(
                "Set firewall rule %s enabled=%s",
                shown_id(uuid),
                status,
            )
            return {
                "uuid": uuid,
                "enabled": enabled,
                "result": "success",
            }

    async def apply_firewall_changes(self: "OPNsenseClient") -> dict[str, Any]:
        """Apply firewall changes without a half-finished savepoint protocol.

        Uses :func:`opnsense_mcp.utils.apply.run_apply` so a configd refusal at
        HTTP 200 is not treated as success. Still raises on failure: this method
        *is* the apply, and callers (``apply_fw_changes``, fw_rule writes) already
        treat an exception as "not applied". Returning ``applied: False`` without
        raising would make ``apply_fw_changes`` report success with ``applied:
        True``. Fw-rule tools that wrap this inside the write's ``try`` still
        mis-attribute an apply miss as a write failure — that is a tool-layer
        fix, not a client-contract change.
        """
        # Lazy: apply.py imports error types from this module.
        from opnsense_mcp.utils.apply import ApplyError, run_apply

        try:
            # No savepoint. OPNsense pairs savepoint/apply-with-revision with a
            # cancelRollback that confirms the result, and this client never
            # called it: a rollback protocol was started and never finished.
            # Half a protocol is wrong whichever way its semantics run, and the
            # endpoints are absent from the 26.7 series anyway, so the path
            # could not be exercised. A plain apply is what the firewall needs.
            logger.debug("Applying firewall changes")
            # ResponseError carries the API `message` from the body run_apply
            # attaches (existing tests and callers match on it).
            try:
                await run_apply(self, "/api/firewall/filter/apply")
            except ApplyError as exc:
                detail = (
                    _api_error_detail(exc.response)
                    if exc.response is not None
                    else "Unknown API error"
                )
                self._raise_apply_changes_failed(detail)
        except APIError:
            raise
        except Exception as e:
            logger.exception("Failed to apply firewall changes")
            raise RequestError(f"Failed to apply firewall changes: {e!s}") from e
        else:
            logger.info("Successfully applied firewall changes")
            return {"result": "success", "applied": True}

    async def _search_neighbour_table(
        self: "OPNsenseClient",
        endpoint: str,
        query: str,
        full_table: Callable[[], Awaitable[list[dict[str, Any]]]],
    ) -> list[dict]:
        """Filter a neighbour table on the firewall, not in a page of it.

        The endpoint is a bootgrid: it answers a POST carrying `searchPhrase`
        with `{total, rowCount, current, rows}`. Both halves of that mattered,
        because both were wrong here (#40):

        - the filter was sent as a GET `search` parameter, which the endpoint
          ignores. `search_ndp?search=<prefix>` returned all 278 neighbours.
        - the result was read from a `data` key the response does not carry, so
          it was always empty.

        Neither failed loudly. An empty read fell through to fetching the whole
        table and filtering it here, so every search silently did two full
        fetches and answered from a client-side scan. That scan then reached
        `resolve_host_info`, which answers "which host is this" by taking the
        first match, and a prefix query matching nine neighbours was reported
        as one.

        The local scan is kept for firmware without the endpoint, and only for
        that: it runs when the request fails or the reply is not a bootgrid,
        never when the firewall returned rows.
        """
        query = query.strip()
        if query == "*" or not query:
            return await full_table()

        try:
            # rowCount -1 asks for every match. Without it the grid pages, and
            # a paged answer to a filter is the defect this method exists to
            # remove rather than relocate.
            response = await self._make_request(
                "POST",
                endpoint,
                json={"current": 1, "rowCount": -1, "searchPhrase": query},
            )
        except Exception:
            logger.exception("Search failed at %s; filtering locally", endpoint)
            response = None

        if isinstance(response, dict) and isinstance(response.get("rows"), list):
            rows = response["rows"]
            total = response.get("total")
            if isinstance(total, int) and total > len(rows):
                # Cannot happen with rowCount -1, and is worth hearing about if
                # it ever does: it would mean answering a filter from a page.
                logger.warning(
                    "%s returned %d of %d matching rows", endpoint, len(rows), total
                )
            return list(rows)

        logger.debug("%s returned no grid; filtering the full table", endpoint)
        return _matching_neighbours(await full_table(), query)

    async def search_arp_table(self: "OPNsenseClient", query: str) -> list[dict]:
        """
        Search ARP table for IP, MAC, or hostname.

        Uses the OPNsense API. If query is '*', returns full table.
        """
        return await self._search_neighbour_table(
            "/api/diagnostics/interface/search_arp",
            query,
            self._get_arp_table,
        )

    async def search_ndp_table(self: "OPNsenseClient", query: str) -> list[dict]:
        """
        Search NDP table for IPv6, MAC, or hostname.

        Uses the OPNsense API. If query is '*', returns full table.
        """
        return await self._search_neighbour_table(
            "/api/diagnostics/interface/search_ndp",
            query,
            self._get_ndp_table,
        )

    def _detect_endpoint(
        self: "OPNsenseClient", name: str, endpoints: list[str | None]
    ) -> str | None:
        for ep in endpoints:
            if not ep:
                continue
            try:
                url = f"{self.base_url}{ep}"
                logger.debug(f"Probing {name} endpoint: {url}")
                with self._session_lock:
                    resp = self._send(self.session, "GET", url, timeout=5)
                if resp.status_code == 200:
                    logger.info(f"Using {name} endpoint: {ep}")
                    return ep
                if resp.status_code == 401:
                    logger.warning(
                        f"{name} endpoint {ep} unauthorized (check API key/secret)",
                    )
                elif resp.status_code == 404:
                    logger.debug(f"{name} endpoint {ep} not found (404)")
            except TLSVerificationError:
                raise
            except Exception as e:
                logger.warning("Error probing %s endpoint %s: %s", name, ep, e)
        logger.warning(
            f"No working endpoint found for {name}, will always return empty list.",
        )
        return None

    def close(self) -> None:
        """Close the underlying HTTP session."""
        with self._session_lock:
            self.session.close()

    def __enter__(self) -> "OPNsenseClient":
        """Enter context manager scope."""
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        """Exit context manager scope and close resources."""
        self.close()

    async def get_dhcpv4_leases(self: "OPNsenseClient") -> list[dict[str, Any]]:
        """Get DHCPv4 lease table from OPNsense."""
        await self._ensure_dhcp_provider()
        if self._dhcp_provider is None:
            raise RuntimeError("DHCP provider not initialized")
        return await self._dhcp_provider.get_v4_leases()

    async def get_dhcpv6_leases(self: "OPNsenseClient") -> list[dict[str, Any]]:
        """Get DHCPv6 lease table from OPNsense."""
        await self._ensure_dhcp_provider()
        if self._dhcp_provider is None:
            raise RuntimeError("DHCP provider not initialized")
        return await self._dhcp_provider.get_v6_leases()

    async def search_dhcpv4_leases(self, query: str) -> list[dict[str, Any]]:
        """Search DHCPv4 leases server-side by hostname, IP, or MAC."""
        await self._ensure_dhcp_provider()
        if self._dhcp_provider is None:
            raise RuntimeError("DHCP provider not initialized")
        return await self._dhcp_provider.search_v4_leases(query)

    async def search_dhcpv6_leases(self, query: str) -> list[dict[str, Any]]:
        """Search DHCPv6 leases server-side by hostname, IP, or MAC."""
        await self._ensure_dhcp_provider()
        if self._dhcp_provider is None:
            raise RuntimeError("DHCP provider not initialized")
        return await self._dhcp_provider.search_v6_leases(query)

    async def delete_dhcpv4_lease(self, ip: str) -> dict[str, Any]:
        """Delete a DHCPv4 lease by IP address."""
        await self._ensure_dhcp_provider()
        if self._dhcp_provider is None:
            raise RuntimeError("DHCP provider not initialized")
        return await self._dhcp_provider.delete_v4_lease(ip)

    async def delete_dhcpv6_lease(self, ip: str) -> dict[str, Any]:
        """Delete a DHCPv6 lease by IP address."""
        await self._ensure_dhcp_provider()
        if self._dhcp_provider is None:
            raise RuntimeError("DHCP provider not initialized")
        return await self._dhcp_provider.delete_v6_lease(ip)

    async def list_dhcp_subnet_dns(
        self,
        *,
        subnet: str | None = None,
        interface: str | None = None,
    ) -> dict[str, Any]:
        """List DHCP-provided DNS servers for a subnet scope."""
        await self._ensure_dhcp_provider()
        if self._dhcp_provider is None:
            raise RuntimeError("DHCP provider not initialized")
        provider = require_subnet_dns_provider(self._dhcp_provider)
        return await provider.list_subnet_dns(subnet=subnet, interface=interface)

    async def set_dhcp_subnet_dns(
        self,
        *,
        subnet: str | None = None,
        interface: str | None = None,
        family: str,
        dns_server: str | None = None,
        dns_servers: list[str] | None = None,
        slot: int | None = None,
    ) -> dict[str, Any]:
        """Update DHCP-provided DNS servers for one address family."""
        await self._ensure_dhcp_provider()
        if self._dhcp_provider is None:
            raise RuntimeError("DHCP provider not initialized")
        provider = require_subnet_dns_provider(self._dhcp_provider)
        normalized_family: Family
        if family.strip().lower() in {"ipv4", "v4", "inet"}:
            normalized_family = "ipv4"
        elif family.strip().lower() in {"ipv6", "v6", "inet6"}:
            normalized_family = "ipv6"
        else:
            msg = f"Invalid family {family!r}; expected ipv4 or ipv6"
            raise ValueError(msg)

        current = await provider.list_subnet_dns(subnet=subnet, interface=interface)
        current_servers = (
            current.get("ipv4", [])
            if normalized_family == "ipv4"
            else current.get("ipv6", [])
        )
        if not isinstance(current_servers, list):
            current_servers = []

        merged = merge_slot_update(
            [str(item) for item in current_servers],
            dns_server=dns_server,
            dns_servers=dns_servers,
            slot=slot,
            family=normalized_family,
        )
        return await provider.set_subnet_dns(
            subnet=subnet,
            interface=interface,
            family=normalized_family,
            servers=merged,
        )

    async def move_dhcp_host(
        self,
        *,
        identifier: str,
        ipv4: int | str | None = None,
        ipv6: int | str | None = None,
        new_hostname: str | None = None,
        client_id: str | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Move/rename a DHCP host reservation (dnsmasq only)."""
        await self._ensure_dhcp_provider()
        if self._dhcp_provider is None:
            raise RuntimeError("DHCP provider not initialized")
        provider = require_host_provider(self._dhcp_provider)
        return await provider.move_host(
            identifier=identifier,
            ipv4_target=ipv4,
            ipv6_target=ipv6,
            new_hostname=new_hostname,
            client_id=client_id,
            dry_run=dry_run,
        )

    async def list_dhcp_hosts(self, *, search: str = "") -> list[dict[str, Any]]:
        """Return dnsmasq host reservation rows (optional API searchPhrase)."""
        await self._ensure_dhcp_provider()
        if self._dhcp_provider is None:
            raise RuntimeError("DHCP provider not initialized")
        provider = require_host_provider(self._dhcp_provider)
        return await provider.list_hosts(search=search)

    async def delete_dhcp_host(
        self,
        *,
        identifier: str,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Delete a dnsmasq host reservation by hostname, MAC, or uuid."""
        await self._ensure_dhcp_provider()
        if self._dhcp_provider is None:
            raise RuntimeError("DHCP provider not initialized")
        provider = require_host_provider(self._dhcp_provider)
        return await provider.delete_host(identifier=identifier, dry_run=dry_run)

    async def add_dhcp_host(
        self,
        *,
        hostname: str,
        mac: str,
        ipv4: str | None = None,
        ipv6: int | str | None = None,
        client_id: str | None = None,
        descr: str = "",
        domain: str = "",
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Create a new dnsmasq host reservation."""
        await self._ensure_dhcp_provider()
        if self._dhcp_provider is None:
            raise RuntimeError("DHCP provider not initialized")
        provider = require_host_provider(self._dhcp_provider)
        return await provider.create_host(
            hostname=hostname,
            mac=mac,
            ipv4=ipv4,
            ipv6=ipv6,
            client_id=client_id,
            descr=descr,
            domain=domain,
            dry_run=dry_run,
        )

    async def toggle_dhcp_range(
        self,
        *,
        enabled: bool,
        subnet: str | None = None,
        interface: str | None = None,
        uuid: str | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Enable or disable a dnsmasq DHCP range (Services → DHCPv4 → Ranges)."""
        await self._ensure_dhcp_provider()
        if self._dhcp_provider is None:
            raise RuntimeError("DHCP provider not initialized")
        provider = require_dnsmasq_provider(self._dhcp_provider)
        return await provider.toggle_range(
            enabled=enabled,
            subnet=subnet,
            interface=interface,
            uuid=uuid,
            dry_run=dry_run,
        )

    async def get_firewall_logs(
        self: "OPNsenseClient", limit: int = 100
    ) -> list[dict[str, Any]]:
        """
        Get firewall logs from OPNsense using the pre-detected endpoint.

        Args:
        ----
            limit: Maximum number of log entries to return. Defaults to 100.

        Returns:
        -------
            List of log entries as dicts.

        """
        await self._ensure_firewall_log_endpoint()

        if not self.firewall_log_endpoint:
            msg = "No working firewall log endpoint available"
            logger.warning(msg)
            raise FirewallLogsFetchError(msg)

        try:
            params = {"limit": limit} if limit else {}
            response = await self._make_request(
                "GET", self.firewall_log_endpoint, params=params
            )
            if isinstance(response, list):
                return response[:limit] if limit else response
            if isinstance(response, dict):
                for key in ("logs", "data", "rows"):
                    if key in response and isinstance(response[key], list):
                        return response[key][:limit] if limit else response[key]
            msg = f"Unexpected firewall log response format: {type(response).__name__}"
            logger.warning(msg)
            raise FirewallLogsFetchError(msg)
        except FirewallLogsFetchError:
            raise
        except Exception as e:
            logger.warning("Error fetching firewall logs: %s", e)
            raise FirewallLogsFetchError(f"Error fetching firewall logs: {e}") from e

    async def get_pf_states(
        self: "OPNsenseClient", limit: int = 100, search_phrase: str = ""
    ) -> dict[str, Any]:
        """
        Get active PF state rows from OPNsense.

        OPNsense exposes row data via ``query_states``. The similarly named
        ``pf_states`` endpoint returns table metadata (current/limit) on recent
        firmware and is handled separately by ``get_pf_state_table_meta``.
        """
        row_count = max(1, min(int(limit), 5000))
        body: dict[str, Any] = {"current": 1, "rowCount": row_count}
        if search_phrase:
            # Narrowing happens on the firewall, so a filtered query is not
            # answered from the first `rowCount` rows of the whole table.
            # Verified on 26.7.3: 8,923 states unfiltered, 157 for one address,
            # 0 for a phrase that matches nothing -- the last case is what
            # rules out the parameter being accepted and ignored.
            body["searchPhrase"] = search_phrase
        response = await self._make_request(
            "POST",
            ENDPOINTS["diagnostics"]["query_states"],
            data=body,
        )
        return response if isinstance(response, dict) else {"rows": []}

    async def get_pf_state_table_meta(self: "OPNsenseClient") -> dict[str, Any]:
        """Get PF state table pressure metadata (`current` and `limit`)."""
        response = await self._make_request(
            "GET",
            ENDPOINTS["diagnostics"]["pf_states"],
        )
        return response if isinstance(response, dict) else {}

    async def get_pf_statistics(self: "OPNsenseClient") -> dict[str, Any] | list[Any]:
        """Get raw PF statistics from OPNsense when the endpoint returns data."""
        return await self._make_request(
            "GET",
            ENDPOINTS["diagnostics"]["pf_stats"],
        )

    async def search_firewall_logs(
        self: "OPNsenseClient", ip: str, row_count: int = 50
    ) -> list[dict]:
        """Search firewall logs for a specific IP address using the correct endpoint."""
        logs = await self.get_firewall_logs()
        # Filter logs for the IP address in src or dst
        filtered = [
            log for log in logs if ip in log.get("src", "") or ip in log.get("dst", "")
        ]
        return filtered[:row_count]

    async def resolve_host_info(self: "OPNsenseClient", query: str) -> dict:
        """Resolve all available info for a hostname, IP, or MAC query."""
        # Normalize input
        query_lc = query.lower() if query else ""
        is_ip_query = False
        try:
            ipaddress.ip_address(query_lc)
            is_ip_query = True
        except ValueError:
            is_ip_query = False
        result = {
            "input": query,
            "hostname": None,
            "ip": None,
            "mac": None,
            "dhcpv4": None,
            "dhcpv6": None,
            "arp": None,
            "ndp": None,
            "dns_forward_ips": [],
            "dns_reverse_names": [],
            "dns_verified": False,
        }
        failed: list[str] = []

        # Run lookups in parallel so hostname resolution can chain quickly.
        (
            arp_entries,
            ndp_entries,
            dhcpv4_leases,
            dhcpv6_leases,
            host_overrides,
            dns_forward_ips,
        ) = await asyncio.gather(
            self.search_arp_table(query_lc),
            self.search_ndp_table(query_lc),
            self._rows_or_empty("DHCPv4 leases", self.get_dhcpv4_leases(), failed),
            self._rows_or_empty("DHCPv6 leases", self.get_dhcpv6_leases(), failed),
            self._rows_or_empty(
                "DNS host overrides", self.search_host_overrides(query), failed
            ),
            self.resolve_dns_forward(query) if not is_ip_query else self._empty_list(),
        )
        result["dns_forward_ips"] = dns_forward_ips
        if failed:
            result["failed_lookups"] = sorted(failed)

        # Step 1: Populate from ARP/NDP results
        if arp_entries:
            arp = arp_entries[0]
            result["arp"] = arp
            result["ip"] = arp.get("ip")
            result["mac"] = arp.get("mac")
            result["hostname"] = arp.get("hostname")
        if ndp_entries and not result["ip"]:
            ndp = ndp_entries[0]
            result["ndp"] = ndp
            result["ip"] = ndp.get("ip")
            result["mac"] = ndp.get("mac")
            result["hostname"] = ndp.get("hostname")

        # Step 2: DHCPv4/v6 already fetched above

        # Helper to match any field
        def match_lease(lease: dict[str, Any]) -> bool:
            lease_ip = lease.get("ip") or lease.get("address", "")
            return (
                query_lc in str(lease.get("hostname", "")).lower()
                or query_lc in str(lease_ip).lower()
                or query_lc in str(lease.get("mac", "")).lower()
            )

        v4_matches = [lease for lease in dhcpv4_leases if match_lease(lease)]
        v6_matches = [lease for lease in dhcpv6_leases if match_lease(lease)]
        if v4_matches:
            lease = v4_matches[0]
            result["dhcpv4"] = lease
            if not result["ip"]:
                result["ip"] = lease.get("ip") or lease.get("address")
            if not result["mac"]:
                result["mac"] = lease.get("mac")
            if not result["hostname"]:
                result["hostname"] = lease.get("hostname")
        if v6_matches:
            lease = v6_matches[0]
            result["dhcpv6"] = lease
            if not result["ip"]:
                result["ip"] = lease.get("ip") or lease.get("address")
            if not result["mac"]:
                result["mac"] = lease.get("mac")
            if not result["hostname"]:
                result["hostname"] = lease.get("hostname")

        # Step 3: Use DNS host overrides as a hostname -> IP fallback.
        if host_overrides and not result["ip"]:
            override = host_overrides[0]
            result["ip"] = override.get("server")
            if not result["hostname"]:
                host = str(override.get("hostname", "")).strip()
                domain = str(override.get("domain", "")).strip()
                if host and domain:
                    result["hostname"] = f"{host}.{domain}"
                elif host:
                    result["hostname"] = host

        candidate_dns_ips: list[str] = []

        # Step 4: Always perform reverse DNS checks for forward-resolved names.
        if dns_forward_ips and not is_ip_query:
            verified_forward_ips: list[str] = []
            reverse_name_union: list[str] = []
            for ip in dns_forward_ips:
                reverse_names = await self.resolve_dns_reverse(str(ip))
                reverse_name_union.extend(reverse_names)
                if any(
                    _reverse_name_matches_query(name, query_lc)
                    for name in reverse_names
                ):
                    verified_forward_ips.append(ip)

            result["dns_reverse_names"] = list(dict.fromkeys(reverse_name_union))
            result["dns_verified"] = bool(verified_forward_ips)
            # Keep all forward results visible, but prioritize verified entries.
            result["dns_forward_ips"] = dns_forward_ips
            candidate_dns_ips = verified_forward_ips or dns_forward_ips

            if candidate_dns_ips and not result["ip"]:
                result["ip"] = candidate_dns_ips[0]

        # Step 5: If DNS/other lookup gave us candidate IPs, try each to hydrate ARP.
        if candidate_dns_ips and not result["arp"]:
            for ip in candidate_dns_ips:
                arp_by_ip = await self.search_arp_table(str(ip))
                if arp_by_ip:
                    result["arp"] = arp_by_ip[0]
                    result["ip"] = result["arp"].get("ip") or ip
                    if not result["mac"]:
                        result["mac"] = result["arp"].get("mac")
                    if not result["hostname"]:
                        result["hostname"] = result["arp"].get("hostname")
                    break

        # Step 5b: If DNS/other lookup gave us an IP, re-hydrate ARP/NDP by address.
        if result["ip"] and not result["arp"]:
            arp_by_ip = await self.search_arp_table(str(result["ip"]))
            if arp_by_ip:
                result["arp"] = arp_by_ip[0]
                if not result["mac"]:
                    result["mac"] = result["arp"].get("mac")
                if not result["hostname"]:
                    result["hostname"] = result["arp"].get("hostname")

        if result["ip"] and not result["ndp"]:
            ndp_by_ip = await self.search_ndp_table(str(result["ip"]))
            if ndp_by_ip:
                result["ndp"] = ndp_by_ip[0]
                if not result["mac"]:
                    result["mac"] = result["ndp"].get("mac")
                if not result["hostname"]:
                    result["hostname"] = result["ndp"].get("hostname")

        # Step 6: Reverse lookup for confidence on final IP.
        if result["ip"]:
            reverse_names = await self.resolve_dns_reverse(str(result["ip"]))
            if not result["dns_reverse_names"]:
                result["dns_reverse_names"] = reverse_names
            if not result["dns_verified"]:
                result["dns_verified"] = any(
                    _reverse_name_matches_query(name, query_lc)
                    for name in reverse_names
                )

        return result

    async def _empty_list(self) -> list[Any]:
        """Return an empty list for async gather branches."""
        return []

    async def resolve_dns_forward(self, hostname: str) -> list[str]:
        """Resolve hostname to IP addresses via local resolver."""

        def _resolve() -> list[str]:
            try:
                infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
            except OSError:
                return []
            ips = {info[4][0] for info in infos if info and len(info) > 4 and info[4]}
            return sorted(ips)

        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, _resolve)

    async def resolve_dns_reverse(self, ip: str) -> list[str]:
        """Resolve reverse DNS PTR names for an IP address."""

        def _reverse() -> list[str]:
            try:
                host, aliases, _ = socket.gethostbyaddr(ip)
            except OSError:
                return []
            names = [host, *aliases]
            # Deduplicate while preserving order.
            seen: set[str] = set()
            unique_names: list[str] = []
            for name in names:
                key = name.lower().strip(".")
                if key and key not in seen:
                    seen.add(key)
                    unique_names.append(name)
            return unique_names

        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, _reverse)

    async def _search_all_rows(
        self,
        endpoint: str,
        search: str = "",
        page_size: int = SEARCH_PAGE_SIZE,
    ) -> list[dict[str, Any]]:
        """Page an OPNsense bootgrid search endpoint until every row is in hand.

        A single `rowCount: 100` request silently returned the first 100 rows
        and the caller reported that as the total, which is data loss with no
        signal. Termination is on a short page as well as on `total`, so a
        response that omits or misreports the total still cannot loop.
        """
        rows: list[dict[str, Any]] = []
        current = 1
        while True:
            data = await self._make_request(
                "POST",
                endpoint,
                json={
                    "current": current,
                    "rowCount": page_size,
                    "searchPhrase": search,
                },
            )
            if not isinstance(data, dict):
                break
            page = list(data.get("rows") or [])
            rows.extend(page)
            if len(page) < page_size:
                break
            total_raw = data.get("total", data.get("rowCount"))
            try:
                total = int(total_raw)
            except (TypeError, ValueError):
                total = 0
            if total and len(rows) >= total:
                break
            if current >= SEARCH_MAX_PAGES:
                logger.warning(
                    "Stopped paging %s at %d pages (%d rows)",
                    endpoint,
                    current,
                    len(rows),
                )
                break
            current += 1
        return rows

    async def search_host_overrides(self, search: str = "") -> list[dict[str, Any]]:
        """
        List Unbound DNS host overrides, optionally filtered by hostname/IP/description.

        Raises on failure: an empty list means the firewall has no matching rows,
        never that the read failed.
        """
        return await self._search_all_rows(ENDPOINTS["unbound"]["search"], search)

    async def _rows_or_empty(
        self, source: str, read: Awaitable[list[dict[str, Any]]], failed: list[str]
    ) -> list[dict[str, Any]]:
        """Await *read*; on failure name *source* in *failed* and return [].

        For a lookup that asks several sources, where one may be missing.
        """
        try:
            return await read
        except TLSVerificationError:
            raise
        except Exception:
            logger.exception("Failed to read a source of the host lookup")
            failed.append(source)
            return []

    async def add_host_override(
        self,
        hostname: str,
        domain: str,
        server: str,
        description: str = "",
        enabled: bool = True,
        rr: str | None = None,
    ) -> dict[str, Any]:
        """Add a DNS host override to Unbound."""
        record_type = rr if rr is not None else _record_type_for_server(server)
        return await self._make_request(
            "POST",
            ENDPOINTS["unbound"]["add"],
            call_class="write",
            json={
                "host": {
                    "enabled": "1" if enabled else "0",
                    "hostname": hostname,
                    "domain": domain,
                    "rr": record_type,
                    "server": server,
                    "description": description,
                }
            },
        )

    async def del_host_override(self, uuid: str) -> dict[str, Any]:
        """Delete a DNS host override by UUID."""
        return await self._make_request(
            "POST",
            f"{ENDPOINTS['unbound']['delete']}/{uuid}",
            call_class="write",
        )

    async def reconfigure_unbound(self) -> dict[str, Any]:
        """Apply Unbound DNS configuration changes.

        Reads what reconfigure answered. A configd refusal at HTTP 200 returns
        ``applied: False`` with ``apply_error`` rather than raising: ``mkdns`` /
        ``rmdns`` wrap this inside the write's ``try``, so raising would report
        the write as failed when the override is already committed. Those tools
        must start checking the returned ``applied`` flag (tool-layer buckets).
        """
        # Lazy: apply.py imports error types from this module.
        from opnsense_mcp.utils.apply import ApplyError, run_apply

        try:
            response = await run_apply(self, ENDPOINTS["unbound"]["reconfigure"])
        except ApplyError as exc:
            return {
                "status": "failed",
                "applied": False,
                "apply_error": str(exc),
            }
        out = dict(response) if response else {}
        out["applied"] = True
        return out

    async def restart_unbound(self) -> dict[str, Any]:
        """Restart Unbound (clears resolver cache; brief DNS interruption).

        Single attempt — do not retry; a restart briefly interrupts DNS.
        Same return contract as :meth:`reconfigure_unbound`: report apply
        failure via ``applied: False`` so ``flush_dns`` is not forced to treat
        a refused restart as an opaque exception (it still must read the flag).
        """
        # Lazy: apply.py imports error types from this module.
        from opnsense_mcp.utils.apply import ApplyError, run_apply

        try:
            response = await run_apply(self, ENDPOINTS["unbound"]["restart"])
        except ApplyError as exc:
            return {
                "status": "failed",
                "applied": False,
                "apply_error": str(exc),
            }
        out = dict(response) if response else {}
        out["applied"] = True
        return out

    async def search_aliases(self, search: str = "") -> list[dict[str, Any]]:
        """List firewall aliases, optionally filtered.

        Raises on API failure instead of returning an empty list (#65): an
        empty list must mean "the firewall has no matching aliases", never
        "the request died". The tool layer turns the raise into
        ``status: error``; swallowing it here made a dead request
        indistinguishable from an empty alias table.
        """
        try:
            return await self._search_all_rows(ENDPOINTS["alias"]["search"], search)
        except APIError:
            raise
        except Exception as exc:
            logger.exception("Failed to search aliases")
            raise RequestError(f"Failed to search aliases: {exc}") from exc

    async def get_gateway_status(self) -> list[dict[str, Any]]:
        """Get WAN/gateway health status.

        Raises on a failed read. Returning [] made the tool report
        `count: 0, status: success` for a request that never succeeded.
        """
        data = await self._make_request("GET", ENDPOINTS["routes"]["gateway_status"])
        if isinstance(data, dict):
            return data.get("items", list(data.values()))
        return data if isinstance(data, list) else []

    async def get_lldp_table(self: "OPNsenseClient") -> list[dict[str, str]]:
        """Get LLDP neighbor table from the LLDPd plugin endpoint and parse it.

        Raises on a failed read: an empty list is "no neighbours", which a
        missing plugin or a timeout is not.
        """
        response = await self._make_request("GET", "/api/lldpd/service/neighbor")
        text = response.get("response", "")
        neighbors = []
        current = {}
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("Interface:"):
                if current:
                    neighbors.append(current)
                    current = {}
                current["intf"] = line.split(":", 1)[1].split(",")[0].strip()
            elif line.startswith("ChassisID:"):
                current["chassis_id"] = line.split(":", 1)[1].strip()
            elif line.startswith("SysName:"):
                current["system_name"] = line.split(":", 1)[1].strip()
            elif line.startswith("SysDescr:"):
                current["system_description"] = line.split(":", 1)[1].strip()
            elif line.startswith("MgmtIP:"):
                current["management_address"] = line.split(":", 1)[1].strip()
            elif line.startswith("PortID:"):
                current["port_id"] = line.split(":", 1)[1].strip()
            elif line.startswith("PortDescr:"):
                current["port_description"] = line.split(":", 1)[1].strip()
            elif line.startswith("Capability:"):
                cap = line.split(":", 1)[1].strip()
                if "capabilities" in current:
                    current["capabilities"] += ", " + cap
                else:
                    current["capabilities"] = cap
        if current:
            neighbors.append(current)
        return neighbors
