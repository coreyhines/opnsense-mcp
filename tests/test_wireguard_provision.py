"""Road-warrior provisioning from a public key (#44).

The firewall double starts from the captured search rows and keeps state, so an
added client shows up in the next listing the way it does on the box. The
captures redact every key to one placeholder; each record gets its own derived
key here, because most of these rules are about telling keys apart.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import io
import ipaddress
import json
import logging
import pathlib
from typing import Any

import pytest

from opnsense_mcp.tools.wireguard_provision import (
    ENDPOINT_PLACEHOLDER,
    PRIVATE_KEY_PLACEHOLDER,
    ProvisionWgPeerTool,
    next_free_address,
    only_known_keys,
)
from opnsense_mcp.tools.wireguard_write import (
    WG_CLIENT_WRITE,
    WG_RECONFIGURE,
)
from opnsense_mcp.utils.api import RequestError, _api_error_detail
from tests.test_no_key_material import offenders_in

FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "opnsense-26.7.3"
SERVERS = json.loads((FIXTURES / "wg_searchserver_rows.json").read_text())["rows"]
CLIENTS = json.loads((FIXTURES / "wg_searchclient_rows.json").read_text())["rows"]
HOME, LAB, S2S = (row["uuid"] for row in SERVERS)
ADD = WG_CLIENT_WRITE["add"]
SEARCH_CLIENT = "/api/wireguard/client/searchClient"
SEARCH_SERVER = "/api/wireguard/server/searchServer"


def _key(seed: str) -> str:
    """A key-shaped value that is derived, so none is written in this file."""
    return base64.b64encode(hashlib.sha256(seed.encode()).digest()).decode()


PHONE = _key("phone public")
HOME_PUBLIC = _key("server public 0")
HOME_PRIVATE = _key("server private 0")


class Firewall:
    """A stateful stand-in for the WireGuard API."""

    def __init__(self) -> None:
        self.servers = copy.deepcopy(SERVERS)
        self.clients = copy.deepcopy(CLIENTS)
        for n, row in enumerate(self.servers):
            row["pubkey"] = _key(f"server public {n}")
            row["privkey"] = _key(f"server private {n}")
        for n, row in enumerate(self.clients):
            row["pubkey"] = _key(f"client public {n}")
            row["psk"] = _key("psk") if row["psk"] else ""
        self.requests: list[tuple[str, Any]] = []
        self.add_answer: Any = None
        self.add_stores = True
        self.reconfigure: Any = {"result": "ok"}
        self.loaded = True
        self.after_add: Any = None
        self.fail_listing_after_add = False

    def _rows(self, rows: list[dict[str, Any]]) -> dict[str, Any]:
        return {"rows": copy.deepcopy(rows), "total": len(rows)}

    def _add(self, flat: dict[str, str]) -> Any:
        if self.add_stores:
            # The first one is "new-uuid"; later ones are numbered.
            count = len(self.sent(ADD))
            uuid = "new-uuid" if count == 1 else f"new-uuid-{count}"
            self.clients.append({**flat, "uuid": uuid})
        if self.after_add:
            self.after_add(self)
        if isinstance(self.add_answer, Exception):
            raise self.add_answer
        if self.add_answer and self.add_answer.get("result") == "failed":
            # What the real transport does with this body at HTTP 200.
            raise RequestError(f"API error: {_api_error_detail(self.add_answer)}")
        stored = self.clients[-1]["uuid"] if self.add_stores else "new-uuid"
        return self.add_answer or {"result": "saved", "uuid": stored}

    def _get(self, uuid: str) -> Any:
        row = next((c for c in self.clients if c["uuid"] == uuid), None)
        if row is None:
            return []
        node = dict(row)
        for field in ("tunneladdress", "servers"):
            node[field] = {
                part: {"value": part, "selected": 1} for part in row[field].split(",")
            }
        return {"client": node}

    async def _make_request(
        self, method: str, endpoint: str, **kwargs: Any
    ) -> dict[str, Any] | list[Any]:
        body = kwargs.get("json")
        self.requests.append((endpoint, body))
        # A real request yields here, which is what lets two calls interleave.
        await asyncio.sleep(0)
        if endpoint == SEARCH_SERVER:
            return self._rows(self.servers)
        if endpoint == SEARCH_CLIENT:
            if self.fail_listing_after_add and self.sent(ADD):
                raise RequestError("listing failed")
            return self._rows(self.clients)
        if endpoint == ADD:
            return self._add(body["client"])
        if endpoint.startswith("/api/wireguard/client/getClient/"):
            return self._get(endpoint.rsplit("/", 1)[1])
        if endpoint == WG_RECONFIGURE:
            if isinstance(self.reconfigure, Exception):
                raise self.reconfigure
            return self.reconfigure
        if endpoint == "/api/wireguard/service/show":
            names = [c["name"] for c in self.clients] if self.loaded else []
            return self._rows([{"type": "peer", "if": "wg0", "name": n} for n in names])
        raise AssertionError(f"unexpected request to {endpoint}")

    def sent(self, endpoint: str) -> list[Any]:
        """The bodies posted to *endpoint*."""
        return [body for path, body in self.requests if path == endpoint]

    @property
    def home(self) -> dict[str, Any]:
        """The enabled road-warrior instance."""
        return self.servers[0]


async def _provision(firewall: Firewall, **changes: Any) -> dict[str, Any]:
    params = {"name": "phone", "pubkey": PHONE, "instance": "wg0HomeVpn"} | changes
    return await ProvisionWgPeerTool(firewall).execute(params)


# --- what a good call produces ----------------------------------------------


async def test_it_picks_the_free_addresses_and_creates_the_client() -> None:
    """.1 is the server and .2 to .9 are held, so .10 is next; ::3 likewise."""
    firewall = Firewall()

    result = await _provision(firewall)

    assert result["status"] == "success"
    assert result["uuid"] == "new-uuid"
    assert result["tunnel_addresses"] == ["192.168.10.10/32", "fd0b:cafe:f::3/128"]
    (body,) = firewall.sent(ADD)
    assert body["client"] == {
        "enabled": "1",
        "name": "phone",
        "pubkey": PHONE,
        "tunneladdress": "192.168.10.10/32,fd0b:cafe:f::3/128",
        "keepalive": "",
        "servers": HOME,
    }


async def test_it_stages_unless_asked_to_apply() -> None:
    firewall = Firewall()

    result = await _provision(firewall)

    assert (result["applied"], result["staged"]) == (False, True)
    assert firewall.sent(WG_RECONFIGURE) == []


async def test_apply_loads_the_client_and_checks_the_kernel() -> None:
    firewall = Firewall()

    result = await _provision(firewall, apply=True)

    assert (result["applied"], result["staged"]) == (True, False)
    assert result["verified"] is True
    assert len(firewall.sent(WG_RECONFIGURE)) == 1


async def test_apply_is_unverified_while_the_kernel_lacks_the_client() -> None:
    firewall = Firewall()
    firewall.loaded = False

    result = await _provision(firewall, apply=True)

    assert result["applied"] is True
    assert result["verified"] is False


async def test_a_text_apply_is_refused_rather_than_read_as_true() -> None:
    firewall = Firewall()

    result = await _provision(firewall, apply="false")

    assert result["status"] == "error"
    assert firewall.sent(ADD) == []


async def test_the_config_has_everything_but_the_private_key() -> None:
    firewall = Firewall()

    result = await _provision(
        firewall,
        endpoint="vpn.example.com",
        allowed_ips="192.168.0.0/16, fd0b:cafe::/48",
        peer_dns="192.168.10.1",
        keepalive="25",
    )

    assert result["client_config"].splitlines() == [
        "[Interface]",
        f"PrivateKey = {PRIVATE_KEY_PLACEHOLDER}",
        "Address = 192.168.10.10/32, fd0b:cafe:f::3/128",
        "DNS = 192.168.10.1",
        "MTU = 1420",
        "",
        "[Peer]",
        f"PublicKey = {HOME_PUBLIC}",
        "Endpoint = vpn.example.com:53922",
        "AllowedIPs = 192.168.0.0/16, fd0b:cafe::/48",
        "PersistentKeepalive = 25",
    ]
    assert result["fill_in"] == ["PrivateKey"]
    assert result["full_tunnel_default"] is False


async def test_the_instances_stored_client_defaults_are_used() -> None:
    firewall = Firewall()
    firewall.home.update(
        endpoint="vpn.example.com:443", peer_dns="9.9.9.9", allowed_ips="172.16.0.0/12"
    )

    config = (await _provision(firewall))["client_config"].splitlines()

    assert "Endpoint = vpn.example.com:443" in config
    assert "DNS = 9.9.9.9" in config
    assert "AllowedIPs = 172.16.0.0/12" in config


async def test_what_is_not_known_is_marked_not_invented() -> None:
    """The captured instance stores no endpoint and no allowed IPs."""
    result = await _provision(Firewall())

    assert f"Endpoint = {ENDPOINT_PLACEHOLDER}" in result["client_config"]
    assert result["fill_in"] == ["PrivateKey", "Endpoint"]
    assert "AllowedIPs = 0.0.0.0/0, ::/0" in result["client_config"]
    assert result["full_tunnel_default"] is True


# --- key material -----------------------------------------------------------

SECRET = _key("a private key that was pasted")


@pytest.mark.parametrize(
    "changes",
    [
        {"pubkey": f"[Interface]\nPrivateKey = {SECRET}"},
        {"pubkey": f"PrivateKey = {SECRET}"},
        {"pubkey": f"{PHONE}\n{SECRET}"},
        {"pubkey": f"{PHONE} {SECRET}"},
        {"pubkey": SECRET[:-1]},
        {"pubkey": [SECRET]},
        {"name": SECRET},
        {"instance": SECRET},
        {"instance": f"PrivateKey = {SECRET}"},
        {"endpoint": f"vpn.example.com\nPrivateKey = {SECRET}"},
        {"allowed_ips": SECRET[:-1]},
        {"peer_dns": f"PresharedKey={SECRET}"},
        {"keepalive": SECRET},
        {"privkey": SECRET},
        {SECRET: "x"},
    ],
)
async def test_pasted_key_material_is_refused_and_never_repeated(
    changes: dict[str, Any], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    firewall = Firewall()

    result = await _provision(firewall, **changes)

    assert result["status"] == "error"
    assert SECRET[:-1] not in str(result)
    assert SECRET[:-1] not in caplog.text
    assert firewall.requests == [], "the firewall was asked something anyway"


def test_the_server_does_not_log_a_pasted_key_at_debug_level(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The stdio loop used to log each request before any tool could refuse it."""
    from opnsense_mcp import server

    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "wireguard",
            "arguments": {
                "action": "provision_peer",
                "name": "phone",
                "instance": "wg0HomeVpn",
                "pubkey": f"[Interface]\nPrivateKey = {SECRET}",
            },
        },
    }

    firewall = Firewall()
    monkeypatch.setattr(server, "require_live_credentials_or_mock_flag", lambda: None)
    monkeypatch.setattr(server, "get_opnsense_client", lambda config: firewall)
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(request) + "\n"))
    caplog.set_level(logging.DEBUG)

    server.main()

    shown = capsys.readouterr().out
    assert "1: tools/call wireguard" in caplog.text
    assert json.loads(shown)["id"] == 1
    assert SECRET[:-1] not in shown + caplog.text
    assert firewall.requests == []


@pytest.mark.parametrize("text", [SECRET, SECRET[:-1], "x\nERROR forged line"])
@pytest.mark.parametrize("field", ["id", "method", "tool"])
def test_caller_text_in_a_log_line_is_bounded(field: str, text: str) -> None:
    from opnsense_mcp.server import describe_message

    message = {"id": 1, "method": "tools/call", "params": {"name": "wireguard"}}
    if field == "tool":
        message["params"] = {"name": text}
    else:
        message[field] = text

    line = describe_message(message, {"wireguard": None})

    assert text not in line
    assert line.isprintable()


@pytest.mark.parametrize("value", ["", "A" * 43 + "=", "A" * 42 + "B=", "é" * 44])
async def test_a_value_no_keypair_produces_is_refused(value: str) -> None:
    """All zero, stray low bits in the last character, and not base64."""
    firewall = Firewall()

    assert (await _provision(firewall, pubkey=value))["status"] == "error"
    assert firewall.requests == []


@pytest.mark.parametrize("apply", [False, True])
async def test_the_result_carries_only_the_servers_public_key(apply: bool) -> None:
    firewall = Firewall()

    result = await _provision(firewall, apply=apply)

    assert offenders_in(str(result)) == [HOME_PUBLIC]


def test_the_last_guard_removes_a_key_it_was_not_told_about() -> None:
    result = only_known_keys(
        {"a": [f"x {HOME_PRIVATE}"], "b": HOME_PUBLIC, HOME_PRIVATE: {}, "n": 1},
        frozenset({HOME_PUBLIC}),
    )

    assert offenders_in(str(result)) == [HOME_PUBLIC]
    assert result["n"] == 1


async def test_a_key_read_back_from_the_firewall_does_not_reach_the_result() -> None:
    """The read-back comparison quotes what the firewall stored."""
    firewall = Firewall()
    read = firewall._get
    firewall._get = lambda uuid: {"client": read(uuid)["client"] | {"name": SECRET}}

    result = await _provision(firewall, apply=True)

    assert result["verified"] is False
    assert offenders_in(str(result)) == [HOME_PUBLIC]


async def test_a_private_key_in_an_error_body_is_not_returned_or_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    firewall = Firewall()
    firewall.add_stores = False
    firewall.add_answer = RequestError(f'{{"privkey": "{HOME_PRIVATE}"}}')

    result = await _provision(firewall)

    assert result["status"] == "error"
    assert HOME_PRIVATE not in str(result)
    assert HOME_PRIVATE not in caplog.text


async def test_an_instance_whose_public_key_is_its_private_key_is_refused() -> None:
    """The one field this tool does return must not be able to hold the other."""
    firewall = Firewall()
    firewall.home["pubkey"] = HOME_PRIVATE

    result = await _provision(firewall)

    assert result["status"] == "error"
    assert HOME_PRIVATE not in str(result)
    assert firewall.sent(ADD) == []


@pytest.mark.parametrize(
    "key", [HOME_PUBLIC, HOME_PRIVATE, _key("client public 4"), _key("psk")]
)
async def test_a_key_already_in_use_is_refused(key: str) -> None:
    """A second peer with one public key takes the first one's addresses."""
    firewall = Firewall()

    result = await _provision(firewall, pubkey=key)

    assert result["status"] == "error"
    assert key not in str(result)
    assert firewall.sent(ADD) == []


# --- addresses --------------------------------------------------------------


def _free(network: str, *held: str) -> str | None:
    found = next_free_address(
        ipaddress.ip_network(network), [ipaddress.ip_network(h) for h in held]
    )
    return None if found is None else str(found)


@pytest.mark.parametrize(
    ("network", "held", "expected"),
    [
        # Never the all-zero host part, in either family.
        ("fd0b::/64", [], "fd0b::1"),
        ("192.0.2.0/24", [], "192.0.2.1"),
        # Gaps are filled, order does not matter, other families are ignored.
        ("192.0.2.0/24", ["192.0.2.3/32", "192.0.2.1/32"], "192.0.2.2"),
        ("192.0.2.0/24", ["fd0b::1/128"], "192.0.2.1"),
        # A routed prefix is stepped over whole, also with a hold inside it.
        ("fd0b::/64", ["fd0b::/65", "fd0b::5/128"], "fd0b::8000:0:0:0"),
        # Full, with the IPv4 broadcast address never offered.
        ("192.0.2.0/30", ["192.0.2.1/32", "192.0.2.2/32"], None),
        ("192.0.2.0/24", ["192.0.2.0/23"], None),
        ("fd0b::/127", ["fd0b::1/128"], None),
        ("fd0b::1/128", [], None),
        ("192.0.2.1/32", [], None),
    ],
)
def test_next_free_address(network: str, held: list[str], expected: str | None) -> None:
    assert _free(network, *held) == expected


async def test_an_address_held_on_another_instance_or_disabled_is_skipped() -> None:
    firewall = Firewall()
    other = next(c for c in firewall.clients if c["servers"] == S2S)
    assert other["enabled"] == "0"
    other["tunneladdress"] = "192.168.10.10/32"

    result = await _provision(firewall)

    # .11 and .12 are held by clients in the capture.
    assert result["tunnel_addresses"][0] == "192.168.10.13/32"


async def test_a_full_network_is_refused_before_anything_is_written() -> None:
    firewall = Firewall()
    firewall.clients[0]["tunneladdress"] = "192.168.10.0/24"

    result = await _provision(firewall)

    assert result["status"] == "error"
    assert result["created"] is False
    assert firewall.sent(ADD) == []


def _halves(network: str) -> str:
    """The two /1 networks some clients use in place of a default route."""
    return ",".join(str(half) for half in ipaddress.ip_network(network).subnets())


async def test_the_next_network_of_a_family_is_used_when_the_first_is_full() -> None:
    firewall = Firewall()
    firewall.home["tunneladdress"] = "192.168.10.1/24,192.168.20.1/24"
    firewall.clients[0]["tunneladdress"] = "192.168.10.0/24"

    assert (await _provision(firewall))["tunnel_addresses"] == ["192.168.20.2/32"]


@pytest.mark.parametrize(
    ("addresses", "allowed", "outside"),
    [
        ("192.168.10.1/24", "", "IPv6"),
        ("fd0b:cafe:f::1/64", "", "IPv4"),
        ("192.168.10.1/24,fd0b:cafe:f::1/64", "", None),
        ("192.168.10.1/24", "192.168.0.0/16", None),
        ("192.168.10.1/24", f"0.0.0.0/0,{_halves('::/0')}", None),
        ("192.168.10.1/24", _halves("0.0.0.0/0"), "IPv6"),
    ],
)
async def test_a_family_left_outside_a_full_tunnel_is_named(
    addresses: str, allowed: str, outside: str | None
) -> None:
    firewall = Firewall()
    firewall.home["tunneladdress"] = addresses

    result = await _provision(firewall, allowed_ips=allowed)

    assert result["status"] == "success"
    assert len(result["tunnel_addresses"]) == len(addresses.split(","))
    assert ("warning" in result) is (outside is not None)
    assert outside is None or outside in result["warning"]


async def test_an_unreadable_stored_address_is_refused() -> None:
    firewall = Firewall()
    firewall.clients[0]["tunneladdress"] = "not-an-address"

    assert (await _provision(firewall))["status"] == "error"
    assert firewall.sent(ADD) == []


async def test_a_truncated_client_list_is_refused() -> None:
    firewall = Firewall()
    whole = firewall._rows
    firewall._rows = lambda rows: (
        whole(rows) | ({"total": 99} if rows is firewall.clients else {})
    )

    assert (await _provision(firewall))["status"] == "error"
    assert firewall.sent(ADD) == []


async def test_two_calls_at_once_get_different_addresses() -> None:
    firewall = Firewall()
    tool = ProvisionWgPeerTool(firewall)

    results = await asyncio.gather(
        *(
            tool.execute({"name": n, "pubkey": _key(n), "instance": HOME})
            for n in ("phone", "laptop")
        )
    )

    assert [r["status"] for r in results] == ["success", "success"]
    first, second = (r["tunnel_addresses"] for r in results)
    assert not set(first) & set(second)


# --- which instance ---------------------------------------------------------


@pytest.mark.parametrize("wanted", [S2S, "wg2SiteToSite", LAB, "nothing-like-this"])
@pytest.mark.parametrize("enabled", ["0", "1"])
async def test_other_instances_are_never_written_to(wanted: str, enabled: str) -> None:
    """Site-to-site is refused enabled or not. The lab instance is refused while
    disabled, and when enabled because its address has no prefix length."""
    firewall = Firewall()
    for row in firewall.servers[1:]:
        row["enabled"] = enabled

    result = await _provision(firewall, instance=wanted)

    assert result["status"] == "error"
    assert {path for path, _ in firewall.requests} == {SEARCH_SERVER, SEARCH_CLIENT}


@pytest.mark.parametrize("setting", [{"disableroutes": "1"}, {"gateway": "192.0.2.1"}])
async def test_either_site_to_site_setting_is_enough_to_refuse(
    setting: dict[str, str],
) -> None:
    firewall = Firewall()
    firewall.home.update(setting)

    assert (await _provision(firewall))["status"] == "error"
    assert firewall.sent(ADD) == []


async def test_a_good_call_writes_only_the_new_client() -> None:
    firewall = Firewall()
    before = copy.deepcopy((firewall.servers, firewall.clients))

    await _provision(firewall, apply=True)

    assert (firewall.servers, firewall.clients[:-1]) == before
    written = {path for path, _ in firewall.requests if "/set" in path}
    assert written == set()


async def test_a_name_already_on_the_instance_is_refused() -> None:
    firewall = Firewall()

    assert (await _provision(firewall, name="peerA"))["status"] == "error"
    assert firewall.sent(ADD) == []


@pytest.mark.parametrize(
    "changes",
    [
        {"endpoint": "vpn.example.com:0"},
        {"endpoint": "vpn.example.com:70000"},
        {"endpoint": "fd0b::1"},
        {"endpoint": "[nonsense]:1"},
        {"endpoint": "a b"},
        {"endpoint": "vpn.example.com\nPostUp = reboot"},
        {"allowed_ips": "everything"},
        {"allowed_ips": "fe80::1%eth0/128"},
        {"allowed_ips": " , "},
        {"peer_dns": ","},
        {"peer_dns": "9.9.9.9\nPostUp = reboot"},
        {"peer_dns": "fe80::1%en0\nPostUp = reboot"},
        {"peer_dns": "fe80::1%$(reboot)"},
        {"allowed_ips": "fe80::1%en0\nPostUp = reboot"},
        {"keepalive": "0"},
        {"keepalive": "5\nPostUp = reboot"},
        {"name": "phone\nPostUp"},
    ],
)
async def test_a_value_that_would_break_the_config_is_refused(
    changes: dict[str, str],
) -> None:
    """A `PostUp` line in a WireGuard config runs as root on the client."""
    firewall = Firewall()

    assert (await _provision(firewall, **changes))["status"] == "error"
    assert firewall.sent(ADD) == []


@pytest.mark.parametrize(
    "stored",
    [
        {"endpoint": "vpn.example.com\nPostUp = reboot"},
        {"peer_dns": "fe80::1%en0\nPostUp = reboot"},
    ],
)
async def test_a_bad_value_stored_on_the_instance_is_refused_too(
    stored: dict[str, str],
) -> None:
    firewall = Firewall()
    firewall.home.update(stored)

    assert (await _provision(firewall))["status"] == "error"
    assert firewall.sent(ADD) == []


# --- failures along the way -------------------------------------------------


async def test_a_failed_body_at_http_200_is_an_error_with_nothing_created() -> None:
    firewall = Firewall()
    firewall.add_stores = False
    firewall.add_answer = {
        "result": "failed",
        "validations": {"client.name": "bad name"},
    }

    result = await _provision(firewall, apply=True)

    assert result["status"] == "error"
    assert result["created"] is False
    assert "client.name" in result["error"]
    assert firewall.sent(WG_RECONFIGURE) == []


async def test_a_timed_out_add_that_landed_is_reported_as_created() -> None:
    firewall = Firewall()
    firewall.add_answer = RequestError("Request timed out")

    result = await _provision(firewall, apply=True)

    assert result["status"] == "error"
    assert result["created"] is True
    assert result["uuid"] == "new-uuid"
    assert "new-uuid" in result["undo"]
    assert firewall.sent(WG_RECONFIGURE) == []


async def test_a_timed_out_add_that_is_not_listed_yet_is_unknown() -> None:
    """The firewall may still be saving it when the list is read."""
    firewall = Firewall()
    firewall.add_stores = False
    firewall.add_answer = RequestError("Request timed out")

    result = await _provision(firewall, apply=True)

    assert result["status"] == "error"
    assert result["created"] is None
    assert "list_peers" in result["check"]
    assert firewall.sent(WG_RECONFIGURE) == []


async def test_a_failed_add_that_cannot_be_checked_says_it_is_unknown() -> None:
    firewall = Firewall()
    firewall.add_answer = RequestError("Request timed out")
    firewall.fail_listing_after_add = True

    result = await _provision(firewall)

    assert result["status"] == "error"
    assert result["created"] is None


async def test_an_accepted_save_that_is_not_listed_is_an_error() -> None:
    firewall = Firewall()
    firewall.add_stores = False

    result = await _provision(firewall, apply=True)

    assert result["status"] == "error"
    assert result["created"] is None
    assert firewall.sent(WG_RECONFIGURE) == []


async def test_a_client_that_lost_its_instance_is_not_applied() -> None:
    firewall = Firewall()
    firewall.after_add = lambda fw: fw.clients[-1].update(servers="")

    result = await _provision(firewall, apply=True)

    assert result["status"] == "error"
    assert result["created"] is True
    assert "new-uuid" in result["undo"]
    assert firewall.sent(WG_RECONFIGURE) == []


async def test_an_address_taken_meanwhile_is_not_applied() -> None:
    """The web UI can add a client between the read and the write."""
    firewall = Firewall()
    firewall.after_add = lambda fw: fw.clients[0].update(
        tunneladdress="192.168.10.10/32"
    )

    result = await _provision(firewall, apply=True)

    assert result["status"] == "error"
    assert (result["created"], result["staged"]) == (True, True)
    assert "later WireGuard apply" in result["warning"]
    assert "new-uuid" in result["undo"]
    assert firewall.sent(WG_RECONFIGURE) == []


async def test_a_timed_out_add_is_found_whatever_order_its_addresses_come_in() -> None:
    firewall = Firewall()
    firewall.add_answer = RequestError("Request timed out")
    firewall.after_add = lambda fw: fw.clients[-1].update(
        tunneladdress="fd0b:cafe:f::3/128,192.168.10.10/32"
    )

    result = await _provision(firewall)

    assert result["created"] is True
    assert result["uuid"] == "new-uuid"


@pytest.mark.parametrize(
    "answer", [{"result": "failed"}, RequestError("HTTP 403: Forbidden")]
)
async def test_a_refused_add_never_points_at_an_identical_peer(answer: Any) -> None:
    """Another writer won the race with the very same values."""
    firewall = Firewall()
    firewall.add_answer = answer

    result = await _provision(firewall)

    assert result["created"] is False
    assert "undo" not in result


@pytest.mark.parametrize("saved", [False, True])
async def test_someone_elses_peer_with_the_same_key_is_never_offered_for_undo(
    saved: bool,
) -> None:
    """Whether this add was refused for it or went through beside it."""
    firewall = Firewall()
    other = {
        "uuid": "other-uuid",
        "name": "theirs",
        "enabled": "1",
        "pubkey": PHONE,
        "tunneladdress": "192.168.10.77/32",
        "servers": HOME,
    }
    firewall.after_add = lambda fw: fw.clients.insert(0, other)
    if not saved:
        firewall.add_stores = False
        firewall.add_answer = {"result": "failed"}

    result = await _provision(firewall, apply=True)

    assert result["status"] == "error"
    assert result["created"] is saved
    assert "other-uuid" not in str(result)
    assert firewall.sent(WG_RECONFIGURE) == []


async def test_an_unreadable_address_after_the_add_still_reports_the_client() -> None:
    firewall = Firewall()
    firewall.after_add = lambda fw: fw.clients[0].update(tunneladdress="junk")

    result = await _provision(firewall, apply=True)

    assert result["status"] == "error"
    assert result["created"] is True
    assert "new-uuid" in result["undo"]


async def test_an_apply_is_unverified_when_another_key_was_stored() -> None:
    firewall = Firewall()
    read = firewall._get
    firewall._get = lambda uuid: {
        "client": read(uuid)["client"] | {"pubkey": _key("swapped")}
    }

    result = await _provision(firewall, apply=True)

    assert result["verified"] is False
    assert list(result["mismatched"]) == ["pubkey"]
    # What was passed as public may be a private key pasted by mistake.
    assert offenders_in(str(result)) == [HOME_PUBLIC]


@pytest.mark.parametrize(
    "answer", [{"result": "failed"}, RequestError("down"), ValueError("bug")]
)
async def test_a_failed_apply_says_what_exists_and_how_to_undo_it(answer: Any) -> None:
    firewall = Firewall()
    firewall.reconfigure = answer

    result = await _provision(firewall, apply=True)

    assert result["created"] is True
    assert (result["applied"], result["staged"]) == (False, True)
    assert result["apply_error"]
    assert "new-uuid" in result["undo"]


async def test_a_repeat_after_staging_does_not_add_a_second_client() -> None:
    firewall = Firewall()
    await _provision(firewall)

    result = await _provision(firewall, apply=True)

    assert result["status"] == "error"
    assert len(firewall.sent(ADD)) == 1


async def test_the_group_reaches_it() -> None:
    from opnsense_mcp.utils.registry import build_tools
    from opnsense_mcp.utils.tool_groups import build_groups

    firewall = Firewall()
    group = build_groups(build_tools(firewall))["wireguard"]

    result = await group.execute(
        {
            "action": "provision_peer",
            "name": "phone",
            "pubkey": PHONE,
            "instance": HOME,
        }
    )

    assert result["status"] == "success"
