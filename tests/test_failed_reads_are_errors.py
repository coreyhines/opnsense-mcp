"""A failed read is an error, not an empty table (#152).

`get_lldp_table` and `get_gateway_status` caught every exception and returned
[], so the tools' own error branches never ran and a missing plugin, a 403 or
a timeout read as "no neighbours" / "count: 0" with status success.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from opnsense_mcp.tools.arp import ARPTool
from opnsense_mcp.tools.dhcp import DHCPTool
from opnsense_mcp.tools.dhcp_lease_delete import DHCPLeaseDeleteTool
from opnsense_mcp.tools.fw_rules import FwRulesTool
from opnsense_mcp.tools.gateway_status import GatewayStatusTool
from opnsense_mcp.tools.interface_list import InterfaceListTool
from opnsense_mcp.tools.lldp import LLDPTool
from opnsense_mcp.utils.api import OPNsenseClient, RequestError, ResponseError
from opnsense_mcp.utils.dhcp_providers.dnsmasq import DnsmasqProvider
from opnsense_mcp.utils.dhcp_providers.isc import ISCProvider
from opnsense_mcp.utils.dhcp_providers.kea import KeaProvider


def _client(make_request: Any) -> OPNsenseClient:
    config = {"firewall_host": "192.0.2.1", "api_key": "k", "api_secret": "s"}
    with (
        patch.object(OPNsenseClient, "_detect_endpoint", return_value=None),
        patch("opnsense_mcp.utils.api.requests.Session") as sess_cls,
    ):
        sess_cls.side_effect = lambda: MagicMock()
        client = OPNsenseClient(config)
    client._make_request = make_request
    return client


FAILING = AsyncMock(side_effect=ResponseError("HTTP 404: plugin not installed"))


@pytest.mark.asyncio
async def test_a_failed_lldp_read_is_an_error() -> None:
    result = await LLDPTool(_client(FAILING)).execute({})
    assert result["status"] == "error"


@pytest.mark.asyncio
async def test_a_failed_gateway_read_is_an_error() -> None:
    result = await GatewayStatusTool(_client(FAILING)).execute({})
    assert result["status"] == "error"
    assert "count" not in result


@pytest.mark.asyncio
async def test_an_empty_lldp_table_is_still_success() -> None:
    """The guard against over-correcting: no neighbours is a real answer."""
    client = _client(AsyncMock(return_value={"response": ""}))
    result = await LLDPTool(client).execute({})
    assert result["status"] == "success"
    assert result["neighbors"] == []


def _answers(answers: dict[str, Any]) -> AsyncMock:
    """Answer by endpoint; an exception is raised, anything else is empty."""

    async def fake(method: str, endpoint: str, **kwargs: Any) -> Any:
        for part, answer in answers.items():
            if part in endpoint:
                if isinstance(answer, Exception):
                    raise answer
                return answer
        return {"rows": [], "total": 0}

    return AsyncMock(side_effect=fake)


TIMEOUT = RequestError("Request timed out")
PROVIDERS = [DnsmasqProvider, KeaProvider, ISCProvider]


@pytest.mark.parametrize("provider", PROVIDERS)
@pytest.mark.parametrize("params", [{}, {"search": "host"}])
async def test_a_failed_lease_read_is_an_error(
    provider: Any, params: dict[str, Any]
) -> None:
    """The backend was found earlier, and the lease read itself fails."""
    client = _client(FAILING)
    client._dhcp_provider = provider(FAILING)
    result = await DHCPTool(client).execute(params)
    assert result["status"] == "error"
    for family in ("DHCPv4", "DHCPv6"):
        assert f"{family} leases could not be read: HTTP 404" in result["error"]
    assert "total_leases" not in result


@pytest.mark.parametrize("provider", PROVIDERS)
async def test_a_lease_answer_without_a_table_is_an_error(provider: Any) -> None:
    """HTTP 200 with something else in it is not an empty table."""
    request = AsyncMock(return_value={"error": "backend unavailable"})
    client = _client(request)
    client._dhcp_provider = provider(request)
    result = await DHCPTool(client).execute({})
    assert result["status"] == "error"


async def test_a_host_lookup_reads_the_address_key_of_a_lease() -> None:
    """Live lease rows carry `address`, not `ip`."""
    request = _answers(
        {"dhcpv4/leases": {"rows": [{"address": "192.0.2.7", "hostname": "host"}]}}
    )
    client = _client(request)
    client._dhcp_provider = ISCProvider(request)
    client.resolve_dns_forward = AsyncMock(return_value=[])
    client.resolve_dns_reverse = AsyncMock(return_value=[])
    assert (await client.resolve_host_info("host"))["ip"] == "192.0.2.7"


@pytest.mark.parametrize("provider", PROVIDERS)
async def test_no_leases_is_still_success(provider: Any) -> None:
    """An empty table is a real answer."""
    request = _answers({})
    client = _client(request)
    client._dhcp_provider = provider(request)
    result = await DHCPTool(client).execute({})
    assert result["status"] == "success"
    assert result["total_leases"] == 0


async def test_one_failed_lease_family_keeps_the_other_and_says_so() -> None:
    """IPv6 leases may be unavailable while IPv4 leases are fine."""
    request = _answers(
        {"dhcpv4/leases": {"rows": [{"address": "192.0.2.7"}]}, "dhcpv6": TIMEOUT}
    )
    client = _client(request)
    client._dhcp_provider = ISCProvider(request)
    result = await DHCPTool(client).execute({})
    assert result["status"] == "error"
    assert [lease["ip"] for lease in result["dhcpv4"]] == ["192.0.2.7"]
    assert "DHCPv6" in result["error"]
    assert "DHCPv4" not in result["error"]


@pytest.mark.parametrize(
    ("v4", "status"),
    [
        ({"rows": [{"address": "192.0.2.7", "hostname": "host"}]}, "partial_success"),
        ({"rows": []}, "error"),
    ],
)
async def test_lease_delete_does_not_call_an_unread_table_no_match(
    v4: dict[str, Any], status: str
) -> None:
    """`no_matches` would claim both tables were searched."""
    request = _answers(
        {
            "del_lease": {"result": "deleted"},
            "dhcpv4/leases/search": v4,
            "dhcpv6/leases/search": TIMEOUT,
        }
    )
    client = _client(request)
    client._dhcp_provider = ISCProvider(request)
    result = await DHCPLeaseDeleteTool(client).execute({"hostname": "host"})
    assert result["status"] == status
    assert len(result["errors"]) == 1
    assert "IPv6" in result["errors"][0]


async def test_a_name_search_says_which_lookup_failed() -> None:
    """No neighbour found, while the leases that could name one were unread."""
    request = _answers({"leases": TIMEOUT})
    client = _client(request)
    client._dhcp_provider = ISCProvider(request)
    client.resolve_dns_forward = AsyncMock(return_value=[])
    result = await ARPTool(client).execute({"search": "host"})
    assert result["arp"] == []
    assert result["failed_lookups"] == ["DHCPv4 leases", "DHCPv6 leases"]


OVERVIEW = [{"device": "igb0", "identifier": "wan", "description": "WAN"}]
ARP = [{"intf": "igb1", "ip": "192.0.2.7"}]


@pytest.mark.parametrize(
    "answers",
    [
        {"overview": TIMEOUT, "get_arp": TIMEOUT},
        {"overview": ResponseError("bad JSON"), "get_arp": ARP},
        {"overview": [], "get_arp": TIMEOUT},
    ],
)
async def test_a_failed_interface_read_lists_nothing(answers: dict[str, Any]) -> None:
    """It used to answer with the sample interfaces, as success."""
    tool = InterfaceListTool(_client(_answers(answers)))
    for params in ({}, {"resolve": "wan"}):
        result = await tool.execute(params)
        assert result["status"] == "error"
        assert result["interfaces"] == {}
        assert not result.get("resolved_device")
    assert any(
        str(answer) in result["error"]
        for answer in answers.values()
        if isinstance(answer, Exception)
    )


async def test_no_interfaces_at_all_is_an_error_without_samples() -> None:
    """A firewall always has interfaces, so an empty answer is no answer."""
    answers = {"overview": [], "get_arp": [], "get_ndp": []}
    result = await InterfaceListTool(_client(_answers(answers))).execute({})
    assert result["status"] == "error"
    assert result["interfaces"] == {}


async def test_the_neighbour_tables_only_add_to_the_interface_list() -> None:
    """The overview is complete on its own, so their failure is a warning."""
    answers = {"overview": OVERVIEW, "get_arp": TIMEOUT}
    result = await InterfaceListTool(_client(_answers(answers))).execute({})
    assert result["status"] == "success"
    assert list(result["interfaces"]) == ["igb0"]
    assert "timed out" in result["warning"]


@pytest.mark.parametrize("failing", ["group", "overview"])
async def test_an_interface_filter_without_its_groups_is_an_error(
    failing: str,
) -> None:
    """Rules on a group would be missing from a list that says success."""
    rule = {"uuid": "u", "interface": "opt3", "action": "pass"}
    request = _answers(
        {failing: TIMEOUT, "searchRule": {"rows": [rule], "total": 1}},
    )
    result = await FwRulesTool(_client(request)).execute({"interface": "servers"})
    assert result["status"] == "error"
    assert "timed out" in result["error"]
    assert (await FwRulesTool(_client(request)).execute({}))["total"] == 1
