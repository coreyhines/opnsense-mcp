"""VLAN devices, gateways and static routes.

The three objects a routed transit needs: a tagged device, a next hop, and a
prefix pointed at it.

The polarity trap this wave has to survive: routes carry `enabled`, gateways
carry `disabled`. Two objects in the same wave with opposite senses, confirmed
from the firmware models (`Routes/Route.xml`, `Routing/Gateways.xml`). The
published docs also describe route toggling with a `$disabled` argument, which
this build contradicts.

Because of that, enable and disable are done by reading the object and writing
the field back, not by calling a toggle endpoint whose argument sense is
ambiguous. The state asked for is the state written.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from opnsense_mcp.tools.routing_stack import (
    ListGatewaysTool,
    ListRoutesTool,
    ListVlansTool,
    MkGatewayTool,
    MkRouteTool,
    MkVlanTool,
    RmGatewayTool,
    RmRouteTool,
    RmVlanTool,
    ToggleGatewayTool,
    ToggleRouteTool,
)
from opnsense_mcp.utils.api import OPNsenseClient, RequestError

VLAN_UUID = "vlan-1111"
GW_UUID = "gw-2222"
ROUTE_UUID = "rt-3333"

# A firewall always has interfaces, so "the device is gone" needs a real list.
OTHER_INTERFACES = [{"device": "ax1", "identifier": "wan"}]

# Captured rows. The last one is a device that no interface uses.
OVERVIEW = json.loads(
    (
        Path(__file__).parent
        / "fixtures/opnsense-26.7.3/interfaces_overview_export_min.json"
    ).read_text()
)["rows"]
UNASSIGNED = next(r for r in OVERVIEW if r["description"] == "Unassigned Interface")

VLAN_ROWS = {
    "rows": [
        {
            "uuid": VLAN_UUID,
            "if": "ax0",
            "tag": "2",
            "pcp": "0",
            "descr": "wired",
            "vlanif": "ax0_vlan2",
        }
    ],
    "total": 1,
}

# The firewall adds the interface name to the device of an assigned VLAN.
ASSIGNED_VLAN_ROWS = {
    "rows": [VLAN_ROWS["rows"][0] | {"vlanif": "ax0_vlan2 [VLAN2office]"}],
    "total": 1,
}
NO_VLANS = {"rows": [], "total": 0}
OTHER_ASSIGNMENTS = {"rows": [{"uuid": "wan", "if": "ax1"}], "total": 1}

GW_ROWS = {
    "rows": [
        {
            "uuid": GW_UUID,
            "name": "TRANSIT_INTERNAL",
            "interface": "opt2",
            "gateway": "172.31.0.2",
            "ipprotocol": "inet",
            "disabled": "0",
            "fargw": "1",
            "monitor_disable": "1",
            "descr": "fabric transit",
            # search_gateway mixes live status into the same row
            "status": "none",
            "stddev": "0.1",
            "current_latencyhigh": "500",
        }
    ],
    "total": 1,
}

ROUTE_ROWS = {
    "rows": [
        {
            "uuid": ROUTE_UUID,
            "network": "172.20.2.0/24",
            "gateway": "TRANSIT_INTERNAL",
            "descr": "wired via fabric",
            "enabled": "1",
        }
    ],
    "total": 1,
}

GET_GW = {
    "gateway_item": {
        "name": "TRANSIT_INTERNAL",
        "interface": {"opt2": {"selected": 1, "value": "VLAN2"}},
        "gateway": "172.31.0.2",
        "ipprotocol": {"inet": {"selected": 1, "value": "IPv4"}},
        "disabled": "0",
        "fargw": "1",
        "monitor_disable": "1",
        "priority": "255",
        "weight": "1",
        "descr": "fabric transit",
    }
}

GET_ROUTE = {
    "route": {
        "network": "172.20.2.0/24",
        "gateway": {"TRANSIT_INTERNAL": {"selected": 1, "value": "TRANSIT"}},
        "descr": "wired via fabric",
        "enabled": "1",
    }
}


def _client() -> OPNsenseClient:
    config = {"firewall_host": "192.0.2.1", "api_key": "k", "api_secret": "s"}
    with (
        patch.object(OPNsenseClient, "_detect_endpoint", return_value=None),
        patch("opnsense_mcp.utils.api.requests.Session") as sess_cls,
    ):
        sess_cls.side_effect = lambda: MagicMock()
        return OPNsenseClient(config)


def _stub(client: OPNsenseClient, responses: dict[str, Any]) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    async def fake(method: str, endpoint: str, **kwargs: Any) -> Any:
        calls.append({"endpoint": endpoint, "json": kwargs.get("json")})
        for key, value in responses.items():
            if key in endpoint:
                if isinstance(value, Exception):
                    raise value
                return value() if callable(value) else value
        return {"result": "saved", "uuid": "new-uuid"}

    client._make_request = AsyncMock(side_effect=fake)
    return calls


def _stub_vlan_delete(
    client: OPNsenseClient, responses: dict[str, Any]
) -> list[dict[str, Any]]:
    """Stub a firewall whose VLAN listing loses the row once it is deleted."""
    gone: list[bool] = []

    def delete() -> dict[str, Any]:
        gone.append(True)
        return {"result": "deleted"}

    return _stub(
        client,
        responses
        | {
            "vlan_settings/del_item": delete,
            "vlan_settings/search_item": lambda: NO_VLANS if gone else VLAN_ROWS,
            "assignment/search_item": OTHER_ASSIGNMENTS,
            "reconfigure": APPLY_OK,
        },
    )


# --- VLAN ------------------------------------------------------------------


@pytest.mark.asyncio
async def test_mk_vlan_uses_parent_and_tag() -> None:
    client = _client()
    calls = _stub(client, {"search_item": {"rows": [], "total": 0}})

    result = await MkVlanTool(client).execute(
        {"parent": "ax0", "tag": 900, "description": "INTERNAL transit"}
    )

    assert result["status"] == "success"
    payload = next(c for c in calls if "add_item" in c["endpoint"])["json"]["vlan"]
    assert payload["if"] == "ax0"
    assert payload["tag"] == "900"
    assert "vlanif" not in payload


@pytest.mark.asyncio
async def test_mk_vlan_reuses_an_existing_device() -> None:
    """Never delete and recreate: the device may already carry an assignment."""
    client = _client()
    calls = _stub(client, {"search_item": VLAN_ROWS})

    result = await MkVlanTool(client).execute({"parent": "ax0", "tag": 2})

    assert result["created"] is False
    assert result["uuid"] == VLAN_UUID
    assert not [c for c in calls if "add_item" in c["endpoint"]]


@pytest.mark.asyncio
async def test_rm_vlan_refuses_while_assigned() -> None:
    """Deleting an assigned device takes the interface with it."""
    client = _client()
    _stub(
        client,
        {
            "search_item": ASSIGNED_VLAN_ROWS,
            "overview/export": [{"device": "ax0_vlan2", "identifier": "opt2"}],
        },
    )
    tool = RmVlanTool(client)

    first = await tool.execute({"uuid": VLAN_UUID})
    result = await tool.execute(
        {"uuid": VLAN_UUID, "confirm": first.get("confirm_token", "x")}
    )

    assert result["status"] == "error"
    assert "assigned" in result["error"]


@pytest.mark.asyncio
async def test_rm_vlan_refuses_when_only_the_assignment_model_lists_it() -> None:
    """Overview can miss an assigned device; the assignment model cannot.

    The guard read overview only, so an empty overview let an assigned device
    be deleted, leaving a locked orphan interface.
    """
    client = _client()
    calls = _stub(
        client,
        {
            "assignment/search_item": {
                "rows": [
                    {
                        "uuid": "opt2",
                        "descr": "VLAN2office",
                        "if": "ax0_vlan2",
                        "lock": "1",
                    },
                    {"uuid": "wan", "descr": "WAN", "if": "ax1", "lock": "1"},
                ],
                "total": 2,
            },
            "search_item": ASSIGNED_VLAN_ROWS,
            "overview/export": OTHER_INTERFACES,
        },
    )

    result = await _confirmed(RmVlanTool(client), {"uuid": VLAN_UUID})

    assert result["status"] == "error"
    assert result["assigned_to"] == ["opt2"]
    assert not [c for c in calls if "del_item" in c["endpoint"]]


@pytest.mark.asyncio
async def test_rm_vlan_refuses_on_a_truncated_assignment_listing() -> None:
    """A page that does not hold every assignment cannot prove absence."""
    client = _client()
    calls = _stub(
        client,
        {
            "assignment/search_item": {
                "rows": [{"uuid": "wan", "if": "ax1"}],
                "total": 9000,
            },
            "search_item": VLAN_ROWS,
            "overview/export": OTHER_INTERFACES,
        },
    )

    result = await _confirmed(RmVlanTool(client), {"uuid": VLAN_UUID})

    assert result["status"] == "error"
    assert not [c for c in calls if "del_item" in c["endpoint"]]


@pytest.mark.asyncio
async def test_rm_vlan_stages_without_apply_by_default() -> None:
    """Delete stages; kernel VLAN devices stay until reconfigure."""
    client = _client()
    calls = _stub_vlan_delete(client, {"overview/export": OTHER_INTERFACES})

    result = await _confirmed(RmVlanTool(client), {"uuid": VLAN_UUID})

    assert result["status"] == "success"
    assert result["deleted"] is True
    assert result["applied"] is False
    assert not [c for c in calls if "reconfigure" in c["endpoint"]]


@pytest.mark.asyncio
async def test_rm_vlan_apply_posts_reconfigure() -> None:
    """apply=true is what tears the device down after del_item."""
    client = _client()
    calls = _stub_vlan_delete(client, {"overview/export": OTHER_INTERFACES})

    result = await _confirmed(RmVlanTool(client), {"uuid": VLAN_UUID, "apply": True})

    assert result["deleted"] is True
    assert result["applied"] is True
    assert [c for c in calls if "reconfigure" in c["endpoint"]]
    assert result["verified"] is True


@pytest.mark.asyncio
async def test_rm_vlan_reports_unverified_when_device_still_in_overview() -> None:
    """Reconfigure ok is not 'device gone' — overview still listing it fails verify."""
    client = _client()
    # First overview (guard): without the device, so delete proceeds. After apply, still listed.
    overviews = [
        OTHER_INTERFACES,
        [{"device": "ax0_vlan2", "identifier": "opt2"}],
    ]
    _stub_vlan_delete(client, {"overview/export": lambda: overviews.pop(0)})

    result = await _confirmed(RmVlanTool(client), {"uuid": VLAN_UUID, "apply": True})

    assert result["deleted"] is True
    assert result["applied"] is False
    assert result["verified"] is False
    assert "verify_error" in result


UNREAD = [[], {}, None, {"rows": []}, {"error": {"message": "x"}}, "<html>"]


@pytest.mark.parametrize(
    "answers",
    [
        {"vlan_settings/search_item": {"rows": [{"uuid": VLAN_UUID, "tag": "2"}]}},
        {"assignment/search_item": {}},
        {"assignment/search_item": {"rows": None}},
        {"assignment/search_item": {"rows": [{"uuid": "opt2"}]}},
    ],
)
async def test_rm_vlan_refuses_when_the_assignment_cannot_be_checked(
    answers: dict[str, Any],
) -> None:
    client = _client()
    rest = {"search_item": VLAN_ROWS, "overview/export": OTHER_INTERFACES}
    calls = _stub(client, answers | rest)

    result = await _confirmed(RmVlanTool(client), {"uuid": VLAN_UUID})

    assert result["status"] == "error"
    assert not [c for c in calls if "del_item" in c["endpoint"]]


@pytest.mark.parametrize("unread", UNREAD)
async def test_rm_vlan_refuses_when_the_overview_is_no_list(unread: Any) -> None:
    """The second check did not run, so it cannot have passed."""
    client = _client()
    calls = _stub(client, {"search_item": VLAN_ROWS, "overview/export": unread})

    result = await _confirmed(RmVlanTool(client), {"uuid": VLAN_UUID, "apply": True})

    assert result["status"] == "error"
    assert not [c for c in calls if "del_item" in c["endpoint"]]


@pytest.mark.parametrize("unread", UNREAD)
async def test_rm_vlan_does_not_verify_against_an_unread_overview(unread: Any) -> None:
    """An answer without interfaces does not show that the device is gone."""
    client = _client()
    overviews = [OTHER_INTERFACES, unread]

    _stub_vlan_delete(client, {"overview/export": lambda: overviews.pop(0)})

    result = await _confirmed(RmVlanTool(client), {"uuid": VLAN_UUID, "apply": True})

    assert overviews == []
    assert result["deleted"] is True
    assert result["applied"] is False
    assert result["verified"] is False


async def test_rm_vlan_deletes_an_unassigned_device() -> None:
    """The overview lists unassigned devices too, with an empty identifier."""
    client = _client()
    overviews = [[*OVERVIEW, UNASSIGNED | {"device": "ax0_vlan2"}], OVERVIEW]
    calls = _stub_vlan_delete(client, {"overview/export": lambda: overviews.pop(0)})

    result = await _confirmed(RmVlanTool(client), {"uuid": VLAN_UUID, "apply": True})

    assert result["status"] == "success"
    assert result["deleted"] is True
    assert result["verified"] is True
    assert [c for c in calls if "del_item" in c["endpoint"]]


async def test_rm_vlan_is_not_applied_while_the_unassigned_device_stays() -> None:
    client = _client()
    overview = [*OVERVIEW, UNASSIGNED | {"device": "ax0_vlan2"}]
    _stub_vlan_delete(client, {"overview/export": overview})

    result = await _confirmed(RmVlanTool(client), {"uuid": VLAN_UUID, "apply": True})

    assert result["deleted"] is True
    assert result["applied"] is False
    assert result["verified"] is False


@pytest.mark.parametrize(
    "rows",
    [
        [UNASSIGNED | {"device": "ax0_vlan2", "identifier": "opt2"}],
        [
            UNASSIGNED | {"device": "ax0_vlan2"},
            {"device": "ax0_vlan2", "identifier": "opt2"},
        ],
        [{"device": "ax0_vlan2", "description": "Unassigned Interface"}],
        [{"device": "ax0_vlan2", "identifier": None}],
        [{"device": "ax0_vlan2", "identifier": {"opt2": {"selected": 1}}}],
        {"opt2": {"device": "ax0_vlan2"}},
    ],
)
async def test_rm_vlan_refuses_unless_the_identifier_is_empty(rows: Any) -> None:
    """Only an empty identifier says unassigned; a missing one says nothing."""
    client = _client()
    calls = _stub_vlan_delete(client, {"overview/export": rows})

    result = await _confirmed(RmVlanTool(client), {"uuid": VLAN_UUID})

    assert result["status"] == "error"
    assert result["assigned_to"]
    assert all(result["assigned_to"])
    assert not [c for c in calls if "del_item" in c["endpoint"]]


@pytest.mark.parametrize("answer", [{}, [], {"result": "not found"}])
async def test_rm_vlan_is_an_error_while_the_vlan_is_still_listed(answer: Any) -> None:
    """An HTTP 200 answer does not show that the row is gone."""
    client = _client()
    calls = _stub(
        client,
        {
            "del_item": answer,
            "vlan_settings/search_item": VLAN_ROWS,
            "assignment/search_item": OTHER_ASSIGNMENTS,
            "overview/export": OTHER_INTERFACES,
        },
    )

    result = await _confirmed(RmVlanTool(client), {"uuid": VLAN_UUID, "apply": True})

    assert result["status"] == "error"
    assert result["deleted"] is False
    assert not [c for c in calls if "reconfigure" in c["endpoint"]]


@pytest.mark.parametrize(
    "unread",
    [
        *UNREAD,
        {"rows": [], "total": 3},
        {"rows": [{"tag": "2"}], "total": 1},
        RequestError("timed out"),
    ],
)
async def test_rm_vlan_does_not_claim_a_delete_it_could_not_read(unread: Any) -> None:
    client = _client()
    listings = [VLAN_ROWS, unread]

    def listing() -> Any:
        answer = listings.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    calls = _stub(
        client,
        {
            "vlan_settings/search_item": listing,
            "assignment/search_item": OTHER_ASSIGNMENTS,
            "overview/export": OTHER_INTERFACES,
        },
    )

    result = await _confirmed(RmVlanTool(client), {"uuid": VLAN_UUID, "apply": True})

    assert listings == []
    assert result["status"] == "error"
    assert result["verified"] is False
    assert "deleted" not in result
    assert not [c for c in calls if "reconfigure" in c["endpoint"]]


@pytest.mark.asyncio
async def test_list_vlans_projects_fields() -> None:
    client = _client()
    _stub(client, {"search_item": VLAN_ROWS})

    result = await ListVlansTool(client).execute({})

    assert result["vlans"][0]["parent"] == "ax0"
    assert result["vlans"][0]["tag"] == "2"


# --- gateways --------------------------------------------------------------


@pytest.mark.asyncio
async def test_mk_gateway_writes_disabled_not_enabled() -> None:
    """The gateway model has no `enabled` field."""
    client = _client()
    calls = _stub(client, {"search_gateway": {"rows": [], "total": 0}})

    await MkGatewayTool(client).execute(
        {
            "name": "TRANSIT_INTERNAL",
            "interface": "opt2",
            "gateway": "172.31.0.2",
            "far_gateway": True,
            "monitor_disable": True,
        }
    )

    payload = next(c for c in calls if "add_gateway" in c["endpoint"])["json"][
        "gateway_item"
    ]
    assert payload["disabled"] == "0"
    assert "enabled" not in payload
    assert payload["fargw"] == "1"
    assert payload["monitor_disable"] == "1"


@pytest.mark.asyncio
async def test_mk_gateway_is_idempotent_on_interface_and_address() -> None:
    client = _client()
    calls = _stub(client, {"search_gateway": GW_ROWS})

    result = await MkGatewayTool(client).execute(
        {"name": "OTHER", "interface": "opt2", "gateway": "172.31.0.2"}
    )

    assert result["created"] is False
    assert not [c for c in calls if "add_gateway" in c["endpoint"]]


@pytest.mark.asyncio
async def test_mk_gateway_refuses_an_ipv6_scope_id() -> None:
    client = _client()
    calls = _stub(client, {"search_gateway": {"rows": [], "total": 0}})

    result = await MkGatewayTool(client).execute(
        {
            "name": "SCOPED",
            "interface": "opt2",
            "gateway": "fe80::1%$(reboot)",
            "ipprotocol": "inet6",
        }
    )

    assert result["status"] == "error"
    assert not [c for c in calls if "add_gateway" in c["endpoint"]]


@pytest.mark.asyncio
async def test_list_gateways_separates_config_from_status() -> None:
    """One row carries both; a caller reading it as config gets 44 fields."""
    client = _client()
    _stub(client, {"search_gateway": GW_ROWS})

    result = await ListGatewaysTool(client).execute({})

    gw = result["gateways"][0]
    assert gw["gateway"] == "172.31.0.2"
    assert gw["disabled"] == "0"
    assert "current_latencyhigh" not in gw
    assert "stddev" not in gw


@pytest.mark.asyncio
async def test_toggle_gateway_disables_by_writing_disabled_true() -> None:
    """enabled=False must become disabled=1, not disabled=0."""
    client = _client()
    calls = _stub(client, {"get_gateway": GET_GW, "search_gateway": GW_ROWS})

    result = await ToggleGatewayTool(client).execute(
        {"uuid": GW_UUID, "enabled": False}
    )

    assert result["status"] == "success"
    payload = next(c for c in calls if "set_gateway" in c["endpoint"])["json"][
        "gateway_item"
    ]
    assert payload["disabled"] == "1"


@pytest.mark.asyncio
async def test_toggle_gateway_enables_by_writing_disabled_false() -> None:
    client = _client()
    calls = _stub(client, {"get_gateway": GET_GW, "search_gateway": GW_ROWS})

    await ToggleGatewayTool(client).execute({"uuid": GW_UUID, "enabled": True})

    payload = next(c for c in calls if "set_gateway" in c["endpoint"])["json"][
        "gateway_item"
    ]
    assert payload["disabled"] == "0"


@pytest.mark.asyncio
async def test_toggle_gateway_preserves_other_fields() -> None:
    client = _client()
    calls = _stub(client, {"get_gateway": GET_GW, "search_gateway": GW_ROWS})

    await ToggleGatewayTool(client).execute({"uuid": GW_UUID, "enabled": False})

    payload = next(c for c in calls if "set_gateway" in c["endpoint"])["json"][
        "gateway_item"
    ]
    assert payload["fargw"] == "1"
    assert payload["monitor_disable"] == "1"
    assert payload["gateway"] == "172.31.0.2"


# --- routes ----------------------------------------------------------------


@pytest.mark.asyncio
async def test_mk_route_writes_enabled_not_disabled() -> None:
    """The route model has no `disabled` field; the docs are wrong about this."""
    client = _client()
    calls = _stub(client, {"searchroute": {"rows": [], "total": 0}})

    await MkRouteTool(client).execute(
        {"network": "172.20.2.0/24", "gateway": "TRANSIT_INTERNAL"}
    )

    payload = next(c for c in calls if "addroute" in c["endpoint"])["json"]["route"]
    assert payload["enabled"] == "1"
    assert "disabled" not in payload


@pytest.mark.asyncio
async def test_toggle_route_disables_by_writing_enabled_false() -> None:
    """Opposite sense to the gateway, on purpose."""
    client = _client()
    calls = _stub(client, {"getroute": GET_ROUTE, "searchroute": ROUTE_ROWS})

    await ToggleRouteTool(client).execute({"uuid": ROUTE_UUID, "enabled": False})

    payload = next(c for c in calls if "setroute" in c["endpoint"])["json"]["route"]
    assert payload["enabled"] == "0"
    assert "disabled" not in payload


@pytest.mark.asyncio
async def test_mk_route_is_idempotent_on_network_and_gateway() -> None:
    client = _client()
    calls = _stub(client, {"searchroute": ROUTE_ROWS})

    result = await MkRouteTool(client).execute(
        {"network": "172.20.2.0/24", "gateway": "TRANSIT_INTERNAL"}
    )

    assert result["created"] is False
    assert not [c for c in calls if "addroute" in c["endpoint"]]


@pytest.mark.asyncio
async def test_mk_route_rejects_a_malformed_network() -> None:
    client = _client()
    _stub(client, {"searchroute": {"rows": [], "total": 0}})

    result = await MkRouteTool(client).execute(
        {"network": "not-a-network", "gateway": "TRANSIT_INTERNAL"}
    )

    assert result["status"] == "error"
    assert "network" in result["error"]


@pytest.mark.asyncio
async def test_route_delete_needs_confirmation() -> None:
    client = _client()
    _stub(client, {"searchroute": ROUTE_ROWS})

    result = await RmRouteTool(client).execute({"uuid": ROUTE_UUID})

    assert result["status"] == "confirmation_required"


@pytest.mark.asyncio
async def test_list_routes_projects_fields() -> None:
    client = _client()
    _stub(client, {"searchroute": ROUTE_ROWS})

    result = await ListRoutesTool(client).execute({})

    assert result["routes"][0]["network"] == "172.20.2.0/24"
    assert result["routes"][0]["enabled"] == "1"


# --- staging ---------------------------------------------------------------


@pytest.mark.asyncio
async def test_routing_writes_stage_by_default() -> None:
    """Reconfiguring routes mid-change can drop the path being worked over."""
    client = _client()
    calls = _stub(client, {"searchroute": {"rows": [], "total": 0}})

    result = await MkRouteTool(client).execute(
        {"network": "172.20.2.0/24", "gateway": "TRANSIT_INTERNAL"}
    )

    assert not [c for c in calls if "reconfigure" in c["endpoint"]]
    assert result["applied"] is False


# --- applying --------------------------------------------------------------
#
# `reconfigure` answers a `{"status": ...}` document. A configd refusal comes
# back as HTTP 200 with a status the client does not raise on, so a tool that
# only counted the call as having been made reported every refusal as applied.
# Each case below returns exactly that: not an exception, not
# `{"result": "failed"}`, but a 200 whose body says the apply did not happen.

APPLY_REFUSED = {"status": "failed"}
APPLY_OK = {"status": "ok"}


async def _confirmed(tool: Any, params: dict[str, Any]) -> dict[str, Any]:
    """Run a delete twice, feeding back the token the first call issued."""
    first = await tool.execute(params)
    assert first["status"] == "confirmation_required"
    return await tool.execute({**params, "confirm": first["confirm_token"]})


async def _run_mk_vlan(client: OPNsenseClient) -> dict[str, Any]:
    return await MkVlanTool(client).execute(
        {"parent": "ax0", "tag": 900, "apply": True}
    )


async def _run_mk_gateway(client: OPNsenseClient) -> dict[str, Any]:
    return await MkGatewayTool(client).execute(
        {
            "name": "TRANSIT_NEW",
            "interface": "opt3",
            "gateway": "172.31.9.2",
            "apply": True,
        }
    )


async def _run_toggle_gateway(client: OPNsenseClient) -> dict[str, Any]:
    return await ToggleGatewayTool(client).execute(
        {"uuid": GW_UUID, "enabled": False, "apply": True}
    )


async def _run_mk_route(client: OPNsenseClient) -> dict[str, Any]:
    return await MkRouteTool(client).execute(
        {"network": "172.20.9.0/24", "gateway": "TRANSIT_INTERNAL", "apply": True}
    )


async def _run_toggle_route(client: OPNsenseClient) -> dict[str, Any]:
    return await ToggleRouteTool(client).execute(
        {"uuid": ROUTE_UUID, "enabled": False, "apply": True}
    )


async def _run_rm_route(client: OPNsenseClient) -> dict[str, Any]:
    return await _confirmed(RmRouteTool(client), {"uuid": ROUTE_UUID, "apply": True})


async def _run_rm_gateway(client: OPNsenseClient) -> dict[str, Any]:
    return await _confirmed(RmGatewayTool(client), {"uuid": GW_UUID, "apply": True})


EMPTY = {"rows": [], "total": 0}


def _sequence(*values: Any) -> Any:
    """Return successive stub responses for repeated reads of one endpoint."""
    remaining = iter(values)
    return lambda: next(remaining)


def _mk_vlan_reads(state: str) -> dict[str, Any]:
    if state == "verified":
        created = {
            "rows": [{"uuid": "new-uuid", "if": "ax0", "tag": "900"}],
            "total": 1,
        }
        return {"search_item": _sequence(EMPTY, created)}
    return {"search_item": EMPTY}


def _mk_gateway_reads(state: str) -> dict[str, Any]:
    if state == "verified":
        created = {
            "rows": [
                {
                    "uuid": "new-uuid",
                    "interface": "opt3",
                    "gateway": "172.31.9.2",
                }
            ],
            "total": 1,
        }
        return {"search_gateway": _sequence(EMPTY, created)}
    return {"search_gateway": EMPTY}


def _toggle_gateway_reads(state: str) -> dict[str, Any]:
    rows = {
        "rows": [
            dict(GW_ROWS["rows"][0], disabled="1" if state == "verified" else "0")
        ],
        "total": 1,
    }
    return {"get_gateway": GET_GW, "search_gateway": rows}


def _mk_route_reads(state: str) -> dict[str, Any]:
    if state == "verified":
        created = {
            "rows": [
                {
                    "uuid": "new-uuid",
                    "network": "172.20.9.0/24",
                    "gateway": "TRANSIT_INTERNAL",
                    "enabled": "1",
                }
            ],
            "total": 1,
        }
        return {"searchroute": _sequence(EMPTY, created)}
    return {"searchroute": EMPTY}


def _toggle_route_reads(state: str) -> dict[str, Any]:
    rows = {
        "rows": [
            dict(ROUTE_ROWS["rows"][0], enabled="0" if state == "verified" else "1")
        ],
        "total": 1,
    }
    return {"getroute": GET_ROUTE, "searchroute": rows}


def _rm_route_reads(state: str) -> dict[str, Any]:
    return {"searchroute": EMPTY if state == "verified" else ROUTE_ROWS}


def _rm_gateway_reads(state: str) -> dict[str, Any]:
    return {"search_gateway": EMPTY if state == "verified" else GW_ROWS}


# site -> (what to run, fresh read fixtures, and a field proving the write itself
# landed even when apply or verification fails)
APPLY_SITES = [
    ("mk_vlan", _run_mk_vlan, _mk_vlan_reads, ("created", True)),
    ("mk_gateway", _run_mk_gateway, _mk_gateway_reads, ("created", True)),
    (
        "toggle_gateway",
        _run_toggle_gateway,
        _toggle_gateway_reads,
        ("enabled", False),
    ),
    ("mk_route", _run_mk_route, _mk_route_reads, ("created", True)),
    ("toggle_route", _run_toggle_route, _toggle_route_reads, ("enabled", False)),
    ("rm_route", _run_rm_route, _rm_route_reads, ("deleted", True)),
    ("rm_gateway", _run_rm_gateway, _rm_gateway_reads, ("deleted", True)),
]


@pytest.mark.parametrize(
    ("site", "run", "read_fixture", "wrote"),
    APPLY_SITES,
    ids=[case[0] for case in APPLY_SITES],
)
@pytest.mark.asyncio
async def test_a_refused_reconfigure_is_reported_as_not_applied(
    site: str,
    run: Any,
    read_fixture: Any,
    wrote: tuple[str, bool],
) -> None:
    """The write happened; the apply did not. Both must be said, separately.

    Reporting this as a write failure inverts the truth for a delete: the
    record is gone and the caller is told it is not, so the natural next move
    is to try again.
    """
    client = _client()
    calls = _stub(client, {**read_fixture("stale"), "reconfigure": APPLY_REFUSED})

    result = await run(client)

    assert [c for c in calls if "reconfigure" in c["endpoint"]], (
        f"{site} never called reconfigure"
    )
    assert result["status"] == "success"
    assert result[wrote[0]] is wrote[1]
    assert result["applied"] is False
    assert "apply_error" in result
    assert "error" not in result


@pytest.mark.parametrize(
    ("site", "run", "read_fixture", "wrote"),
    APPLY_SITES,
    ids=[case[0] for case in APPLY_SITES],
)
@pytest.mark.asyncio
async def test_an_accepted_reconfigure_is_reported_as_applied(
    site: str,
    run: Any,
    read_fixture: Any,
    wrote: tuple[str, bool],
) -> None:
    """The counterpart: `applied` is not hardcoded false."""
    client = _client()
    _stub(client, {**read_fixture("verified"), "reconfigure": APPLY_OK})

    result = await run(client)

    assert result["status"] == "success"
    assert result["applied"] is True
    assert result["verified"] is True
    assert "apply_error" not in result


@pytest.mark.parametrize(
    ("site", "run", "read_fixture", "wrote"),
    APPLY_SITES,
    ids=[case[0] for case in APPLY_SITES],
)
@pytest.mark.asyncio
async def test_an_accepted_reconfigure_with_stale_state_is_not_applied(
    site: str,
    run: Any,
    read_fixture: Any,
    wrote: tuple[str, bool],
) -> None:
    """An accepted configd request does not prove the requested state landed."""
    client = _client()
    _stub(client, {**read_fixture("stale"), "reconfigure": APPLY_OK})

    result = await run(client)

    assert result["status"] == "success"
    assert result[wrote[0]] is wrote[1]
    assert result["applied"] is False
    assert result["verified"] is False
    assert "verify_error" in result


@pytest.mark.parametrize(
    ("site", "run", "read_fixture", "wrote"),
    APPLY_SITES,
    ids=[case[0] for case in APPLY_SITES],
)
@pytest.mark.asyncio
async def test_a_reconfigure_that_never_answers_is_not_applied(
    site: str,
    run: Any,
    read_fixture: Any,
    wrote: tuple[str, bool],
) -> None:
    """A transport failure applying is also not a write failure."""
    client = _client()
    _stub(
        client,
        {
            **read_fixture("stale"),
            "reconfigure": RequestError("configd timed out"),
        },
    )

    result = await run(client)

    assert result["status"] == "success"
    assert result["applied"] is False
    assert "apply_error" in result
