"""Which firewall a shaper snapshot came from, told by its network cards.

A host name or address will not do: one firewall can be reached under several,
and two can share the default name. The hardware addresses of the cards stay
through an upgrade, a rename and a restored configuration. One card in common is
enough, so that a card can be replaced or added.

A snapshot keeps a hash per card, salted with its own id, as the addresses
themselves were not in it before. That hides them from a reader's eye, not from
someone who tries every address. They are never logged or put in an answer.
"""

from __future__ import annotations

import re
from typing import Any

from opnsense_mcp.utils.api import APIError
from opnsense_mcp.utils.shaper_snapshot_store import card_marks

# The privilege "Status: Interfaces", which interface_list needs as well.
INTERFACES = "/api/interfaces/overview/interfaces_info"

SAME = "this_firewall"
OTHER = "other_firewall"
UNKNOWN = "unknown"

_MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")


def _hides_its_address(row: dict[str, Any]) -> bool:
    """Whether the card has a spoofed address and does not tell the real one."""
    config = row.get("config")
    spoofed = isinstance(config, dict) and config.get("spoofmac")
    hardware = str(row.get("macaddr_hw") or "").lower()
    return bool(spoofed) and hardware in ("", str(row.get("macaddr")).lower())


async def read_cards(client: Any) -> set[str]:
    """The hardware addresses of the firewall's network cards.

    Empty when they cannot all be read, since the one left out may be the only
    one that is still the same. Neither a write that takes a snapshot nor a
    restore may fail over this, so nothing is raised.
    """
    try:
        answer = await client._make_request("GET", INTERFACES)
    except (APIError, TimeoutError, ValueError):
        return set()
    rows = answer.get("rows") if isinstance(answer, dict) else None
    if not isinstance(rows, list) or str(answer.get("total")) != str(len(rows)):
        return set()
    physical = [
        row for row in rows if isinstance(row, dict) and row.get("is_physical") is True
    ]
    if any(_hides_its_address(row) for row in physical):
        return set()
    found = {
        str(row.get("macaddr_hw") or row.get("macaddr") or "").lower()
        for row in physical
    }
    return {card for card in found if _MAC.fullmatch(card)} - {"00:00:00:00:00:00"}


def snapshot_origin(snapshot: dict[str, Any], cards: set[str]) -> tuple[str, str]:
    """Whether *snapshot* is of the firewall with *cards*, and why if not known."""
    recorded = snapshot.get("firewall")
    if not recorded:
        return UNKNOWN, "the snapshot does not record it"
    if not cards:
        return UNKNOWN, "the network cards of this firewall could not be read"
    if set(recorded).isdisjoint(card_marks(snapshot["snapshot_id"], cards)):
        return OTHER, ""
    return SAME, ""
