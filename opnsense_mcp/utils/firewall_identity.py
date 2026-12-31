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


def _card_address(row: Any) -> str:
    """The hardware address of a network card, or "" when *row* has none to use."""
    if not isinstance(row, dict) or row.get("is_physical") is not True:
        return ""
    current = str(row.get("macaddr") or "").lower()
    hardware = str(row.get("macaddr_hw") or current).lower()
    config = row.get("config")
    spoofed = isinstance(config, dict) and config.get("spoofmac")
    # Not every driver reports the address below a spoofed one, and a spoofed
    # address is a setting that can change or be copied.
    if spoofed and hardware == current:
        return ""
    if not _MAC.fullmatch(hardware) or hardware == "00:00:00:00:00:00":
        return ""
    return hardware


async def read_cards(client: Any) -> set[str]:
    """The hardware addresses of the firewall's network cards.

    Empty when they cannot be read: neither a write that takes a snapshot nor a
    restore may fail over this.
    """
    try:
        answer = await client._make_request("GET", INTERFACES)
    except (APIError, TimeoutError, ValueError):
        return set()
    rows = answer.get("rows") if isinstance(answer, dict) else None
    # Part of the list could miss the one card that is still the same.
    if not isinstance(rows, list) or str(answer.get("total")) != str(len(rows)):
        return set()
    return {address for row in rows if (address := _card_address(row))}


async def snapshot_origin(client: Any, snapshot: dict[str, Any]) -> tuple[str, str]:
    """Whether *snapshot* is of this firewall, and why when that is not known."""
    recorded = snapshot.get("firewall")
    if not recorded:
        return UNKNOWN, "the snapshot does not record it"
    cards = await read_cards(client)
    if not cards:
        return UNKNOWN, "the network cards of this firewall could not be read"
    if set(recorded).isdisjoint(card_marks(snapshot["snapshot_id"], cards)):
        return OTHER, ""
    return SAME, ""
