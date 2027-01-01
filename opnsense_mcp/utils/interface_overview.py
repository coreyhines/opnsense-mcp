"""Read the answer of the interface overview."""

from __future__ import annotations

from typing import Any


def overview_entries(response: Any) -> list[dict[str, Any]]:
    """Rows of ``/api/interfaces/overview/export``, or ValueError.

    The firewall sends a list; a dict keyed by interface is accepted too. A
    firewall always has interfaces, so an answer without any was not a read,
    and "not in it" proves nothing.
    """
    if isinstance(response, dict):
        pairs = list(response.items())
    elif isinstance(response, list):
        pairs = [("", row) for row in response]
    else:
        pairs = []
    # A real row names itself; an error object in a dict does not.
    entries = [
        {"identifier": key, **row}
        for key, row in pairs
        if isinstance(row, dict) and (row.get("device") or row.get("identifier"))
    ]
    if not entries:
        raise ValueError("the firewall's interface overview lists no interfaces")
    return entries
