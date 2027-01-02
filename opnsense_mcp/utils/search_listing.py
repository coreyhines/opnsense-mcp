"""Read whole ``search_item`` listings, and delete an interface device safely."""

from __future__ import annotations

import logging
from typing import Any

from opnsense_mcp.utils.interface_overview import overview_entries

ASSIGNMENT_SEARCH = "/api/interfaces/assignment/search_item"
INTERFACE_OVERVIEW = "/api/interfaces/overview/export"

logger = logging.getLogger(__name__)


async def read_listing(
    client: Any, endpoint: str, what: str, key: str
) -> list[dict[str, Any]]:
    """Every row of a search endpoint, or ValueError.

    The firewall sends ``{"rows": [...], "total": n}``, and ``{"rows": [],
    "total": 0}`` when there is nothing to list. Any other answer was not a
    read, and "not in it" proves nothing. ``key`` is the field that the caller
    compares: a row without it cannot be ruled out.
    """
    data = await client._make_request(
        "POST", endpoint, json={"current": 1, "rowCount": 5000}
    )
    rows = data.get("rows") if isinstance(data, dict) else None
    if not isinstance(rows, list) or not all(
        isinstance(row, dict) and isinstance(row.get(key), str) for row in rows
    ):
        raise ValueError(f"the {what} could not be read: unknown answer")
    if str(data.get("total")) != str(len(rows)):
        raise ValueError(
            f"the listing of {what} is truncated or incomplete "
            f"({len(rows)} rows, total {data.get('total')})"
        )
    return rows


async def refuse_if_assigned(client: Any, device: str) -> dict[str, Any] | None:
    """Return the error result while an interface uses ``device``, else None.

    Raises when either source cannot be read. Both are needed: the overview
    lists only devices that exist on the system, and the assignment listing
    leaves out an interface whose removal is not applied yet, while config.xml
    still assigns it.
    """
    rows = await read_listing(client, ASSIGNMENT_SEARCH, "interface assignments", "if")
    holders = [str(row.get("uuid") or "unknown") for row in rows if row["if"] == device]
    if not holders:
        overview = await client._make_request("GET", INTERFACE_OVERVIEW)
        # An empty identifier is how the overview lists an unassigned device.
        # A missing or odd one proves nothing, so it refuses.
        holders = [
            str(entry.get("identifier") or "unknown")
            for entry in overview_entries(overview)
            if entry.get("device") == device and entry.get("identifier") != ""
        ]
    if not holders:
        return None
    return {
        "status": "error",
        "error": (
            f"{device} is assigned to interface {', '.join(holders)}. Deleting it "
            f"would leave that interface without a device. Unassign it first "
            f"(clear the interface's lock if it has one) and apply the interface "
            f"change: an unassign that is not applied yet still counts."
        ),
        "assigned_to": holders,
    }


async def delete_device(
    client: Any, delete: str, search: str, what: str, uuid: str
) -> dict[str, Any] | None:
    """Post the delete. None when it is proven and may be applied, else the result.

    An HTTP 200 answer, even an empty one, does not prove a delete, and a
    timeout does not disprove one. A fresh listing decides in both cases.
    """
    failure = ""
    try:
        answer = await client._make_request("POST", delete, call_class="write", json={})
    except Exception as exc:  # noqa: BLE001
        logger.warning("The delete request failed: %s", exc)
        failure = str(exc) or type(exc).__name__
    else:
        if isinstance(answer, dict) and answer.get("result") == "not found":
            return {
                "status": "error",
                "uuid": uuid,
                "deleted": False,
                "applied": False,
                "error": (
                    f"{uuid} is not among the {what}. It may already be gone, or "
                    f"the uuid came from an older listing."
                ),
            }

    sent = (
        f"the delete request failed ({failure})" if failure else "the delete was sent"
    )
    try:
        rows = await read_listing(client, search, what, "uuid")
    except Exception as exc:  # noqa: BLE001
        logger.warning("Delete sent but not verified: %s", exc)
        return {
            "status": "error",
            "uuid": uuid,
            "verified": False,
            "applied": False,
            "error": (
                f"{sent}, and it is unknown whether {uuid} is gone: {exc}. "
                f"List the {what} before trying again."
            ),
        }
    if any(row["uuid"] == uuid for row in rows):
        return {
            "status": "error",
            "uuid": uuid,
            "deleted": False,
            "applied": False,
            "error": (
                f"{sent}, and the firewall still lists {uuid}. "
                f"List the {what} again before trying again."
            ),
        }
    if failure:
        return {
            "status": "success",
            "uuid": uuid,
            "deleted": True,
            "applied": False,
            "delete_error": failure,
            "note": (
                f"The delete request failed, but {uuid} is gone from the {what}. "
                f"The change was not applied, also when apply was asked for."
            ),
        }
    return None
