"""Read a whole ``search_item`` listing, and prove a delete with one."""

from __future__ import annotations

import logging
from typing import Any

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


async def unproven_delete(
    client: Any, endpoint: str, what: str, uuid: str
) -> dict[str, Any] | None:
    """Return None when a fresh listing shows ``uuid`` gone, else the error result.

    An HTTP 200 answer to the delete, even an empty one, is no proof.
    """
    try:
        rows = await read_listing(client, endpoint, what, "uuid")
    except Exception as exc:  # noqa: BLE001
        logger.warning("Delete sent but not verified: %s", exc)
        return {
            "status": "error",
            "uuid": uuid,
            "verified": False,
            "applied": False,
            "error": (
                f"the delete was sent, but its result is unknown: {exc}. "
                f"List the {what} before trying again."
            ),
        }
    if any(row["uuid"] == uuid for row in rows):
        return {
            "status": "error",
            "uuid": uuid,
            "deleted": False,
            "applied": False,
            "error": f"the firewall still lists {uuid} after the delete",
        }
    return None
