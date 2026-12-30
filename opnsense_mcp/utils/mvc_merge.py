"""Read-merge-write helpers for OPNsense MVC ``get*`` / ``set*`` round-trips.

OPNsense MVC models render a node differently on read and write:

* enum fields come back as ``{option: {"selected": 0|1, "value": "label"}}`` but
  are written as the bare option key (comma-joined when multi-select);
* keys prefixed with ``%`` are resolved display labels (``"This Firewall"``)
  and must never be posted back;
* scalars come back as strings (``"1"`` / ``"0"`` / ``""``).

These helpers fetch the node, overlay the caller's changes, and write every
remaining field back. For an endpoint built on the stock ``setBase``, that is
not required: ``BaseField::setNodes`` touches only the keys it is sent, so an
omitted field keeps its stored value (read in the 26.7 sources). It is also not
lossless, because a stored option that is no longer valid reads as unselected
and is written back blank. The traffic shaper therefore posts changed fields
only; see :mod:`opnsense_mcp.utils.shaper_serialize`. Controllers that override
the setter have not been checked.

No I/O; no OPNsense API calls.
"""

from __future__ import annotations

from typing import Any

from opnsense_mcp.utils.shaper_normalize import parse_boolish

DISPLAY_PREFIX = "%"


def is_enum_field(value: Any) -> bool:
    """Return True when *value* is an MVC enum object.

    Every option of a real enum carries a ``selected`` flag. Testing only for a
    dict of dicts also matched a parent node's embedded child collections, such
    as quagga/bgp's ``neighbors`` and ``routemaps``, which are separate
    resources with their own endpoints. Posting one back rejects the whole
    write with a 500.
    """
    if not isinstance(value, dict) or not value:
        return False
    return all(isinstance(meta, dict) and "selected" in meta for meta in value.values())


def is_child_collection(value: Any) -> bool:
    """Return True when *value* is an embedded child resource, not a field.

    Anything dict-shaped that is not an enum: the node's own sub-resources,
    which must be left out of a ``set*`` payload entirely.
    """
    return isinstance(value, dict) and not is_enum_field(value)


def selected_keys(field: dict[str, Any]) -> str:
    """Return the selected option key(s), comma-joined for multi-select.

    Empty string when nothing is selected, which is what OPNsense expects for
    an unset optional enum.
    """
    return ",".join(
        key
        for key, meta in field.items()
        if isinstance(meta, dict) and parse_boolish(meta.get("selected"))
    )


def _scalar(value: Any) -> str:
    """Render one scalar the way a ``set*`` POST expects it."""
    if isinstance(value, bool):
        return "1" if value else "0"
    return str(value)


def scalar_or_list(key: str, value: Any) -> str:
    """Render a field value, comma-joining a list as a multi-select is written.

    PHP's ``json_encode`` sends an empty array as ``[]``, so an enum whose
    model has no options at all (no firewall categories defined) arrives as a
    list instead of an option map. ``str([])`` posted ``"[]"``, which setRule
    rejects with "Related category not found". A list of anything but scalars
    has no write form; posting its Python repr would corrupt the field, so it
    is refused before the write.

    Raises:
        ValueError: *value* is a list containing a dict or list.
    """
    if not isinstance(value, list):
        return _scalar(value)
    if any(isinstance(item, (dict, list)) for item in value):
        raise ValueError(
            f"field {key!r} holds a list of non-scalars; no set* form exists"
        )
    return ",".join(_scalar(item) for item in value)


def flatten_mvc_node(node: dict[str, Any]) -> dict[str, str]:
    """Collapse a ``get*`` node into the flat form a ``set*`` POST expects.

    Drops ``%``-prefixed display fields and embedded child collections,
    collapses enum objects to their selected key(s), comma-joins lists, and
    stringifies scalars.
    """
    flat: dict[str, str] = {}
    for key, value in node.items():
        if key.startswith(DISPLAY_PREFIX):
            continue
        if is_child_collection(value):
            # A sub-resource with its own endpoints. Sending it back rejects
            # the write, so it is dropped rather than stringified.
            continue
        if is_enum_field(value):
            flat[key] = selected_keys(value)
        elif value is None:
            flat[key] = ""
        else:
            flat[key] = scalar_or_list(key, value)
    return flat


def merge_for_set(node: dict[str, Any], overrides: dict[str, Any]) -> dict[str, str]:
    """Flatten *node* and overlay *overrides*, preserving every other field."""
    flat = flatten_mvc_node(node)
    for key, value in overrides.items():
        if value is None:
            continue
        flat[key] = scalar_or_list(key, value)
    return flat
