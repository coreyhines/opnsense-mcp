"""OPNsense's traffic shaper model, read from the fixture made from its XML."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

FIXTURE = (
    Path(__file__).parent / "fixtures" / "opnsense-26.7.11" / "traffic_shaper_model.xml"
)


@dataclass(frozen=True)
class ModelField:
    """One field as the model declares it. ``options`` never lists the blank."""

    type: str
    required: bool
    default: str
    minimum: int | None
    maximum: int | None
    options: tuple[str, ...]
    multiple: bool
    as_list: bool


def _number(node: ET.Element, tag: str) -> int | None:
    text = node.findtext(tag)
    return int(text) if text else None


def load_model() -> dict[str, dict[str, ModelField]]:
    """``{"pipe" | "queue" | "rule": {field name: ModelField}}``."""
    return {
        kind.tag: {
            node.tag: ModelField(
                type=node.get("type", ""),
                required=node.findtext("Required") == "Y",
                default=node.findtext("Default") or "",
                minimum=_number(node, "MinimumValue"),
                maximum=_number(node, "MaximumValue"),
                options=tuple(o.tag for o in node.iterfind("OptionValues/*")),
                multiple=node.findtext("Multiple") == "Y",
                as_list=node.findtext("AsList") == "Y",
            )
            for node in kind
        }
        for kind in ET.parse(FIXTURE).getroot()
    }


MODEL = load_model()
