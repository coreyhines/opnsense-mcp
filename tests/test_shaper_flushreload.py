"""flushreload interrupts shaping, so it is confirmed and never assumed done (#171)."""

from __future__ import annotations

from typing import Any

import pytest

from opnsense_mcp.tools.shaper_service import FlushReloadShaperTool
from opnsense_mcp.utils import shaper_write_helpers
from opnsense_mcp.utils.api import RequestError


@pytest.fixture(autouse=True)
def reset_tokens() -> None:
    shaper_write_helpers._delete_tokens.clear()


class Service:
    """A shaper service without os-cake that answers every POST with one document."""

    def __init__(self, answer: Any, loaded: tuple[str, ...] = ("p1",)) -> None:
        self.answer = answer
        self.loaded = loaded
        self.calls: list[tuple[str, str]] = []

    async def _make_request(self, method: str, endpoint: str, **kwargs: Any) -> Any:
        if endpoint.startswith("/cake/"):
            raise RequestError("HTTP 404: Endpoint not found")
        if endpoint.endswith("/search_pipes"):
            rows = [{"uuid": "p1", "enabled": "1"}, {"uuid": "p2", "enabled": "0"}]
            return {"rows": rows, "total": 2}
        if endpoint.endswith("/statistics"):
            if "unreadable" in self.loaded:
                return {"status": "failed"}
            return {"items": [{"type": "pipe", "uuid": uuid} for uuid in self.loaded]}
        self.calls.append((method, endpoint))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


async def _flush(client: Any) -> dict[str, Any]:
    tool = FlushReloadShaperTool(client)
    first = await tool.execute({})
    return await tool.execute({"confirm": first["structured"]["confirm_token"]})


@pytest.mark.asyncio
async def test_flushreload_needs_a_fresh_token_each_time() -> None:
    client = Service({"status": "OK"})
    tool = FlushReloadShaperTool(client)
    first = await tool.execute({})
    assert first["status"] == "confirmation_required"
    wrong = await tool.execute({"confirm": "wrong"})
    assert wrong["status"] == "confirmation_required"
    assert client.calls == []
    token = wrong["structured"]["confirm_token"]
    done = await tool.execute({"confirm": token})
    assert done["status"] == "success"
    assert done["structured"]["applied"] is True
    assert client.calls == [("POST", "/trafficshaper/service/flushreload")]
    again = await tool.execute({"confirm": token})
    assert again["status"] == "confirmation_required"
    assert len(client.calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "answer",
    [
        {"status": "failed"},
        {"status": "Execute error"},
        {"status": ""},
        {},
        [],
        {"status": "OK", "error": "refused"},
        RuntimeError("timed out"),
    ],
)
async def test_flushreload_reports_a_failed_or_unclear_answer(answer: Any) -> None:
    resp = await _flush(Service(answer))
    assert resp["status"] == "error"
    assert resp["structured"]["applied"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("loaded", [(), ("unreadable",)], ids=["none", "unreadable"])
async def test_flushreload_is_not_applied_without_the_pipes(
    loaded: tuple[str, ...],
) -> None:
    """The answer covers only the last of three steps; the reload may have failed."""
    resp = await _flush(Service({"status": "OK"}, loaded))
    assert resp["status"] == "warning"
    assert resp["structured"]["applied"] is False


def test_flushreload_says_it_interrupts_shaping() -> None:
    assert "interrupts shaping" in FlushReloadShaperTool.description.lower()
