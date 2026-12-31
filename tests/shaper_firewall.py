"""The shaper settings fake and the CAKE fake as one firewall.

Both work on the same pipes, queues and rules, so a pipe that a restore
recreates is the pipe a CAKE entry has to name.
"""

from __future__ import annotations

from typing import Any

from opnsense_mcp.utils.api import RequestError
from tests.cake_firewall import DOWN_ENTRY, CakeFirewall
from tests.test_shaper_write_fields import PIPE, FakeFirewall


class ShaperFirewall(CakeFirewall):
    """One pipe, queue and rule with every field set, and a CAKE entry."""

    def __init__(self) -> None:
        """Share the settings fake's objects with the CAKE fake."""
        super().__init__()
        self.shaper = FakeFirewall()
        self.nodes = self.shaper.nodes
        self.pipes = self.nodes["pipe"]
        self.queues = self.nodes["queue"]
        self.rules = self.nodes["rule"]
        # The plugin skips a masked pipe.
        self.pipes[PIPE]["mask"] = "none"
        self.entries[DOWN_ENTRY]["pipe"] = PIPE
        self._reload()

    def _refuse_used_pipe(self, uuid: str) -> None:
        """checkAndThrowSafeDelete: a pipe that something names stays."""
        users = [*self.entries.values(), *self.queues.values()]
        if any(row["pipe"] == uuid for row in users):
            raise RequestError(f"HTTP 500: Item pipes.pipe {uuid} in use by")

    def _statistics(self) -> dict[str, Any]:
        """statisticsAction: each pipe with its template flowset's FIFO."""
        return {
            "status": "ok",
            "items": [
                {
                    "type": "pipe",
                    "id": pipe["number"],
                    "pipe": pipe["number"],
                    "uuid": uuid,
                    "description": pipe["description"],
                    "bw": f"{pipe['bandwidth']}.000 {pipe['bandwidthMetric']}/s",
                    "flows": [],
                    "flowset": {"sched_nr": str(int(pipe["number"]) + 65536)},
                    "scheduler": {
                        "sched_nr": str(int(pipe["number"]) + 65536),
                        "sched_type": "FIFO",
                    },
                }
                for uuid, pipe in self.pipes.items()
            ],
        }

    async def _make_request(
        self, method: str, endpoint: str, call_class: str = "read", **kwargs: Any
    ) -> Any:
        """Send each half of the API to its fake."""
        failing = any(endpoint.startswith(prefix) for prefix in self.http_errors)
        if endpoint.startswith("/cake/") or failing:
            return await super()._make_request(method, endpoint, call_class, **kwargs)
        self.calls.append((method, endpoint, kwargs.get("json")))
        if endpoint == "/trafficshaper/service/statistics":
            return self._statistics()
        if endpoint == "/trafficshaper/service/reconfigure":
            self._reload()
        if endpoint == "/trafficshaper/service/flushreload":
            self._reload(generate=False)
            return {"status": "ok"}
        head, _, uuid = endpoint.rpartition("/")
        if head.endswith("/del_pipe"):
            self._refuse_used_pipe(uuid)
        return await self.shaper._make_request(method, endpoint, **kwargs)

    def writes(self) -> list[str]:
        """Every settings endpoint that was posted to, searches aside."""
        return [
            endpoint
            for method, endpoint, _body in self.calls
            if method == "POST"
            and "/settings/" in endpoint
            and "search" not in endpoint
        ]
