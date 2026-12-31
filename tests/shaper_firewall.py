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
        """statisticsAction: each pipe, its template flowset and its queues.

        The kernel gives the flowset number + 131072 and its FIFO + 65536. A queue
        on an FQ-CoDel or CAKE pipe lists no flows.
        """

        def rules(target: str) -> list[dict[str, Any]]:
            return [
                {
                    "rule": str(60001 + i),
                    "pkts": 1000,
                    "bytes": 500000,
                    "accessed": "2026-07-01T10:00:00",
                    "accessed_epoch": 1782900000,
                    "attached_to": number,
                    "rule_uuid": uuid,
                    "description": rule["description"],
                }
                for i, (uuid, rule) in enumerate(self.rules.items())
                if rule["target"] == target and rule["enabled"] == "1"
            ]

        def params(row: dict[str, str]) -> str:
            """What dnctl prints for the CoDel that dnctl.conf sets on a flowset."""
            if row["codel_enable"] != "1" or row.get("scheduler") == "fq_codel":
                return "droptail"
            ecn = "ECN" if row["codel_ecn_enable"] == "1" else "NoECN"
            return f"AQM CoDel target 5ms interval 100ms {ecn}"

        items: list[dict[str, Any]] = []
        for uuid, pipe in self.pipes.items():
            number = pipe["number"]
            flowset = {
                "flow_set_nr": str(int(number) + 131072),
                "sched_nr": str(int(number) + 65536),
                "flows": "0",
                "queue_params": params(pipe),
            }
            items += [
                {
                    "type": "pipe",
                    "id": int(number),
                    "pipe": number,
                    "uuid": uuid,
                    "description": pipe["description"],
                    "bw": f"{pipe['bandwidth']}.000 {pipe['bandwidthMetric']}/s",
                    "flows": [],
                    "flowset": flowset,
                    "scheduler": {
                        "sched_nr": flowset["sched_nr"],
                        "sched_type": "FIFO",
                    },
                    "rules": [],
                },
                {
                    **flowset,
                    "type": "queue",
                    "template": True,
                    "pipe": int(number),
                    "id": f"{number}.{flowset['flow_set_nr']}",
                    "flows": [],
                    "rules": rules(uuid),
                },
            ]
            for queue_uuid, queue in self.queues.items():
                if queue["pipe"] != uuid:
                    continue
                number = queue["number"]
                items.append(
                    {
                        "type": "queue",
                        "id": f"{pipe['number']}.{number}",
                        "uuid": queue_uuid,
                        "description": queue["description"],
                        "flow_set_nr": number,
                        "sched_nr": pipe["number"],
                        "flows": [],
                        "queue_params": params(queue),
                        "rules": rules(queue_uuid),
                    }
                )
        return {"status": "ok", "items": items}

    async def _make_request(
        self, method: str, endpoint: str, call_class: str = "read", **kwargs: Any
    ) -> Any:
        """Send each half of the API to its fake."""
        failing = any(endpoint.startswith(prefix) for prefix in self.http_errors)
        if endpoint.startswith(("/cake/", "/api/interfaces/")) or failing:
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
