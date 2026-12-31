"""A stand-in firewall with the os-cake plugin.

DERIVED FROM SOURCE, NOT CAPTURED LIVE. The shapes come from os-cake v1.5.20
(github.com/pletch/opnsense-cake: Cake.xml, the two API controllers, status.py,
dnctl.py and the dnctl patch) and from OPNsense core (TrafficShaper.xml,
ApiMutableModelControllerBase.php). Replace them with a capture when one exists.

The kernel is modelled as dnctl.py drives it: a reload answers ok whether or
not CAKE could be used, and without the module every pipe keeps its scheduler.
"""

from __future__ import annotations

import copy
from typing import Any

import requests

from opnsense_mcp.utils.api import RequestError

DOWN = "11111111-aaaa-4aaa-8aaa-000000000001"
UP = "11111111-aaaa-4aaa-8aaa-000000000002"
GUEST = "11111111-aaaa-4aaa-8aaa-000000000003"
DOWN_QUEUE = "22222222-aaaa-4aaa-8aaa-000000000001"
UP_QUEUE = "22222222-aaaa-4aaa-8aaa-000000000002"
DOWN_ENTRY = "33333333-aaaa-4aaa-8aaa-000000000001"
NEW_ENTRY = "33333333-aaaa-4aaa-8aaa-000000000009"

# Rows of interfaces/overview/interfaces_info, as interfaces.lib.inc builds them:
# two cards, a VLAN on the first, and WireGuard.
INTERFACE_ROWS: list[dict[str, Any]] = [
    {
        "device": "ax0",
        "identifier": "lan",
        "is_physical": True,
        "macaddr": "52:54:00:e8:56:6a",
        "macaddr_hw": "52:54:00:e8:56:6a",
    },
    {
        "device": "ax1",
        "identifier": "wan",
        "is_physical": True,
        "macaddr": "52:54:00:e8:56:6b",
        "macaddr_hw": "52:54:00:e8:56:6b",
    },
    {
        "device": "vlan01",
        "identifier": "opt1",
        "is_physical": False,
        "macaddr": "52:54:00:e8:56:6a",
        "macaddr_hw": "52:54:00:e8:56:6a",
    },
    {
        "device": "wg0",
        "identifier": "opt9",
        "is_physical": False,
        "macaddr": "00:00:00:00:00:00",
    },
]

# Option keys and labels of Cake.xml; "" is the entry an optional field gets.
CAKE_OPTIONS: dict[str, dict[str, str]] = {
    "diffserv": {
        "besteffort": "Best effort (1 tin)",
        "diffserv3": "diffserv3 (3 tins)",
        "diffserv4": "diffserv4 (4 tins)",
        "diffserv8": "diffserv8 (8 tins, experimental)",
        "precedence": "IP precedence (8 tins, experimental)",
    },
    "isolation": {
        "triple-isolate": "Triple isolate (hosts and flows)",
        "dual-srchost": "Per source host, then flow",
        "dual-dsthost": "Per destination host, then flow",
        "flows": "Per flow",
        "hosts": "Per host pair",
        "srchost": "Per source host",
        "dsthost": "Per destination host",
        "flowblind": "None (one queue per tin)",
    },
    "ack_filter": {
        "": "Off",
        "ack-filter": "On",
        "ack-filter-aggressive": "Aggressive",
    },
    "link": {
        "": "None",
        "ethernet": "Ethernet (overhead 38, mpu 84)",
        "docsis": "Cable, DOCSIS (overhead 18, mpu 64)",
        "pppoe-ptm": "VDSL2, PPPoE (overhead 30, PTM)",
        "bridged-ptm": "VDSL2, bridged (overhead 22, PTM)",
        "pppoe-vcmux": "ADSL, PPPoE VC-mux (overhead 32, ATM)",
        "pppoe-llcsnap": "ADSL, PPPoE LLC/SNAP (overhead 40, ATM)",
        "pppoa-vcmux": "ADSL, PPPoA VC-mux (overhead 10, ATM)",
        "pppoa-llc": "ADSL, PPPoA LLC (overhead 14, ATM)",
        "bridged-vcmux": "ADSL, bridged VC-mux (overhead 24, ATM)",
        "bridged-llcsnap": "ADSL, bridged LLC/SNAP (overhead 32, ATM)",
        "ipoa-vcmux": "ADSL, IPoA VC-mux (overhead 8, ATM)",
        "ipoa-llcsnap": "ADSL, IPoA LLC/SNAP (overhead 16, ATM)",
        "conservative": "ADSL, unknown (overhead 48, ATM)",
    },
    "framing": {
        "": "Default",
        "noatm": "None",
        "atm": "ATM cells",
        "ptm": "PTM (64b/65b)",
    },
}
SCOPE_OPTIONS = {"cake": "Pipes with CAKE", "all": "All pipes"}
MASK_OPTIONS = {
    "none": "(none)",
    "src-ip": "source",
    "dst-ip": "destination",
    "src-ip6": "source (ip6)",
    "dst-ip6": "destination (ip6)",
}

ENTRY_DEFAULTS = {
    "enabled": "1",
    "pipe": "",
    "diffserv": "diffserv3",
    "isolation": "triple-isolate",
    "ecn": "1",
    "ack_filter": "",
    "wash": "0",
    "ingress": "0",
    "link": "",
    "overhead": "",
    "mpu": "",
    "framing": "",
    "memlimit": "",
    "description": "",
    "origin": "",
}


# cake_presets[] of ipfw-cake.patch: overhead, mpu, framing. The patch leaves the
# mpu of most presets alone, which is 0 when nothing else sets it.
LINK_PRESETS = {
    "": ("0", "0", "noatm"),
    "conservative": ("48", "0", "atm"),
    "ethernet": ("38", "84", "noatm"),
    "docsis": ("18", "64", "noatm"),
    "pppoe-ptm": ("30", "0", "ptm"),
    "bridged-ptm": ("22", "0", "ptm"),
    "ipoa-vcmux": ("8", "0", "atm"),
    "ipoa-llcsnap": ("16", "0", "atm"),
    "bridged-vcmux": ("24", "0", "atm"),
    "bridged-llcsnap": ("32", "0", "atm"),
    "pppoa-vcmux": ("10", "0", "atm"),
    "pppoa-llc": ("14", "0", "atm"),
    "pppoe-vcmux": ("32", "0", "atm"),
    "pppoe-llcsnap": ("40", "0", "atm"),
}


def option_node(options: dict[str, str], selected: str) -> dict[str, Any]:
    """An OptionField or ModelRelationField as getNodes() renders it."""
    return {
        key: {"value": label, "selected": int(key == selected)}
        for key, label in options.items()
    }


def array_node(rows: dict[str, Any]) -> Any:
    """An ArrayField as getNodes() renders it; PHP sends an empty one as []."""
    return rows or []


class CakeFirewall:
    """The endpoints the CAKE tools call, over one stored config and kernel."""

    def __init__(self) -> None:
        """Two shaper pipes with a queue and rule each; CAKE on the first."""
        self.interfaces = copy.deepcopy(INTERFACE_ROWS)
        self.pipes = {
            DOWN: {"number": "10000", "description": "Download", "mask": "none"},
            UP: {"number": "10001", "description": "Upload", "mask": "none"},
        }
        for pipe in self.pipes.values():
            pipe["enabled"] = "1"
        self.queues = {
            DOWN_QUEUE: {"enabled": "1", "pipe": DOWN, "description": "Down queue"},
            UP_QUEUE: {"enabled": "1", "pipe": UP, "description": "Up queue"},
        }
        self.rules = {
            "rule-1": {
                "enabled": "1",
                "sequence": "1",
                "target": DOWN_QUEUE,
                "description": "Down rule",
            },
            "rule-2": {
                "enabled": "1",
                "sequence": "2",
                "target": UP_QUEUE,
                "description": "Up rule",
            },
        }
        self.general = {
            "subtick": "0",
            "release_us": "250",
            "subtick_scope": "cake",
            "keep_tag": "0",
        }
        self.entries = {
            DOWN_ENTRY: {
                **ENTRY_DEFAULTS,
                "pipe": DOWN,
                "diffserv": "diffserv4",
                "isolation": "dual-dsthost",
                "ecn": "0",
                "wash": "1",
                "ingress": "1",
                "ack_filter": "ack-filter",
                "link": "docsis",
                "overhead": "22",
                "mpu": "64",
                "framing": "noatm",
                "memlimit": "32",
                "description": "Down",
                "origin": "Something",
            }
        }
        # Knobs for what goes wrong.
        self.module_reason = ""
        self.fork_reason = ""
        self.fork_held = False
        # False once an upgrade replaced the module file behind a loaded one.
        self.fork_current = True
        self.keep_tag_blockers: list[str] = []
        self.reconfigure_answer: dict[str, Any] = {"status": "ok"}
        self.kernel_stuck = False
        self.status_answer: Any = None
        self.http_errors: dict[str, int] = {}
        # The running state.
        self.sched: dict[str, str] = {}
        self.rules_file: set[str] = set()
        self.fork_loaded = False
        self.module_swaps = 0
        self.release_us: int | None = None
        self.tag_on = False
        self.calls: list[tuple[str, str, Any]] = []
        self._reload()

    # --- what the tests ask -------------------------------------------------

    def posts(self, prefix: str = "/cake/") -> list[tuple[str, Any]]:
        """Endpoint and body of every POST under *prefix*."""
        return [
            (endpoint, body)
            for method, endpoint, body in self.calls
            if method == "POST" and endpoint.startswith(prefix)
        ]

    # --- the kernel ---------------------------------------------------------

    def _wanted(self) -> dict[str, str]:
        """dnctl.py's cake_pipes(): number to the line dnctl prints for it.

        It does not look at whether the pipe is enabled.
        """
        lines = {}
        for row in self.entries.values():
            pipe = self.pipes.get(row["pipe"])
            if row["enabled"] != "1" or pipe is None or pipe["mask"] != "none":
                continue
            lines[pipe["number"]] = self._line(row)
        return lines

    @staticmethod
    def _line(row: dict[str, str]) -> str:
        """ipfw-cake.patch, get_extra_parms()."""
        preset = LINK_PRESETS[row["link"]]
        words = [
            "CAKE",
            row["diffserv"],
            row["isolation"],
            "target 5ms interval 100ms quantum 1514 limit 10240 flows 1024",
            "ECN" if row["ecn"] == "1" else "NoECN",
        ]
        words += ["wash"] if row["wash"] == "1" else []
        words += [row["ack_filter"]] if row["ack_filter"] else []
        words += ["ingress"] if row["ingress"] == "1" else []
        if row["memlimit"]:
            words.append(f"memlimit {int(row['memlimit']) * 1024}K")
        overhead = row["overhead"] or preset[0]
        mpu = row["mpu"] or preset[1]
        framing = row["framing"] or preset[2]
        if (overhead, mpu, framing) != ("0", "0", "noatm"):
            words.append(f"overhead {overhead} mpu {mpu} {framing}")
        return " ".join(words)

    def _reload(self, *, generate: bool = True) -> None:
        """dnctl.py: fall back to the pipes' own schedulers without failing.

        *generate* renders dnctl.conf first, with the enabled pipes only. Without
        one, OPNsense turns dnctl off and the wrapper does not run.
        """
        if generate:
            self.rules_file = {
                pipe["number"] for pipe in self.pipes.values() if pipe["enabled"] == "1"
            }
        if self.kernel_stuck or not self.rules_file:
            return
        wanted = self._wanted()
        needed = bool(wanted) or (
            self.general["subtick_scope"] == "all" and bool(self.rules_file)
        )
        fork = needed and self.general["subtick"] == "1" and not self.fork_reason
        # load_dummynet(): any change of module flushes every pipe.
        if fork != self.fork_loaded or (fork and not self.fork_current):
            self.module_swaps += 1
            self.fork_current = True
        self.fork_loaded = fork
        self.release_us = (
            min(int(self.general["release_us"]), 1000) if self.fork_loaded else None
        )
        self.tag_on = (
            self.fork_loaded
            and self.general["keep_tag"] == "1"
            and not self.keep_tag_blockers
        )
        usable = self.fork_loaded or not self.module_reason
        # load_cake() rewrites the lines of the rules file, so only pipes in it.
        self.sched = (
            {n: line for n, line in wanted.items() if n in self.rules_file}
            if usable
            else {}
        )

    def _status(self) -> dict[str, Any]:
        """status.py's document."""
        subtick: dict[str, Any] = {
            "installed": True,
            "loaded": self.fork_loaded,
            "reason": self.fork_reason,
            "builtin": False,
            "held": self.fork_held,
            "usable": self.fork_reason == "",
            "current": self.fork_current if self.fork_loaded else None,
            "enabled": self.general["subtick"] == "1",
            "release_us": int(self.general["release_us"]),
            "scope": self.general["subtick_scope"],
            "keep_tag": {
                "wanted": self.general["keep_tag"] == "1",
                "on": self.tag_on,
                "blockers": self.keep_tag_blockers
                if self.general["keep_tag"] == "1"
                else [],
            },
        }
        if self.fork_loaded:
            subtick["now_release_us"] = self.release_us
            subtick["now_release_keep_tag"] = int(self.tag_on)
        cake_on = any(e["enabled"] == "1" for e in self.entries.values())
        subtick["retry"] = cake_on and subtick["enabled"] and self.fork_held

        warnings = [
            f"pipe {self.pipes[e['pipe']]['number']} has a mask, CAKE is not used on it"
            for e in self.entries.values()
            if e["enabled"] == "1"
            and self.pipes.get(e["pipe"], {}).get("mask", "none") != "none"
        ]
        if cake_on and subtick["enabled"] and not self.fork_loaded:
            warnings.append(f"dummynet-st is not in use: {self.fork_reason}")
        kmod = bool(self.sched) and not self.fork_loaded
        descriptions = {p["number"]: p["description"] for p in self.pipes.values()}
        return {
            "installed": True,
            "kernel_built": "15.1",
            "kernel_running": "15.1-RELEASE-p6",
            "loaded": kmod,
            "dummynet": "match",
            "builtin": False,
            "reason": "" if self.fork_loaded else self.module_reason,
            "usable": self.fork_loaded or self.module_reason == "",
            "current": True if kmod else None,
            "subtick": subtick,
            "status": "ok",
            "schedulers": [
                {
                    "sched": number,
                    "config": config,
                    "description": descriptions.get(number, ""),
                    "instances": [],
                }
                for number, config in self.sched.items()
            ],
            "hz": 1000,
            "vm_guest": "none",
            "warnings": warnings,
            "cake_on": cake_on,
            "stats_available": kmod or self.fork_loaded,
        }

    # --- the API ------------------------------------------------------------

    def _entry_node(self, row: dict[str, str]) -> dict[str, Any]:
        node: dict[str, Any] = dict(row)
        for name, options in CAKE_OPTIONS.items():
            node[name] = option_node(options, row[name])
        labels = {u: p["description"] for u, p in self.pipes.items()}
        node["pipe"] = option_node(labels, row["pipe"])
        return node

    def _cake_settings(self) -> dict[str, Any]:
        general: dict[str, Any] = dict(self.general)
        general["subtick_scope"] = option_node(SCOPE_OPTIONS, general["subtick_scope"])
        entries = {u: self._entry_node(r) for u, r in self.entries.items()}
        return {"cake": {"general": general, "pipes": {"pipe": array_node(entries)}}}

    def _shaper_settings(self) -> dict[str, Any]:
        pipe_labels = {u: p["description"] for u, p in self.pipes.items()}
        queue_labels = {u: q["description"] for u, q in self.queues.items()}
        pipes = {
            u: {**p, "mask": option_node(MASK_OPTIONS, p["mask"])}
            for u, p in self.pipes.items()
        }
        queues = {
            u: {**q, "pipe": option_node(pipe_labels, q["pipe"])}
            for u, q in self.queues.items()
        }
        rules = {
            u: {
                **r,
                "target": option_node({**pipe_labels, **queue_labels}, r["target"]),
            }
            for u, r in self.rules.items()
        }
        return {
            "ts": {
                "pipes": {"pipe": array_node(pipes)},
                "queues": {"queue": array_node(queues)},
                "rules": {"rule": array_node(rules)},
            }
        }

    def _validate(self, uuid: str, post: dict[str, str]) -> dict[str, str]:
        """Cake.xml's checks on the pipe an entry names."""
        pipe = post.get("pipe", self.entries.get(uuid, {}).get("pipe", ""))
        if pipe not in self.pipes:
            return {"pipe.pipe": "Related pipe not found."}
        if any(u != uuid and e["pipe"] == pipe for u, e in self.entries.items()):
            return {"pipe.pipe": "This pipe already uses CAKE."}
        return {}

    def answer(self, method: str, endpoint: str, body: Any) -> Any:
        """The HTTP 200 body for one request, changing state as PHP would."""
        body = copy.deepcopy(body)
        self.calls.append((method, endpoint, body))
        if endpoint == "/api/interfaces/overview/interfaces_info":
            rows = copy.deepcopy(self.interfaces)
            return {"total": len(rows), "rowCount": len(rows), "rows": rows}
        if endpoint == "/trafficshaper/settings/get":
            return self._shaper_settings()
        if endpoint == "/trafficshaper/settings/search_pipes":
            rows = [
                {"uuid": u, **p, "%mask": MASK_OPTIONS[p["mask"]], "queue": ""}
                for u, p in self.pipes.items()
            ]
            return {"total": len(rows), "rowCount": len(rows), "rows": rows}
        for kind in ("queues", "rules"):
            if endpoint == f"/trafficshaper/settings/search_{kind}":
                rows = [{"uuid": u, **row} for u, row in getattr(self, kind).items()]
                return {"total": len(rows), "rowCount": len(rows), "rows": rows}
        if endpoint == "/cake/settings/get":
            return self._cake_settings()
        if endpoint == "/cake/service/status":
            return self._status() if self.status_answer is None else self.status_answer
        if endpoint in ("/cake/service/reconfigure", "/cake/service/retry"):
            if endpoint.endswith("retry") and self.fork_held:
                self.fork_held, self.fork_reason = False, ""
            self._reload()
            return self.reconfigure_answer
        if endpoint == "/cake/settings/set":
            self.general.update(body["cake"]["general"])
            return {"result": "saved"}
        head, _, uuid = endpoint.rpartition("/")
        if uuid == "add_pipe" or head == "/cake/settings/set_pipe":
            refused = self._validate(uuid, body["pipe"])
            if refused:
                return {"result": "failed", "validations": refused}
        if endpoint == "/cake/settings/add_pipe":
            self.entries[NEW_ENTRY] = {**ENTRY_DEFAULTS, **body["pipe"]}
            return {"result": "saved", "uuid": NEW_ENTRY}
        if head == "/cake/settings/set_pipe":
            # setBase is an upsert: an unknown uuid becomes a new entry.
            row = self.entries.setdefault(uuid, dict(ENTRY_DEFAULTS))
            row.update(body["pipe"])
            return {"result": "saved"}
        if head == "/cake/settings/del_pipe":
            found = self.entries.pop(uuid, None)
            return {"result": "deleted" if found else "not found"}
        raise AssertionError(f"unexpected request {method} {endpoint}")

    async def _make_request(
        self, method: str, endpoint: str, call_class: str = "read", **kwargs: Any
    ) -> Any:
        """The client's request helper, failing as the client fails."""
        for prefix, status in self.http_errors.items():
            if endpoint.startswith(prefix):
                self.calls.append((method, endpoint, kwargs.get("json")))
                cause = requests.exceptions.HTTPError(f"{status} Error")
                cause.response = requests.Response()
                cause.response.status_code = status
                raise RequestError(f"HTTP {status}: refused") from cause
        return self.answer(method, endpoint, kwargs.get("json"))
