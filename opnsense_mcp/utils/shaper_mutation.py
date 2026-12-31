"""Shared async mutation helpers for traffic shaper write MCP tools."""

from __future__ import annotations

import logging
from ipaddress import ip_network
from typing import TYPE_CHECKING, Any

from opnsense_mcp.tools.shaper_settings import (
    fetch_shaper_search_rows,
    fetch_shaper_settings_raw,
    search_shaper_pipes,
    search_shaper_queues,
    search_shaper_rules,
)
from opnsense_mcp.utils.apply import ApplyError, run_apply
from opnsense_mcp.utils.firewall_identity import read_cards
from opnsense_mcp.utils.shaper_cake import (
    CAKE_NOT_INSTALLED,
    CAKE_READ,
    READ_ERRORS,
    read_settings,
    unavailable,
    verify_runtime,
)
from opnsense_mcp.utils.shaper_cake_restore import CakePlan, restore_cake
from opnsense_mcp.utils.shaper_module import (
    NO_CHANGE,
    ModuleChange,
    gate_reload,
    staged_hint,
    with_pipe,
)
from opnsense_mcp.utils.shaper_normalize import (
    normalize_pipe,
    normalize_queue,
    normalize_rule,
)
from opnsense_mcp.utils.shaper_serialize import (
    serialize_pipe_api_post,
    serialize_queue_api_post,
    serialize_rule_api_post,
)
from opnsense_mcp.utils.shaper_snapshot_store import (
    build_restore_plan,
    capture_snapshot,
)
from opnsense_mcp.utils.shaper_types import (
    TOOL_STATUS_ERROR,
    TOOL_STATUS_SUCCESS,
    TOOL_STATUS_WARNING,
    make_tool_response,
)
from opnsense_mcp.utils.shaper_write_helpers import (
    build_mutation_response,
    pending_apply_fields,
    shaper_api_result_ok,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from opnsense_mcp.utils.api import OPNsenseClient
    from opnsense_mcp.utils.mock_api import MockOPNsenseClient

logger = logging.getLogger(__name__)

ClientT = "OPNsenseClient | MockOPNsenseClient"

TOGGLE_ENABLED_SCHEMA: dict[str, Any] = {
    "type": "boolean",
    "description": "Target state. Omitted, the current state is flipped.",
}


async def _search_rows(client: ClientT, path: str) -> list[dict[str, Any]]:
    """POST a shaper search_* endpoint and return all flat rows."""
    if not client:
        return []
    return await fetch_shaper_search_rows(client, path, fetch_all=True)


async def _capture_cake(client: ClientT) -> dict[str, Any]:
    """The CAKE part of a snapshot, or why it has none.

    A failed read must not stop a write to the shaper itself, and must not
    look like a firewall without CAKE entries either.
    """
    try:
        general, entries = await read_settings(client)
    except READ_ERRORS as exc:
        availability, reason = unavailable(exc)
        return {"availability": availability, "reason": reason}
    return {
        "availability": CAKE_READ,
        "reason": "",
        "general": general,
        "entries": entries,
    }


async def capture_pre_mutation_snapshot(
    client: ClientT,
    *,
    description: str = "",
    cards: set[str] | None = None,
) -> str:
    """Capture the shaper and CAKE settings before a mutation.

    *cards* is the answer of :func:`read_cards` when the caller has it already.
    """
    settings_raw = await fetch_shaper_settings_raw(client)
    pipes = await _search_rows(client, "/trafficshaper/settings/search_pipes")
    queues = await _search_rows(client, "/trafficshaper/settings/search_queues")
    rules = await _search_rows(client, "/trafficshaper/settings/search_rules")
    return capture_snapshot(
        settings_get=settings_raw,
        search_pipes=pipes,
        search_queues=queues,
        search_rules=rules,
        description=description,
        cake=await _capture_cake(client),
        cards=await read_cards(client) if cards is None else cards,
    )


async def mutation_snapshot_for_tool(
    client: ClientT,
    params: dict[str, Any],
    *,
    description: str,
) -> str:
    """Resolve snapshot id for a write tool (preset can pass ``mutation_snapshot_id``)."""
    override = str(params.get("mutation_snapshot_id") or "").strip()
    if override:
        return override
    if params.get("capture_snapshot") is False:
        return ""
    return await capture_pre_mutation_snapshot(client, description=description)


def _require_api_ok(action: str, uid: str, resp: dict[str, Any]) -> None:
    ok, detail = shaper_api_result_ok(resp)
    if not ok:
        msg = f"{action} {uid} failed"
        if detail:
            msg = f"{msg}: {detail}"
        raise RuntimeError(msg)


async def _delete_shaper_resource(
    client: ClientT,
    resource: str,
    uuid: str,
) -> dict[str, Any]:
    """POST del_pipe/del_queue/del_rule without MCP confirm tokens (internal restore)."""
    if not client:
        raise RuntimeError("No client available")
    action = {"pipe": "del_pipe", "queue": "del_queue", "rule": "del_rule"}[resource]
    return await client._make_request(
        "POST",
        f"/trafficshaper/settings/{action}/{uuid}",
    )


# Delete order: rules reference queues and pipes, queues reference pipes.
_ORPHAN_ORDER: tuple[tuple[str, str, str], ...] = (
    ("rules", "rule", "search_rules"),
    ("queues", "queue", "search_queues"),
    ("pipes", "pipe", "search_pipes"),
)


def _row_uuids(rows: list[dict[str, Any]]) -> list[str]:
    """Non-empty uuids of *rows*, in row order."""
    return [
        str(row.get("uuid") or "").strip()
        for row in rows
        if str(row.get("uuid") or "").strip()
    ]


async def plan_orphan_removal(
    client: ClientT,
    snapshot: dict[str, Any],
) -> dict[str, list[str]]:
    """Live rule/queue/pipe uuids absent from *snapshot*, keyed by plural kind.

    This is the exact set a confirmed ``remove_orphans`` restore deletes. It
    is computed before the restore runs, so that what is confirmed is what was
    live when the caller was asked.
    """
    live_pipes, live_queues, live_rules = await load_pipe_queue_rule_rows(client)
    live = {"pipes": live_pipes, "queues": live_queues, "rules": live_rules}
    plan: dict[str, list[str]] = {}
    for kind, _resource, snap_key in _ORPHAN_ORDER:
        keep = set(_row_uuids(list(snapshot.get(snap_key) or [])))
        plan[kind] = [uid for uid in _row_uuids(live[kind]) if uid not in keep]
    return plan


async def remove_orphan_shaper_resources(
    client: ClientT,
    orphans: dict[str, list[str]],
    results: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Delete exactly the uuids in *orphans* (from :func:`plan_orphan_removal`).

    Nothing is re-derived from live state here, so a delete cannot reach an
    object the caller did not confirm.
    """
    deleted = results if results is not None else []
    for kind, resource, _snap_key in _ORPHAN_ORDER:
        for uid in orphans.get(kind) or []:
            resp = await _delete_shaper_resource(client, resource, uid)
            _require_api_ok(f"del_{resource}", uid, resp)
            deleted.append({"action": f"del_{resource}", "uuid": uid, "result": resp})
    return deleted


def _free_number(taken: set[str]) -> str:
    """The first pipe or queue number not in *taken*.

    OPNsense keeps the numbers below 10000 for itself.
    """
    return next(str(n) for n in range(10000, 65536) if str(n) not in taken)


async def apply_snapshot_restore(
    client: ClientT,
    snapshot: dict[str, Any],
    *,
    orphans: dict[str, list[str]] | None = None,
    results: list[dict[str, Any]] | None = None,
    cake: CakePlan | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Replay *snapshot* and return ``(results, resource_updates)``.

    Every snapshot row is replayed through ``set_*`` under its own uuid, with
    every field the flat view holds and without comparing first: ``get_*`` can
    hide a stored value, which would make a needed write look unnecessary.

    ``set_*`` is an upsert (``setBase``, read in the 26.7.11 source): it creates a
    record it does not know under the uuid it was sent. So a row deleted since
    the snapshot comes back as the same object, references to it hold, and
    restoring again finds it. Recreating through ``add_*`` gave it a new uuid,
    and a second restore built a second chain next to the first.

    What ``add_*`` would fill in is posted for a recreated row: its ``origin``,
    and the ``number`` of a pipe or queue. The number is the snapshot's unless
    another object got it since. A row that is still there keeps its number.

    A recreated row is recorded as ``add_*`` with its ``snapshot_uuid``. The order
    is pipes, queues, rules, as each refers to the ones before.

    Pipes, queues and rules are the whole model, so nothing is left for
    ``settings/set``. That endpoint also refuses a ``settings/get`` tree: its
    option fields are maps, and ``setNodes`` wants a single value.

    *cake* is what to do with the CAKE entries. They go after the pipes they
    name and before the orphans, since a pipe with an entry cannot be deleted.

    *orphans* is a confirmed deletion set; it is deleted after the replay.
    *results* collects steps as they complete, so a caller still holds the
    finished steps when a later step raises.
    """
    if not client:
        raise RuntimeError("No client available")
    results = results if results is not None else []
    plan = build_restore_plan(snapshot)
    pipe_rows = list(snapshot.get("search_pipes") or [])
    queue_rows = list(snapshot.get("search_queues") or [])
    pmap = pipe_description_map(pipe_rows)
    tmap = target_description_map(queue_rows, pipe_rows)
    live_pipes, live_queues, live_rules = await load_pipe_queue_rule_rows(client)
    resource_updates = 0

    async def replay(
        resource: str,
        live_rows: list[dict[str, Any]],
        to_post: Callable[[dict[str, Any]], dict[str, Any]],
    ) -> None:
        nonlocal resource_updates
        live = set(_row_uuids(live_rows))
        numbers = {str(row.get("number") or "") for row in live_rows}
        rows = [step["search_row"] for step in plan[f"{resource}s"]]
        # Numbers that other rows still to be recreated will want back.
        wanted = {str(r.get("number") or "") for r in rows if r["uuid"] not in live}
        for row in rows:
            uid = str(row["uuid"]).strip()
            post = to_post(row)
            fields = post[resource]
            fields.pop("number", None)
            step: dict[str, Any] = {"action": f"set_{resource}", "uuid": uid}
            if uid not in live:
                step = {"action": f"add_{resource}", "uuid": uid, "snapshot_uuid": uid}
                fields["origin"] = str(row.get("origin") or "TrafficShaper")
                if resource != "rule":
                    number = str(row.get("number") or "")
                    if not number or number in numbers:
                        number = _free_number(numbers | wanted)
                    fields["number"] = number
                    numbers.add(number)
            resp = await client._make_request(
                "POST", f"/trafficshaper/settings/set_{resource}/{uid}", json=post
            )
            _require_api_ok(step["action"], uid, resp)
            results.append({**step, "result": resp})
            resource_updates += 1

    await replay(
        "pipe", live_pipes, lambda row: serialize_pipe_api_post(normalize_pipe(row))
    )
    await replay(
        "queue",
        live_queues,
        lambda row: serialize_queue_api_post(normalize_queue(row), pmap),
    )
    await replay(
        "rule",
        live_rules,
        lambda row: serialize_rule_api_post(normalize_rule(row), tmap),
    )

    if cake is not None:
        resource_updates += await restore_cake(client, cake, results)

    if orphans:
        await remove_orphan_shaper_resources(client, orphans, results)

    return results, resource_updates


async def reconfigure_shaper(
    client: ClientT, endpoint: str = "/trafficshaper/service/reconfigure"
) -> dict[str, Any]:
    """POST a shaper service endpoint, raising :class:`ApplyError` unless it applied.

    The raw POST returned whatever document arrived at HTTP 200 and left it
    to the callers to read, and a configd refusal has exactly that shape, so
    a refused reload was indistinguishable from a completed one.
    ``run_apply`` reads the ``status`` the service answers with. The
    ``error``-key check the shaper already made stays on top of it, so
    nothing that used to be refused now passes: a document carrying both a
    healthy status and an error is still not an applied change.
    """
    if not client:
        raise RuntimeError("No client available")
    result = await run_apply(client, endpoint)
    ok, detail = shaper_api_result_ok(result)
    if not ok:
        raise ApplyError(
            f"{endpoint} answered {detail or result!r} rather than success"
        )
    return result


def pipe_description_map(pipes: list[dict[str, Any]]) -> dict[str, str]:
    """Map pipe uuid -> description for queue/rule serialize enums."""
    return {
        str(row.get("uuid", "")): str(row.get("description", row.get("uuid", "")))
        for row in pipes
        if row.get("uuid")
    }


def target_description_map(
    queues: list[dict[str, Any]],
    pipes: list[dict[str, Any]],
) -> dict[str, str]:
    """Map target uuid -> label for rule serialize enums."""
    result = pipe_description_map(pipes)
    for row in queues:
        uid = str(row.get("uuid", ""))
        if uid:
            result[uid] = str(row.get("description", uid))
    return result


def orphaned_kernel_pipes(
    statistics: dict[str, Any],
    config_pipes: list[dict[str, Any]],
) -> list[str]:
    """Kernel pipe numbers the running dummynet holds but the config does not.

    `service/reconfigure` removes the config object without flushing the
    dummynet pipe, so a delete leaves an inert orphan behind and one
    accumulates per delete. Reporting `applied: true` alone hid that.

    A live pipe in `service/statistics` carries the uuid of its config row.
    The orphan does not: the row it pointed at is gone, so nothing ties the
    running pipe back to a uuid. That absence is what identifies it.
    """
    known = {
        str(row.get("uuid", "")) for row in config_pipes if str(row.get("uuid", ""))
    }
    orphans: set[str] = set()
    for item in statistics.get("items") or []:
        if not isinstance(item, dict) or str(item.get("type", "")) != "pipe":
            continue
        uuid = str(item.get("uuid") or "")
        if uuid and uuid in known:
            continue
        number = str(item.get("pipe") or item.get("id") or "")
        if number:
            orphans.add(number)
    return sorted(orphans)


async def kernel_sync_fields(client: ClientT) -> tuple[dict[str, Any], list[str]]:
    """Compare the running shaper against the config after an apply.

    Returns the structured fields and any hints. A failure to check is not a
    failure of the mutation, so it reports that it could not verify rather
    than claiming either state.
    """
    try:
        statistics = await client._make_request(
            "GET", "/trafficshaper/service/statistics"
        )
        pipes = await _search_rows(client, "/trafficshaper/settings/search_pipes")
    except Exception:  # noqa: BLE001
        logger.exception("Could not verify shaper kernel state after apply")
        return {"kernel_in_sync": None}, [
            "Could not read the running shaper to verify the apply."
        ]

    # A failed read is {"status": "failed"} at HTTP 200, without items.
    if not isinstance(statistics, dict) or not isinstance(
        statistics.get("items"), list
    ):
        return {"kernel_in_sync": None}, [
            "Could not read the running shaper to verify the apply."
        ]
    orphans = orphaned_kernel_pipes(statistics, pipes)
    if not orphans:
        return {"kernel_in_sync": True}, []

    return (
        {"kernel_in_sync": False, "orphaned_kernel_pipes": orphans},
        [
            f"The config applied, but the running dummynet still holds "
            f"pipe(s) {', '.join(orphans)}. Removing the config row does not "
            f"flush the kernel object, and `shaper action='apply'` will not "
            f"clear it either: that is the same service/reconfigure call that "
            f"left it behind. Remove it on the firewall with "
            f"`ipfw pipe {orphans[0]} delete` (repeat per pipe, then confirm "
            f"with `ipfw pipe show`). A reboot also clears it. The orphan is "
            f"inert meanwhile: no ipfw rule references it."
        ],
    )


async def loaded_pipe_fields(client: ClientT) -> dict[str, Any]:
    """Whether every enabled pipe is in the running shaper, for a flush and reload."""
    try:
        statistics = await client._make_request(
            "GET", "/trafficshaper/service/statistics"
        )
        pipes = await _search_rows(client, "/trafficshaper/settings/search_pipes")
        loaded = {
            str(item.get("uuid") or "")
            for item in statistics["items"]
            if item.get("type") == "pipe"
        }
    except Exception as exc:  # noqa: BLE001
        logger.exception("Could not verify the running shaper after a reload")
        reason = f"the running shaper could not be read ({type(exc).__name__})"
        return {"applied": False, "missing_pipes": None, "reason": reason}
    missing = [
        flat["uuid"]
        for flat in map(normalize_pipe, pipes)
        if flat["enabled"] and flat["uuid"] not in loaded
    ]
    fields: dict[str, Any] = {
        "applied": not missing,
        "missing_pipes": missing,
        # Only that the pipes are there is compared, not their values.
        "not_checked": ["pipe values", "queues", "rules"],
    }
    if missing:
        fields["reason"] = f"pipe(s) {', '.join(missing)} are not loaded"
    return fields


def _port_range(term: str) -> tuple[int, int] | None:
    """The ends of a numeric port or port range."""
    low, _, high = term.partition("-")
    if not low.isdigit() or not (high or low).isdigit():
        return None
    return int(low), int(high or low)


def _networks(term: str, other: str) -> tuple[Any, Any] | None:
    """Both terms as networks, or None when one is a name."""
    try:
        return ip_network(term, strict=False), ip_network(other, strict=False)
    except ValueError:
        return None


def _within(inner: str, outer: str) -> bool:
    """Whether one address or port term lies within another; equal counts."""
    if inner == outer:
        return True
    ports = _port_range(inner), _port_range(outer)
    if ports[0] and ports[1]:
        return ports[1][0] <= ports[0][0] and ports[0][1] <= ports[1][1]
    nets = _networks(inner, outer)
    return bool(
        nets and nets[0].version == nets[1].version and nets[0].subnet_of(nets[1])
    )


def _apart(term: str, other: str) -> bool:
    """Whether two address terms surely share no address."""
    nets = _networks(term, other)
    return bool(
        nets and (nets[0].version != nets[1].version or not nets[0].overlaps(nets[1]))
    )


def _terms(value: Any) -> list[str]:
    """The comma-separated terms of an address or port field."""
    items = value if isinstance(value, list) else str(value or "").split(",")
    return [str(item).strip() for item in items]


def _all_within(inner: Any, outer: Any) -> bool:
    """Whether every term of *inner* lies within a term of *outer*."""
    wide = _terms(outer)
    if wide in ([""], ["any"]):
        return True
    return all(any(_within(term, other) for other in wide) for term in _terms(inner))


def _address_covers(rule: dict[str, Any], other: dict[str, Any], name: str) -> bool:
    """Whether *rule* matches every address *other* does, in source or destination."""
    wide, narrow = rule.get(name), other.get(name)
    if rule.get(f"{name}_not"):
        if other.get(f"{name}_not"):
            return _all_within(wide, narrow)
        return all(_apart(a, b) for a in _terms(wide) for b in _terms(narrow))
    if other.get(f"{name}_not"):
        return wide == "any"
    return _all_within(narrow, wide)


def _ways(rule: dict[str, Any]) -> list[tuple[Any, Any]]:
    """The (receiving, sending) interfaces a rule is generated for; None is any."""
    one, two = rule.get("interface"), rule.get("interface2") or None
    into, out = (one, two), (two, one)
    return {"in": [into], "out": [out]}.get(str(rule.get("direction")), [into, out])


def _covers(rule: dict[str, Any], other: dict[str, Any]) -> bool:
    """Whether *rule* matches all traffic *other* does, as ipfw.conf writes them.

    Host names and aliases only count when they are the same on both sides.
    """
    for way in _ways(other):
        if not any(
            wide[0] in (None, way[0]) and wide[1] in (None, way[1])
            for wide in _ways(rule)
        ):
            return False
    proto, narrower = str(rule.get("proto")), str(other.get("proto"))
    acks = ("tcp_ack", "tcp_ack_not")
    if proto not in ("ip", narrower) and not (proto == "tcp" and narrower in acks):
        return False
    # The generated rule says "iplen 1-N".
    if rule.get("iplen") and rule["iplen"] < (other.get("iplen") or 65536):
        return False
    return all(
        (
            _all_within(other.get("dscp"), rule.get("dscp")),
            _address_covers(rule, other, "source"),
            _address_covers(rule, other, "destination"),
            _all_within(other.get("source_port"), rule.get("source_port")),
            _all_within(other.get("destination_port"), rule.get("destination_port")),
        )
    )


def rules_ahead(
    restored: list[dict[str, Any]], live: list[dict[str, Any]], targets: set[str]
) -> list[dict[str, str]]:
    """Rules not in a snapshot that take the traffic of one that is.

    *restored* and *live* are rows of ``search_rules``, *targets* the pipes and
    queues in use: OPNsense generates no rule for one that is off.

    Until 1.4.0 a restore gave a deleted chain new uuids. Restoring the same
    snapshot again adds the old chain beside that copy, whose rule has the same
    match and sequence and can come first. With equal sequences the order is not
    known here, so both count.
    """
    uuids = {str(row.get("uuid") or "") for row in restored}
    rules: list[dict[str, Any]] = [dict(normalize_rule(row)) for row in live]
    rules = [r for r in rules if r["enabled"] and r["target_uuid"] in targets]
    return [
        {"rule": extra["uuid"], "restored_rule": rule["uuid"]}
        for rule in rules
        if rule["uuid"] in uuids
        for extra in rules
        if extra["uuid"] not in uuids
        and extra["target_uuid"] != rule["target_uuid"]
        and (extra["sequence"] or 0) <= (rule["sequence"] or 0)
        and _covers(extra, rule)
    ]


async def beside_snapshot(
    client: ClientT, snapshot: dict[str, Any]
) -> tuple[dict[str, Any], str]:
    """What a finished restore left beside the snapshot, and why it is not live.

    The second value is empty unless a rule outside the snapshot takes the traffic
    of a restored one, or that could not be checked.
    """
    try:
        extra = await plan_orphan_removal(client, snapshot)
        pipes, queues, live = await load_pipe_queue_rule_rows(client)
        restored = list(snapshot.get("search_rules") or [])
        if not set(_row_uuids(restored)) <= set(_row_uuids(live)):
            raise RuntimeError("a restored rule is missing")
        targets = {p["uuid"] for p in map(normalize_pipe, pipes) if p["enabled"]}
        targets |= {
            q["uuid"]
            for q in map(normalize_queue, queues)
            if q["enabled"] and q["pipe_uuid"] in targets
        }
        ahead = rules_ahead(restored, live, targets)
    except Exception:  # noqa: BLE001
        logger.exception("Could not read the shaper after a restore")
        return {"not_in_snapshot": None, "rules_ahead": None}, (
            "The restored rules could not be read back, so whether another rule "
            "takes their traffic is not known."
        )
    fields = {
        "not_in_snapshot": {kind: uuids for kind, uuids in extra.items() if uuids},
        "rules_ahead": ahead,
    }
    if not ahead:
        return fields, ""
    names = ", ".join(sorted({pair["rule"] for pair in ahead}))
    return fields, (
        f"Rule(s) {names} are not in the snapshot and match the same traffic first, "
        "so it does not reach the restored pipe. An earlier restore by version "
        "1.4.0 can have left them. Nothing was deleted: compare `rules_ahead` and "
        "`not_in_snapshot`, then delete or disable them, or restore again with "
        "remove_orphans=true, which lists what it deletes and asks first."
    )


# Never compared with the running shaper: only that a deleted pipe is gone.
_UNCHECKED = ("pipes", "queues", "rules")


async def finish_mutation(
    client: ClientT,
    *,
    snapshot_id: str,
    apply: bool,
    summary: str,
    structured: dict[str, Any],
    hints: list[str] | None = None,
    status: str = "success",
    verify_kernel: bool = False,
    verify_cake: CakePlan | None = None,
    module_change: ModuleChange = NO_CHANGE,
    not_live: str = "",
) -> dict[str, Any]:
    """Apply reconfigure when requested and return standard tool envelope.

    With ``verify_kernel``, an applied change is checked against the running
    shaper before it is reported as done. A delete used to report
    ``applied: true`` while the kernel still held the pipe.

    The same goes for CAKE after every apply: its plugin leaves a pipe on its own
    scheduler without failing the reload, whatever the write was about. Without
    the plugin there is nothing to check. ``verify_cake`` is what a restore wrote.
    ``module_change`` is what the caller confirmed, or would have to; the loaded
    module is then checked too, and otherwise ``subtick`` is in ``not_checked``.

    ``not_live`` is a reason the caller found for the change not to take effect.

    Nothing compares the values of pipes, queues and rules with the running
    shaper: for those ``applied`` means that OPNsense accepted the reload, and
    ``not_checked`` names them.

    A reconfigure that does not apply is reported, not raised: the change
    stays staged, ``applied`` is false and ``apply_error`` carries the
    reason, so the caller can tell a made change from a live one.
    """
    reconfigure_result: dict[str, Any] | None = None
    apply_error = ""
    if apply:
        try:
            reconfigure_result = await reconfigure_shaper(client)
        except ApplyError as exc:
            # The writes this finishes already happened. Letting the apply
            # failure escape would report a finished mutation as a failed
            # one — for a delete, that invites a retry against a record
            # that is already gone.
            logger.warning("Shaper change staged but not applied: %s", exc)
            apply_error = str(exc)
    merged = {
        **structured,
        **module_change.fields(),
        **pending_apply_fields(apply, reconfigure_result),
    }
    if apply_error:
        merged["apply_error"] = apply_error
    final_status = status
    if apply and merged.get("pending_changes") and not merged.get("applied"):
        final_status = TOOL_STATUS_WARNING

    all_hints = list(hints or [])
    if not apply:
        all_hints.extend(staged_hint(module_change))
    if merged["applied"]:
        merged["not_checked"] = list(_UNCHECKED)
    if verify_kernel and merged.get("applied"):
        sync_fields, sync_hints = await kernel_sync_fields(client)
        merged.update(sync_fields)
        all_hints.extend(sync_hints)
        # Reconfigure accepted the config, but applied means the runtime
        # matches. Orphans or an unverifiable kernel leave applied false.
        if sync_fields.get("kernel_in_sync") is not True:
            merged["config_applied"] = True
            merged["applied"] = False
            final_status = TOOL_STATUS_WARNING

    if reconfigure_result is not None:
        plan = verify_cake or CakePlan(module=module_change)
        check_subtick = plan.changes_general or bool(plan.module)
        fields, cake_hints = await verify_runtime(
            client,
            released=None,
            check_subtick=check_subtick,
            written=plan.written,
        )
        live = fields.pop("applied")
        missing = fields.get("availability") == CAKE_NOT_INSTALLED
        if verify_cake or module_change or not missing:
            merged["cake_verification"] = fields
            all_hints.extend(cake_hints)
            if not check_subtick:
                merged.setdefault("not_checked", []).append("subtick")
            if not live:
                merged["config_applied"] = True
                merged["applied"] = False
                final_status = TOOL_STATUS_WARNING
                all_hints.append(f"CAKE is not confirmed live: {fields['reason']}")

    if not_live:
        if merged.get("applied"):
            merged["config_applied"] = True
        merged["applied"] = False
        final_status = TOOL_STATUS_WARNING
        all_hints.append(not_live)

    return build_mutation_response(
        merged,
        summary,
        snapshot_id=snapshot_id,
        hints=all_hints or None,
        status=final_status,
    )


async def toggle_shaper_resource(
    client: ClientT, resource: str, params: dict[str, Any]
) -> dict[str, Any]:
    """Enable, disable or flip one pipe, queue or rule.

    *params* has passed :func:`strict_write_flags`, so ``enabled`` is a bool,
    or absent to flip.

    The resulting state comes from the answer, ``{"result": "Enabled" |
    "Disabled", "changed": bool}``. Any other answer, or a state that is not
    the requested one, is an error and nothing is applied.
    """
    uuid = str(params.get("uuid") or "").strip()
    if not client or not uuid:
        return make_tool_response(
            status=TOOL_STATUS_ERROR,
            structured={"error": "client and uuid required"},
            summary="**Error:** Client and `uuid` required.",
        )
    wanted: bool | None = params.get("enabled")
    endpoint = f"/trafficshaper/settings/toggle_{resource}/{uuid}"
    if wanted is not None:
        endpoint = f"{endpoint}/{int(wanted)}"
    apply = bool(params.get("apply", True))
    change, question = await gate_reload(
        client,
        params,
        action=f"toggle {resource}",
        apply=apply,
        alter=with_pipe(uuid, enabled=wanted) if resource == "pipe" else None,
    )
    if question is not None:
        return question
    try:
        snapshot_id = await capture_pre_mutation_snapshot(
            client, description=f"Before toggle {resource} {uuid}"
        )
        result = await client._make_request("POST", endpoint)
    except Exception as exc:
        logger.exception("Failed to toggle shaper %s", resource)
        return make_tool_response(
            status=TOOL_STATUS_ERROR,
            structured={"error": str(exc)},
            summary=f"**Error:** Failed to toggle {resource} — {exc}",
        )
    ok, detail = shaper_api_result_ok(result)
    answer = result if isinstance(result, dict) else {}
    enabled = {"Enabled": True, "Disabled": False}.get(str(answer.get("result")))
    if not ok or enabled is None or wanted not in (None, enabled):
        msg = detail or f"unexpected answer {result!r}"
        return make_tool_response(
            status=TOOL_STATUS_ERROR,
            structured={"error": msg, "api_result": result, "applied": False},
            summary=f"**Error:** Failed to toggle {resource} — {msg}",
            snapshot_id=snapshot_id,
        )
    changed = bool(answer.get("changed"))
    state = "enabled" if enabled else "disabled"
    return await finish_mutation(
        client,
        snapshot_id=snapshot_id,
        apply=apply,
        module_change=change,
        summary=(
            f"**{resource.capitalize()}** `{uuid}` is "
            f"{state if changed else f'already {state}'}."
        ),
        structured={
            "uuid": uuid,
            "enabled": enabled,
            "changed": changed,
            "api_result": result,
        },
    )


async def load_pipe_queue_rule_rows(
    client: ClientT,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Fetch raw search rows for pipes, queues, and rules."""
    pipes = await _search_rows(client, "/trafficshaper/settings/search_pipes")
    queues = await _search_rows(client, "/trafficshaper/settings/search_queues")
    rules = await _search_rows(client, "/trafficshaper/settings/search_rules")
    return pipes, queues, rules
