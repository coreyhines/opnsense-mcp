"""Provision a road-warrior WireGuard client from its public key (#44).

The device generates its own keypair and the caller passes the public half. This
module picks the tunnel address, creates the peer and renders the client-side
config with a placeholder where the private key goes. It never generates a key or
returns a private one. It refuses anything longer than one bare key; a bare
private key looks exactly like a public one and cannot be refused.

**The address is worked out here, not taken from `client/getServerInfo`.** That
endpoint proposed `fdc0:...::/128` on a live box, which is the subnet-router
anycast address, and it only looks at the peers of one instance. The walk below
starts above the all-zero host part and steps over every address any instance or
any client holds.

**`endpoint`, `peer_dns` and `allowed_ips` on an instance are defaults for the
client side.** `Server.xml` labels them "Peer generator storage", and the web
UI's peer generator reads them the same way, including its fallback to a full
tunnel when `allowed_ips` is empty. They share a name with other fields on a
peer record and mean something else there.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import ipaddress
import logging
import re
from typing import Any

from opnsense_mcp.tools.wireguard import (
    REDACTED,
    WG_CLIENT,
    WG_SERVER,
    WG_SERVICE,
    redact_keys,
    rows_or_refuse,
    runtime_by_peer,
    split_list,
)
from opnsense_mcp.tools.wireguard_write import (
    WG_CLIENT_WRITE,
    WgWriteError,
    _WgWriteBase,
    _write_error,
)
from opnsense_mcp.utils.safe_log import exception_summary

logger = logging.getLogger(__name__)

PRIVATE_KEY_PLACEHOLDER = "<PASTE THE DEVICE'S OWN PRIVATE KEY HERE>"
ENDPOINT_PLACEHOLDER = "<PUBLIC HOSTNAME OR ADDRESS OF THE FIREWALL>"
LOADS_LATER = (
    "the client was sent as enabled, so if it is in the staged config any later "
    "WireGuard apply loads it, also one made for another change. Remove it first"
)
FULL_TUNNEL = {4: "0.0.0.0/0", 6: "::/0"}

_PUBKEY = re.compile(r"[A-Za-z0-9+/]{43}=")
# The firmware's own mask for a peer name.
_NAME = re.compile(r"[0-9a-zA-Z._\-]{1,64}")
_HOST = re.compile(
    r"(?=.{1,253}\Z)[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*"
)
# Any unbroken run as long as a key, padded or not, plus the words a pasted
# config block carries.
_SECRET_LOOKING = re.compile(
    r"(private|preshared|pre-shared)[\s_-]*key|\[\s*(interface|peer)\s*\]"
    r"|[A-Za-z0-9+/]{43}",
    re.IGNORECASE,
)


class ProvisionError(Exception):
    """A request refused before anything was written."""


def parse_public_key(value: Any) -> str:
    """*value* as a public key, refusing anything else without repeating it.

    The refusal never quotes the input: the likely mistake is pasting a whole
    config, and that holds the private key. A bare private key has the same
    shape as a public one and cannot be told apart here.
    """
    text = value.strip() if isinstance(value, str) else ""
    try:
        raw = base64.b64decode(text, validate=True) if _PUBKEY.fullmatch(text) else b""
    except (binascii.Error, ValueError):
        raw = b""
    # The re-encode rejects a last character with stray low bits, which decodes
    # but is not what any WireGuard tool prints.
    if len(raw) != 32 or not any(raw) or base64.b64encode(raw).decode() != text:
        raise ProvisionError(
            "pubkey must be exactly one WireGuard public key (44 characters of "
            "base64) and nothing else. The input is not repeated here because it "
            "may hold a private key. If it did, treat that key as exposed and "
            "generate a new pair on the device"
        )
    return text


def refuse_secrets(params: dict[str, Any], declared: set[str]) -> None:
    """Refuse undeclared fields and key material in any field but `pubkey`."""
    if set(params) - declared:
        # Not named: the field name is caller input too.
        raise ProvisionError(
            f"unknown field given; this action takes only {', '.join(sorted(declared))}"
        )
    for field in sorted(declared - {"pubkey"}):
        if _SECRET_LOOKING.search(str(params.get(field) or "")):
            raise ProvisionError(
                f"{field} looks like it holds key material or a config block; it "
                f"is refused and not repeated here"
            )


def _held_networks(
    servers: list[dict[str, Any]], clients: list[dict[str, Any]]
) -> list[Any]:
    """Every address or network some instance or client already holds.

    An instance holds its own address, not its whole subnet. A client holds
    whatever its allowed IPs say, which for a routed prefix is the whole prefix.
    Disabled records count: enabling one later must not collide.
    """
    held: list[Any] = []
    try:
        for row in servers:
            held.extend(
                ipaddress.ip_network(ipaddress.ip_interface(entry).ip)
                for entry in split_list(row.get("tunneladdress"))
            )
        for row in clients:
            held.extend(
                ipaddress.ip_network(entry, strict=False)
                for entry in split_list(row.get("tunneladdress"))
            )
    except ValueError as exc:
        raise ProvisionError(
            f"a stored tunnel address cannot be read, so no address can be shown "
            f"to be free: {redact_keys(exc)}"
        ) from exc
    return held


def next_free_address(network: Any, held: list[Any]) -> Any | None:
    """The lowest free host address in *network*, or None.

    Starts one above the network address, which for IPv6 is the subnet-router
    anycast address and for IPv4 the network itself. Jumps over a held range
    rather than stepping through it, so a /64 behind a routed prefix terminates.
    """
    blockers = sorted(
        (h for h in held if h.version == network.version and h.overlaps(network)),
        key=lambda h: int(h.network_address),
    )
    candidate = int(network.network_address) + 1
    last = int(network.broadcast_address) - (1 if network.version == 4 else 0)
    for blocker in blockers:
        if candidate < int(blocker.network_address):
            break
        candidate = max(candidate, int(blocker.broadcast_address) + 1)
    if candidate > last:
        return None
    return type(network.network_address)(candidate)


def allocate(
    instance: dict[str, Any],
    servers: list[dict[str, Any]],
    clients: list[dict[str, Any]],
) -> list[Any]:
    """One free host address per family the instance carries, or a refusal."""
    held = _held_networks(servers, clients)
    pools: dict[int, list[Any]] = {}
    for entry in split_list(instance.get("tunneladdress")):
        interface = ipaddress.ip_interface(entry)
        networks = pools.setdefault(interface.version, [])
        # Without a prefix length the entry names an address, not a network.
        if "/" in entry:
            networks.append(interface.network)
    if not pools:
        raise ProvisionError("the instance has no tunnel address to allocate from")

    addresses = []
    for version, networks in sorted(pools.items()):
        if not networks:
            raise ProvisionError(
                f"the instance's IPv{version} tunnel address has no prefix length, "
                f"so its network is unknown. Set one with set_instance first"
            )
        free = (next_free_address(network, held) for network in networks)
        address = next((a for a in free if a is not None), None)
        if address is None:
            raise ProvisionError(
                f"no free address is left in {', '.join(map(str, networks))}"
            )
        addresses.append(address)
    return addresses


def _endpoint(value: str, port: str) -> str:
    """*value* as host:port, taking the instance's port when none is given."""
    match = re.fullmatch(r"(\[[0-9A-Fa-f:.]+\]|[^\[\]:\s]+)(?::([0-9]{1,5}))?", value)
    if match:
        host, given = match.groups()
        number = given or port
        if host.startswith("["):
            try:
                ipaddress.IPv6Address(host[1:-1])
                valid = True
            except ValueError:
                valid = False
        else:
            valid = bool(_HOST.fullmatch(host))
        if valid and number.isdigit() and 0 < int(number) < 65536:
            return f"{host}:{int(number)}"
    raise ProvisionError(
        "endpoint must be a hostname, an IPv4 address or an [IPv6] address, with "
        "an optional :port"
    )


def _client_networks(value: str) -> list[str]:
    """*value* as a list of networks for the client's AllowedIPs."""
    entries = split_list(value)
    try:
        # A scope id survives the parser and WireGuard rejects the line. A value
        # of only commas would otherwise read as "not given", a full tunnel.
        if "%" in value or bool(value) != bool(entries):
            raise ValueError(value)
        return [str(ipaddress.ip_network(entry, strict=False)) for entry in entries]
    except ValueError:
        raise ProvisionError(
            "allowed_ips must be a comma-joined list of networks"
        ) from None


def _client_dns(value: str) -> list[str]:
    """*value* as a list of resolvers or search domains for the client."""
    entries = split_list(value)
    if value and not entries:
        raise ProvisionError("peer_dns holds no address")
    for entry in entries:
        try:
            ipaddress.ip_address(entry)
            # A scope id is free text to the parser, line breaks included.
            valid = "%" not in entry
        except ValueError:
            valid = bool(_HOST.fullmatch(entry))
        if not valid:
            raise ProvisionError(
                "peer_dns must be a comma-joined list of addresses or domains"
            )
    return entries


def client_side(
    params: dict[str, Any], instance: dict[str, Any], addresses: list[Any]
) -> dict[str, Any]:
    """The client's own settings: the caller's value, else the instance's."""

    def chosen(field: str) -> str:
        value = (
            str(params.get(field) or "").strip()
            or str(instance.get(field) or "").strip()
        )
        # One line break in a value is a new directive in the client's config,
        # and `PostUp` runs as root there.
        if not value.isprintable():
            raise ProvisionError(f"{field} contains a line break or control character")
        return value

    endpoint = chosen("endpoint")
    networks = _client_networks(chosen("allowed_ips"))
    keepalive = str(params.get("keepalive") or "").strip()
    if keepalive and not (
        re.fullmatch(r"[0-9]{1,5}", keepalive) and 0 < int(keepalive) < 65536
    ):
        raise ProvisionError("keepalive must be a number of seconds from 1 to 65535")
    allowed = networks or [FULL_TUNNEL[a.version] for a in addresses]
    # Collapsed, because the two /1 halves of a family are everything too.
    missing = [
        version
        for version, everything in FULL_TUNNEL.items()
        if ipaddress.ip_network(everything)
        not in ipaddress.collapse_addresses(
            n for n in map(ipaddress.ip_network, allowed) if n.version == version
        )
    ]
    return {
        "endpoint": _endpoint(endpoint, str(instance.get("port") or ""))
        if endpoint
        else "",
        "allowed_ips": allowed,
        # Only a tunnel that takes everything in one family reads as if it took
        # everything; a split tunnel is expected to leave traffic out.
        "outside_tunnel": f"IPv{missing[0]}" if len(missing) == 1 else "",
        "full_tunnel_default": not networks,
        "dns": _client_dns(chosen("peer_dns")),
        "keepalive": keepalive,
        "mtu": str(instance.get("mtu") or ""),
    }


def render_config(server_pubkey: str, addresses: list[str], side: dict) -> str:
    """The client's config file, with the private key left as a placeholder."""
    lines = [
        "[Interface]",
        f"PrivateKey = {PRIVATE_KEY_PLACEHOLDER}",
        f"Address = {', '.join(addresses)}",
    ]
    if side["dns"]:
        lines.append(f"DNS = {', '.join(side['dns'])}")
    if side["mtu"].isdigit():
        lines.append(f"MTU = {side['mtu']}")
    lines += [
        "",
        "[Peer]",
        f"PublicKey = {server_pubkey}",
        f"Endpoint = {side['endpoint'] or ENDPOINT_PLACEHOLDER}",
        f"AllowedIPs = {', '.join(side['allowed_ips'])}",
    ]
    if side["keepalive"]:
        lines.append(f"PersistentKeepalive = {side['keepalive']}")
    return "\n".join(lines) + "\n"


def only_known_keys(value: Any, known: frozenset[str]) -> Any:
    """*value* with every key-shaped string redacted unless it is in *known*.

    The result has to carry the server's public key, so the blanket redaction
    the other tools use on errors does not fit. Anything else of that shape is a
    bug somewhere above, and this is where it stops. The caller's own key is not
    exempt: it may be a private key pasted by mistake.
    """
    if isinstance(value, dict):
        return {
            only_known_keys(k, known): only_known_keys(v, known)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [only_known_keys(v, known) for v in value]
    if not isinstance(value, str):
        return value
    return re.sub(
        r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])",
        lambda m: m.group() if m.group() in known else REDACTED,
        value.replace("\\/", "/"),
    )


def _pick_instance(servers: list[dict[str, Any]], wanted: str) -> dict[str, Any]:
    """The one instance *wanted* names, refused unless it takes road warriors."""
    found = [s for s in servers if wanted in (s.get("name"), s.get("uuid"))]
    if len(found) != 1:
        raise ProvisionError(
            f"{len(found)} WireGuard instances match {wanted!r}; exactly one must"
        )
    instance = found[0]
    # The stored settings, not `instance_shape`, which is a label for a reader.
    if str(instance.get("disableroutes", "")) == "1" or instance.get("gateway"):
        raise ProvisionError(
            "this instance has route creation disabled or a gateway set, which is "
            "a site-to-site setup. Only road-warrior instances are supported"
        )
    if str(instance.get("enabled", "")) != "1":
        raise ProvisionError(
            "this instance is disabled, so a client on it could not connect"
        )
    return instance


class ProvisionWgPeerTool(_WgWriteBase):
    """Create a road-warrior client and render its config."""

    name = "provision_wg_peer"
    description = (
        "Create a road-warrior WireGuard client from its public key: picks the "
        "next free tunnel address and returns the client's config with a "
        "placeholder for the private key. Stages by default"
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Peer name"},
            "pubkey": {
                "type": "string",
                "description": (
                    "The client's public key, generated on the device. Never "
                    "pass a private key or a config block"
                ),
            },
            "instance": {
                "type": "string",
                "description": "The instance to join, by name or uuid",
            },
            "endpoint": {
                "type": "string",
                "description": (
                    "provision_peer: public host[:port] the client dials, by "
                    "default the value stored on the instance"
                ),
                "optional": True,
            },
            "allowed_ips": {
                "type": "string",
                "description": (
                    "provision_peer: networks the client sends through the tunnel, "
                    "by default the value stored on the instance, else everything"
                ),
                "optional": True,
            },
            "peer_dns": {
                "type": "string",
                "description": (
                    "provision_peer: DNS servers for the client, by default the "
                    "value stored on the instance"
                ),
                "optional": True,
            },
            "keepalive": {"type": "string", "optional": True},
            "apply": {
                "type": "boolean",
                "optional": True,
                "default": False,
                "description": (
                    "Load the change now. Omitted, the peer is written to "
                    "config and left staged until something else applies it."
                ),
            },
        },
        "required": ["name", "pubkey", "instance"],
    }

    def __init__(self, client: Any) -> None:
        """Store the client and the lock that serialises allocation."""
        super().__init__(client)
        # Two calls in flight would both read the list before either writes and
        # pick the same address.
        self._allocating = asyncio.Lock()

    async def _clients(self) -> list[dict[str, Any]]:
        """Every client on the firewall, whichever instance it is on."""
        return rows_or_refuse(
            await self._search(WG_CLIENT["search"]), "wireguard peers"
        )

    async def execute(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Allocate, create, check what was stored, and optionally apply."""
        params = params or {}
        if not self.client:
            return self._no_client()
        try:
            refuse_secrets(params, set(self.input_schema["properties"]))
            pubkey = parse_public_key(params.get("pubkey"))
            name = str(params.get("name") or "").strip()
            if not _NAME.fullmatch(name):
                raise ProvisionError(
                    "name must be 1 to 64 letters, digits, dots, dashes or underscores"
                )
            wanted = str(params.get("instance") or "").strip()
            if not wanted:
                raise ProvisionError("instance is required")
            if not isinstance(params.get("apply") or False, bool):
                raise ProvisionError("apply must be true or false")
            async with self._allocating:
                return await self._provision(params, name, pubkey, wanted)
        except ProvisionError as exc:
            return {"status": "error", "error": redact_keys(exc), "created": False}

    async def _provision(
        self, params: dict[str, Any], name: str, pubkey: str, wanted: str
    ) -> dict[str, Any]:
        """Everything after the input has been checked."""
        try:
            servers = rows_or_refuse(
                await self._search(WG_SERVER["search"]), "wireguard instances"
            )
            clients = await self._clients()
        except Exception as exc:  # noqa: BLE001
            # Not `logger.exception`: see ListWgInstancesTool.
            logger.error("Failed to read WireGuard state: %s", exception_summary(exc))
            raise ProvisionError(f"could not read the current state: {exc}") from None

        instance = _pick_instance(servers, wanted)
        instance_uuid = str(instance.get("uuid") or "")
        server_pubkey = self._check_keys(pubkey, instance, servers, clients)
        if any(
            c.get("name") == name and instance_uuid in split_list(c.get("servers"))
            for c in clients
        ):
            raise ProvisionError(f"the instance already has a client named {name!r}")

        addresses = allocate(instance, servers, clients)
        side = client_side(params, instance, addresses)
        tunnel = [f"{address}/{address.max_prefixlen}" for address in addresses]
        record = {
            "enabled": "1",
            "name": name,
            "pubkey": pubkey,
            "tunneladdress": ",".join(tunnel),
            "keepalive": side["keepalive"],
            "servers": instance_uuid,
        }

        uuid, problem = await self._create(record)
        if problem:
            return only_known_keys(problem, frozenset({server_pubkey}))

        result: dict[str, Any] = {
            "status": "success",
            "created": True,
            "uuid": uuid,
            "name": name,
            "instance": {"uuid": instance_uuid, "name": instance.get("name", "")},
            "tunnel_addresses": tunnel,
            "client_config": render_config(server_pubkey, tunnel, side),
            "fill_in": ["PrivateKey"] + ([] if side["endpoint"] else ["Endpoint"]),
            "full_tunnel_default": side["full_tunnel_default"],
            "undo": _undo(uuid),
        }
        if side["outside_tunnel"]:
            result["warning"] = (
                f"this is not a full tunnel: {side['outside_tunnel']} traffic of the "
                f"client goes outside it"
            )
        result.update(await self._load(bool(params.get("apply")), record, uuid))
        if result["applied"] and result.get("verified"):
            device = str(instance.get("interface") or "")
            result.update(await self._kernel_has(device, name))
        return only_known_keys(result, frozenset({server_pubkey}))

    @staticmethod
    def _check_keys(
        pubkey: str,
        instance: dict[str, Any],
        servers: list[dict[str, Any]],
        clients: list[dict[str, Any]],
    ) -> str:
        """The server's public key, once neither key is one it must not be.

        WireGuard keys a peer by its public key, so a second client with the
        same one takes the first one's addresses away from it.
        """
        private = {
            str(row.get(field) or "")
            for row in [*servers, *clients]
            for field in ("privkey", "psk")
        }
        if pubkey in private | {str(s.get("pubkey") or "") for s in servers}:
            raise ProvisionError(
                "pubkey is a key this firewall already uses for something else"
            )
        holder = next((c for c in clients if c.get("pubkey") == pubkey), None)
        if holder:
            raise ProvisionError(
                f"client {holder.get('name', '')!r} ({holder.get('uuid', '')}) "
                f"already uses this public key"
            )
        try:
            server_pubkey = parse_public_key(instance.get("pubkey"))
        except ProvisionError:
            server_pubkey = ""
        if not server_pubkey or server_pubkey in private:
            raise ProvisionError("the instance has no usable public key stored")
        return server_pubkey

    async def _create(self, record: dict[str, str]) -> tuple[str, dict[str, Any]]:
        """Add the peer, then confirm what the firewall stored.

        Returns the uuid and an empty dict, or a result describing the problem.
        A failed add is checked against the list too, because a request that
        timed out may still have been carried out.
        """
        saved_uuid = ""
        refused = False
        failure: dict[str, Any] = {}
        try:
            saved = await self._post(
                WG_CLIENT_WRITE["add"], "client", record, "the new client"
            )
            saved_uuid = str(saved.get("uuid") or "")
        except WgWriteError as exc:
            failure = _write_error(exc)
            refused = bool(exc.validations)
        except Exception as exc:  # noqa: BLE001
            # The transport's wording for a body that says `result: failed` and
            # for a 4xx. A timeout or a 5xx leaves the outcome open.
            refused = str(exc).startswith(("API error:", "HTTP 4"))
            logger.error(
                "Failed to create WireGuard client: %s", exception_summary(exc)
            )
            failure = {"status": "error", "error": redact_keys(exc)}
        if refused:
            return "", failure | {"created": False}

        try:
            clients = await self._clients()
        except Exception as exc:  # noqa: BLE001
            check = f"the client list could not be read back: {redact_keys(exc)}"
            if failure:
                return "", failure | _unknown(record, check)
            return saved_uuid, _left_behind(saved_uuid, record, check)

        # By uuid, or by everything that was sent. Not by key alone: another
        # writer may have added the same key, and the undo would name its peer.
        sent = ("name", "pubkey", "tunneladdress", "servers")
        stored = next(
            (
                c
                for c in clients
                if (saved_uuid and c.get("uuid") == saved_uuid)
                or (not saved_uuid and not _differing(c, record, sent))
            ),
            None,
        )
        if failure:
            if stored is None:
                # Not proof of absence: the firewall may still be saving it.
                return "", failure | _unknown(record, "the client is not listed yet")
            uuid = str(stored.get("uuid") or "")
            return uuid, _left_behind(
                uuid,
                record,
                f"{failure['error']}. A client with exactly the values sent is "
                f"listed all the same, so the add most likely went through",
            )
        if stored is None:
            return saved_uuid, _left_behind(
                saved_uuid,
                record,
                "the save was accepted but the client is not listed",
                created=None,
            )

        uuid = str(stored.get("uuid") or saved_uuid)
        wrong = _differing(stored, record, (*sent, "enabled"))
        if wrong:
            return uuid, _left_behind(
                uuid, record, f"stored differently than sent: {', '.join(wrong)}"
            )
        # Another writer, such as the web UI, is outside the lock.
        others = [c for c in clients if c is not stored]
        ours = [ipaddress.ip_network(a) for a in split_list(record["tunneladdress"])]
        try:
            held = _held_networks([], others)
        except ProvisionError as exc:
            return uuid, _left_behind(uuid, record, str(exc))
        taken = [
            str(a)
            for a in ours
            if any(h.version == a.version and h.overlaps(a) for h in held)
        ]
        if any(c.get("pubkey") == record["pubkey"] for c in others):
            taken.append("this public key")
        if taken:
            return uuid, _left_behind(
                uuid,
                record,
                f"another client was given {' and '.join(taken)} at the same time",
            )
        return uuid, {}

    async def _load(
        self, should_apply: bool, record: dict[str, str], uuid: str
    ) -> dict[str, Any]:
        """Apply when asked. Never raises: the peer exists by now."""
        try:
            out = await self._apply_and_verify(
                should_apply=should_apply,
                base=WG_CLIENT["get"],
                key="client",
                uuid=uuid,
                expected={
                    field: record[field]
                    for field in ("name", "pubkey", "tunneladdress", "servers")
                },
            )
        except Exception as exc:  # noqa: BLE001
            out = {"applied": False, "staged": True, "apply_error": redact_keys(exc)}
        if out["staged"]:
            # Not "call again": a second provision is refused as a duplicate.
            state = "the load is not confirmed" if should_apply else "not loaded"
            out["note"] = (
                f"in the config, {state}. To load it: action=set_peer, "
                f"uuid={uuid}, name={record['name']}, apply=true"
            )
        return out

    async def _kernel_has(self, device: str, name: str) -> dict[str, Any]:
        """Whether the running interface holds the peer after an apply."""
        try:
            show = rows_or_refuse(await self._search(WG_SERVICE["show"]), "wg runtime")
        except Exception as exc:  # noqa: BLE001
            return {"verified": False, "verify_error": redact_keys(exc)}
        if (device, name) in runtime_by_peer(show):
            return {}
        return {
            "verified": False,
            "verify_error": f"applied, but {device} does not list the client yet",
        }


def _differing(
    stored: dict[str, Any], record: dict[str, str], fields: tuple[str, ...]
) -> list[str]:
    """The fields that differ, with list fields compared in any order."""
    return [
        field
        for field in fields
        if sorted(split_list(stored.get(field))) != sorted(split_list(record[field]))
    ]


def _unknown(record: dict[str, str], why: str) -> dict[str, Any]:
    """What to add to a failure when the add may still have gone through."""
    return {
        "created": None,
        "name": record["name"],
        "check": (
            f"{why}, so it is unknown whether the client was created. Look for "
            f"{record['name']!r} with action=list_peers before trying again"
        ),
        "warning": LOADS_LATER,
    }


def _undo(uuid: str) -> str:
    """How to remove the peer this call created."""
    return (
        f"action=delete_peer, uuid={uuid}, apply=true. The first call returns a "
        f"confirm token; repeat it with that token"
    )


def _left_behind(
    uuid: str, record: dict[str, str], why: str, created: bool | None = True
) -> dict[str, Any]:
    """A failure after the peer was written, or may have been (`created=None`)."""
    return {
        "status": "error",
        "error": redact_keys(why),
        "created": created,
        "uuid": uuid,
        "name": record["name"],
        "tunnel_addresses": split_list(record["tunneladdress"]),
        "instance_uuid": record["servers"],
        "applied": False,
        "staged": created,
        "warning": LOADS_LATER,
        "undo": _undo(uuid)
        if uuid
        else f"find {record['name']!r} with action=list_peers, then delete_peer",
    }
