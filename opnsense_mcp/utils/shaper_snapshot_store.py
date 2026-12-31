"""Snapshots of the traffic shaper, kept on disk so they outlive the server.

A snapshot is one JSON file in ``shaper-snapshots`` under
``OPNSENSE_BACKUP_DIR``, readable by the server's user only. Without a usable
directory it is kept in memory, and :func:`snapshot_notes` says so for the
answer that hands out its id. The newest ``MAX_SNAPSHOTS`` are kept.

A snapshot holds the firewall's rules, addresses included, but no secrets. Its
``firewall`` says which one it is of, see :mod:`~opnsense_mcp.utils.firewall_identity`.
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import os
import re
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from opnsense_mcp.utils.backup_dir import BackupDirError, backup_dir

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)

SNAPSHOT_SUBDIR = "shaper-snapshots"
MAX_SNAPSHOTS = 100

# The id becomes a file name, so nothing but a uuid may reach the path.
_SNAPSHOT_ID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")

_MARK = re.compile(r"[0-9a-f]{64}")

_ROW_LISTS = ("search_pipes", "search_queues", "search_rules")

_SNAPSHOT_STORE: dict[str, dict[str, Any]] = {}
# Why a snapshot of this process is not on disk; "" when it is.
_NOT_PERSISTED: dict[str, str] = {}


class SnapshotError(Exception):
    """A snapshot file exists but cannot be used."""


def _now_iso() -> str:
    """Return current UTC time as ISO-8601 string."""
    return datetime.now(UTC).isoformat()


def _is_snapshot_id(value: str) -> bool:
    """Whether *value* has the form of an id this store hands out."""
    return _SNAPSHOT_ID.fullmatch(value) is not None


def _snapshot_dir() -> Path:
    """The snapshot directory. It may not exist."""
    return backup_dir() / SNAPSHOT_SUBDIR


def _prune(directory: Path, keep: str) -> None:
    """Delete the oldest files over the limit, never the one just written."""
    try:
        others = sorted(
            (
                (path.stat().st_mtime_ns, path)
                for path in directory.glob("*.json")
                if _is_snapshot_id(path.stem) and path.stem != keep
            ),
            reverse=True,
        )
        for _mtime, path in others[MAX_SNAPSHOTS - 1 :]:
            path.unlink(missing_ok=True)
    except OSError as exc:
        logger.warning("Could not remove old shaper snapshots: %s", exc)


def _persist(snapshot: dict[str, Any]) -> str:
    """Write *snapshot* to disk. Return why that failed, or an empty string."""
    snapshot_id = snapshot["snapshot_id"]
    try:
        directory = _snapshot_dir()
        # The parent is not created: in a container a missing mount would be
        # replaced by a directory that is lost with the container.
        directory.mkdir(mode=0o700, exist_ok=True)
        directory.chmod(0o700)
        text = json.dumps(snapshot)
        temporary = directory / f".{snapshot_id}.tmp"
        try:
            handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(handle, "w", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            temporary.replace(directory / f"{snapshot_id}.json")
        except OSError:
            temporary.unlink(missing_ok=True)
            raise
    except (OSError, TypeError, ValueError) as exc:
        logger.warning("Shaper snapshot %s kept in memory only: %s", snapshot_id, exc)
        return str(exc)
    _prune(directory, snapshot_id)
    return ""


def _cake_is_whole(cake: Any) -> bool:
    """Whether the CAKE part says what it is, and holds what it claims to."""
    if not isinstance(cake, dict):
        return False
    return cake.get("availability") != "read" or all(
        isinstance(cake.get(key), dict) for key in ("general", "entries")
    )


def card_marks(snapshot_id: str, cards: set[str]) -> list[str]:
    """What the snapshot stores of *cards*."""
    return sorted(
        hashlib.sha256(f"{snapshot_id} {card}".encode()).hexdigest() for card in cards
    )


def _is_marks(firewall: Any) -> bool:
    """Whether *firewall* is what :func:`card_marks` makes of one card or more."""
    return (
        isinstance(firewall, list)
        and bool(firewall)
        and all(isinstance(m, str) and _MARK.fullmatch(m) for m in firewall)
    )


def _load(snapshot_id: str) -> dict[str, Any] | None:
    """Read a snapshot file, or None when there is none.

    Raises:
        SnapshotError: the file cannot be read or is not a whole snapshot.
    """
    try:
        text = (_snapshot_dir() / f"{snapshot_id}.json").read_text(encoding="utf-8")
        snapshot = json.loads(text)
    except FileNotFoundError:
        return None
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise SnapshotError(f"snapshot {snapshot_id} is damaged: {exc}") from exc
    except BackupDirError:  # nothing is stored
        return None
    except OSError as exc:
        raise SnapshotError(f"snapshot {snapshot_id} cannot be read: {exc}") from exc
    # A missing row list would read as "there were no rules", and a restore
    # with remove_orphans would delete them all.
    if (
        not isinstance(snapshot, dict)
        or snapshot.get("snapshot_id") != snapshot_id
        or not all(isinstance(snapshot.get(key), list) for key in _ROW_LISTS)
        or not _cake_is_whole(snapshot.get("cake", {}))
        or ("firewall" in snapshot and not _is_marks(snapshot["firewall"]))
    ):
        raise SnapshotError(f"snapshot {snapshot_id} is damaged: parts are missing")
    return snapshot


def capture_snapshot(
    settings_get: dict[str, Any],
    search_pipes: list[dict[str, Any]],
    search_queues: list[dict[str, Any]],
    search_rules: list[dict[str, Any]],
    timestamp: str | None = None,
    description: str = "",
    cake: dict[str, Any] | None = None,
    cards: set[str] | None = None,
) -> str:
    """Store a full shaper snapshot and return its unique id.

    *cake* is ``{"availability", "reason", "general", "entries"}``, with the
    last two only when CAKE was read. *cards* are the hardware addresses of the
    firewall's network cards, empty when they could not be read.
    """
    snapshot_id = str(uuid.uuid4())
    snapshot = {
        "snapshot_id": snapshot_id,
        "created_at": timestamp or _now_iso(),
        "description": description,
        "settings_get": copy.deepcopy(settings_get),
        "search_pipes": copy.deepcopy(search_pipes),
        "search_queues": copy.deepcopy(search_queues),
        "search_rules": copy.deepcopy(search_rules),
    }
    if cake is not None:
        snapshot["cake"] = copy.deepcopy(cake)
    if cards:
        snapshot["firewall"] = card_marks(snapshot_id, cards)
    _SNAPSHOT_STORE[snapshot_id] = snapshot
    _NOT_PERSISTED[snapshot_id] = _persist(snapshot)
    while len(_SNAPSHOT_STORE) > MAX_SNAPSHOTS:
        oldest = next(iter(_SNAPSHOT_STORE))
        del _SNAPSHOT_STORE[oldest], _NOT_PERSISTED[oldest]
    return snapshot_id


def get_snapshot(snapshot_id: str) -> dict[str, Any] | None:
    """Return a copy of the snapshot, from memory or else from disk, or None.

    Raises:
        SnapshotError: its file is damaged or unreadable.
    """
    snap = _SNAPSHOT_STORE.get(snapshot_id)
    if snap is not None:
        return copy.deepcopy(snap)
    return _load(snapshot_id) if _is_snapshot_id(snapshot_id) else None


def snapshot_notes(snapshot_id: str) -> tuple[bool | None, list[str]]:
    """Whether a snapshot of this process is on disk, and what limits it.

    None for an id this process did not capture.
    """
    snapshot = _SNAPSHOT_STORE.get(snapshot_id)
    if snapshot is None:
        return None, []
    notes: list[str] = []
    if reason := _NOT_PERSISTED[snapshot_id]:
        notes.append(
            f"Snapshot {snapshot_id} is kept in memory only and is lost when the "
            f"server restarts: {reason}"
        )
    cake = snapshot.get("cake") or {}
    if cake.get("availability") == "unreadable":
        notes.append(
            f"Snapshot {snapshot_id} holds no CAKE settings, so restoring it "
            f"leaves CAKE alone: {cake.get('reason')}"
        )
    if not snapshot.get("firewall"):
        notes.append(
            f"Snapshot {snapshot_id} does not say which firewall it is of, as the "
            "network cards could not be read. Restoring it onto another one would "
            "not be refused."
        )
    return not reason, notes


def list_snapshots() -> list[dict[str, str]]:
    """Return a summary list of the snapshots this process captured."""
    return [
        {
            "snapshot_id": sid,
            "created_at": snap["created_at"],
            "description": snap.get("description", ""),
        }
        for sid, snap in _SNAPSHOT_STORE.items()
    ]


def build_restore_plan(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Build a structured restore plan from a snapshot blob (no API I/O)."""
    pipes = []
    for row in snapshot.get("search_pipes", []):
        uuid_val = row.get("uuid", "")
        if uuid_val:
            pipes.append(
                {
                    "action": "set_pipe",
                    "uuid": uuid_val,
                    "search_row": dict(row),
                }
            )

    queues = []
    for row in snapshot.get("search_queues", []):
        uuid_val = row.get("uuid", "")
        if uuid_val:
            queues.append(
                {
                    "action": "set_queue",
                    "uuid": uuid_val,
                    "search_row": dict(row),
                }
            )

    rules = []
    for row in snapshot.get("search_rules", []):
        uuid_val = row.get("uuid", "")
        if uuid_val:
            rules.append(
                {
                    "action": "set_rule",
                    "uuid": uuid_val,
                    "search_row": dict(row),
                }
            )

    return {
        "snapshot_id": snapshot.get("snapshot_id", ""),
        "created_at": snapshot.get("created_at", ""),
        "description": snapshot.get("description", ""),
        "pipes": pipes,
        "queues": queues,
        "rules": rules,
    }


def clear_snapshots() -> None:
    """Forget the snapshots in memory, as a restart does. Files stay."""
    _SNAPSHOT_STORE.clear()
    _NOT_PERSISTED.clear()
