"""Shaper snapshots on disk: they outlive the server, or the caller is told."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from opnsense_mcp.tools.shaper_pipes import AddShaperPipeTool
from opnsense_mcp.tools.shaper_snapshot import RestoreShaperSnapshotTool
from opnsense_mcp.utils import shaper_snapshot_store as store
from tests.shaper_firewall import ShaperFirewall

ROWS = [{"uuid": "p", "description": "Pipe"}]
NEW_PIPE = {"description": "p", "bandwidth": 10, "apply": False}


@pytest.fixture
def folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An existing backup directory; returns where the snapshots go."""
    monkeypatch.setenv("OPNSENSE_BACKUP_DIR", str(tmp_path))
    store.clear_snapshots()
    return tmp_path / store.SNAPSHOT_SUBDIR


def capture(description: str = "") -> str:
    return store.capture_snapshot({}, ROWS, [], [], description=description)


def test_another_process_reads_the_snapshot(folder: Path) -> None:
    snapshot_id = capture("before")
    code = (
        "import json, sys;"
        "from opnsense_mcp.utils.shaper_snapshot_store import get_snapshot;"
        "print(json.dumps(get_snapshot(sys.argv[1])))"
    )
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code, snapshot_id],
        capture_output=True,
        text=True,
        check=True,
        cwd=Path(__file__).parent.parent,
        env={**os.environ, "OPNSENSE_BACKUP_DIR": str(folder.parent)},
    )

    assert json.loads(done.stdout) == store.get_snapshot(snapshot_id)


def test_files_are_private_and_nothing_else_is_left(folder: Path) -> None:
    folder.mkdir(mode=0o755)
    folder.chmod(0o755)
    old_umask = os.umask(0)
    try:
        snapshot_id = capture()
    finally:
        os.umask(old_umask)

    assert [p.name for p in folder.iterdir()] == [f"{snapshot_id}.json"]
    assert (folder / f"{snapshot_id}.json").stat().st_mode & 0o777 == 0o600
    assert folder.stat().st_mode & 0o777 == 0o700


def test_a_write_that_fails_halfway_leaves_no_file(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def full(_fd: int) -> None:
        # Nobody may find the file under its name before it is whole.
        assert list(folder.glob("*.json")) == []
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(store.os, "fsync", full)
    snapshot_id = capture()

    assert list(folder.iterdir()) == []
    persisted, notes = store.snapshot_notes(snapshot_id)
    assert persisted is False
    assert "No space left" in notes[0]


@pytest.mark.parametrize(
    "crafted",
    ["../secret", "../../etc/passwd", "/etc/passwd", "", ".", "x" * 36, "secret\n"],
)
def test_a_crafted_id_reads_nothing(folder: Path, crafted: str) -> None:
    capture()
    whole = {"snapshot_id": crafted, **{key: [] for key in store._ROW_LISTS}}
    (folder.parent / "secret.json").write_text(json.dumps(whole))
    (folder / "secret.json").write_text(json.dumps(whole))

    assert store.get_snapshot(crafted) is None


def test_the_newest_are_kept(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(store, "MAX_SNAPSHOTS", 3)
    folder.mkdir()
    (folder / "notes.json").write_text("not ours")
    ids = []
    for age in range(5):
        ids.append(capture())
        os.utime(folder / f"{ids[-1]}.json", (1000 + age, 1000 + age))
    # A clock set back makes the newest file look like the oldest.
    monkeypatch.setattr(store.os, "fsync", lambda fd: os.utime(fd, (1, 1)))
    ids.append(capture())
    store.clear_snapshots()

    kept = {p.stem for p in folder.glob("*.json")}
    assert kept == {"notes", *ids[-3:]}
    assert store.get_snapshot(ids[0]) is None
    assert store.get_snapshot(ids[-1]) is not None


def test_memory_is_bounded_without_a_directory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store.clear_snapshots()
    monkeypatch.setattr(store, "MAX_SNAPSHOTS", 3)
    ids = [capture() for _ in range(5)]

    assert [s["snapshot_id"] for s in store.list_snapshots()] == ids[-3:]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "damage",
    [
        lambda text: text[: len(text) // 2],
        lambda _text: "",
        lambda _text: "[]",
        lambda text: json.dumps({**json.loads(text), "snapshot_id": str(uuid.uuid4())}),
        lambda text: json.dumps({**json.loads(text), "search_rules": None}),
        lambda text: json.dumps({**json.loads(text), "cake": {"availability": "read"}}),
        lambda _text: b"\xff\xfe",
    ],
)
async def test_a_damaged_file_is_an_error_and_restores_nothing(
    folder: Path, damage: object
) -> None:
    firewall = ShaperFirewall()
    added = await AddShaperPipeTool(firewall).execute(NEW_PIPE)
    snapshot_id = added["snapshot_id"]
    path = folder / f"{snapshot_id}.json"
    damaged = damage(path.read_text())  # type: ignore[operator]
    path.write_bytes(damaged if isinstance(damaged, bytes) else damaged.encode())
    store.clear_snapshots()
    firewall.calls.clear()

    result = await RestoreShaperSnapshotTool(firewall).execute(
        {"snapshot_id": snapshot_id, "remove_orphans": True}
    )

    assert result["status"] == "error"
    assert result["structured"]["error_code"] == "snapshot_damaged"
    assert firewall.calls == []


def _unset(monkeypatch: pytest.MonkeyPatch, _tmp: Path) -> None:
    monkeypatch.delenv("OPNSENSE_BACKUP_DIR", raising=False)


def _missing(monkeypatch: pytest.MonkeyPatch, tmp: Path) -> None:
    monkeypatch.setenv("OPNSENSE_BACKUP_DIR", str(tmp / "never-mounted"))


def _a_file(monkeypatch: pytest.MonkeyPatch, tmp: Path) -> None:
    (tmp / store.SNAPSHOT_SUBDIR).write_text("in the way")
    monkeypatch.setenv("OPNSENSE_BACKUP_DIR", str(tmp))


def _read_only(monkeypatch: pytest.MonkeyPatch, tmp: Path) -> None:
    """As an error, since root ignores the mode of a directory."""

    def refuse(*_args: object, **_kwargs: object) -> int:
        raise PermissionError(30, "Read-only file system")

    monkeypatch.setenv("OPNSENSE_BACKUP_DIR", str(tmp))
    monkeypatch.setattr(store.os, "open", refuse)


def _in_the_repository(monkeypatch: pytest.MonkeyPatch, _tmp: Path) -> None:
    monkeypatch.setenv("OPNSENSE_BACKUP_DIR", str(Path(__file__).parent))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "setup", [_unset, _missing, _a_file, _read_only, _in_the_repository]
)
async def test_an_unusable_directory_is_reported_and_memory_works(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, setup: object
) -> None:
    setup(monkeypatch, tmp_path)  # type: ignore[operator]
    firewall = ShaperFirewall()
    added = await AddShaperPipeTool(firewall).execute(NEW_PIPE)

    assert added["status"] == "success"
    assert added["snapshot_persisted"] is False
    assert any("memory only" in hint for hint in added["hints"])
    assert store.get_snapshot(added["snapshot_id"]) is not None
    # A missing mount must not be papered over with a directory of our own.
    assert not (tmp_path / "never-mounted").exists()
    assert not (Path(__file__).parent / store.SNAPSHOT_SUBDIR).exists()


@pytest.mark.asyncio
async def test_a_stored_snapshot_is_reported_as_stored(folder: Path) -> None:
    added = await AddShaperPipeTool(ShaperFirewall()).execute(NEW_PIPE)

    assert added["snapshot_persisted"] is True
    assert not any("memory only" in hint for hint in added["hints"])
