"""A shaper snapshot goes back onto the firewall it came from, and no other.

The two failures to avoid: writing one firewall's shaper into another, and
refusing a rollback on the right firewall because its name, its address or a
card changed.
"""

from __future__ import annotations

import copy
import json
from typing import TYPE_CHECKING, Any

import pytest

from opnsense_mcp.tools.shaper_pipes import AddShaperPipeTool
from opnsense_mcp.tools.shaper_snapshot import RestoreShaperSnapshotTool
from opnsense_mcp.utils import shaper_snapshot_store as store
from opnsense_mcp.utils.api import RequestError
from opnsense_mcp.utils.firewall_identity import INTERFACES, read_cards
from opnsense_mcp.utils.shaper_mutation import capture_pre_mutation_snapshot
from tests.cake_firewall import INTERFACE_ROWS
from tests.shaper_firewall import ShaperFirewall
from tests.test_shaper_write_fields import PIPE

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

pytestmark = pytest.mark.asyncio

NEW_PIPE = {"description": "p", "bandwidth": 10, "apply": False}


@pytest.fixture
def firewall(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ShaperFirewall:
    """A firewall with two network cards, and an empty snapshot store."""
    monkeypatch.setenv("OPNSENSE_BACKUP_DIR", str(tmp_path))
    store.clear_snapshots()
    return ShaperFirewall()


def other_firewall() -> ShaperFirewall:
    """The same settings and interface names on other hardware."""
    other = ShaperFirewall()
    for number, row in enumerate(other.interfaces):
        for key in ("macaddr", "macaddr_hw"):
            if row.get(key, "").startswith("52:"):
                row[key] = f"52:54:00:99:99:{number:02x}"
    return other


async def restore(firewall: ShaperFirewall, snapshot_id: str, **params: Any) -> Any:
    return await RestoreShaperSnapshotTool(firewall).execute(
        {"snapshot_id": snapshot_id, **params}
    )


def forget_origin(tmp_path: Path, snapshot_id: str) -> None:
    """Make the file one of a version before origins, and restart the server."""
    path = tmp_path / store.SNAPSHOT_SUBDIR / f"{snapshot_id}.json"
    snapshot = json.loads(path.read_text())
    del snapshot["firewall"]
    path.write_text(json.dumps(snapshot))
    store.clear_snapshots()


@pytest.mark.parametrize("restart", [False, True])
@pytest.mark.parametrize("remove_orphans", [False, True])
async def test_another_firewall_is_refused_before_any_write_or_token(
    firewall: ShaperFirewall, restart: bool, remove_orphans: bool
) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    if restart:
        store.clear_snapshots()
    other = other_firewall()
    await AddShaperPipeTool(other).execute(NEW_PIPE)
    before = copy.deepcopy(other.nodes)
    other.calls.clear()

    result = await restore(other, snapshot_id, remove_orphans=remove_orphans)

    assert result["status"] == "error"
    assert result["structured"]["error_code"] == "other_firewall"
    assert result["structured"]["snapshot_origin"] == "other_firewall"
    assert result["structured"]["applied"] is False
    assert "confirm_token" not in result
    assert other.nodes == before
    assert [endpoint for _method, endpoint, _body in other.calls] == [INTERFACES]


async def test_a_token_does_not_carry_over_to_another_firewall(
    firewall: ShaperFirewall,
) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    await AddShaperPipeTool(firewall).execute(NEW_PIPE)
    plan = await restore(firewall, snapshot_id, remove_orphans=True)
    assert plan["status"] == "confirmation_required"
    assert plan["structured"]["snapshot_origin"] == "this_firewall"
    assert plan["hints"] == []
    firewall.interfaces = other_firewall().interfaces
    firewall.calls.clear()

    result = await restore(
        firewall, snapshot_id, remove_orphans=True, confirm=plan["confirm_token"]
    )

    assert result["structured"]["error_code"] == "other_firewall"
    assert firewall.writes() == []


def _unchanged(_rows: list[dict[str, Any]]) -> None:
    pass


def _readdressed(rows: list[dict[str, Any]]) -> None:
    for row in rows:
        row.update(addr4="203.0.113.9/24", description="Renamed", identifier="opt99")


def _one_card_replaced(rows: list[dict[str, Any]]) -> None:
    rows[0].update(macaddr="52:54:00:77:77:77", macaddr_hw="52:54:00:77:77:77")


def _address_spoofed(rows: list[dict[str, Any]]) -> None:
    del rows[1:]
    rows[0].update(macaddr="02:00:00:00:00:01", config={"spoofmac": "02:0..."})


def _upper_case(rows: list[dict[str, Any]]) -> None:
    for row in rows:
        row["macaddr_hw"] = row.get("macaddr_hw", "").upper()


@pytest.mark.parametrize(
    "change",
    [_unchanged, _readdressed, _one_card_replaced, _address_spoofed, _upper_case],
)
async def test_the_same_firewall_is_not_refused(
    firewall: ShaperFirewall, change: Callable[[list[dict[str, Any]]], None]
) -> None:
    # As the real client holds them: by name first, by address after a restart.
    firewall.base_url = "https://fw.example.net"  # type: ignore[attr-defined]
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    store.clear_snapshots()
    firewall.base_url = "https://203.0.113.1"  # type: ignore[attr-defined]
    change(firewall.interfaces)

    result = await restore(firewall, snapshot_id)

    assert result["status"] == "success", result
    assert result["structured"]["snapshot_origin"] == "this_firewall"
    assert result["structured"]["applied"] is True
    assert not any("unknown" in hint for hint in result["hints"])


@pytest.mark.parametrize("make", [ShaperFirewall, other_firewall])
async def test_a_snapshot_without_origin_is_restored_and_says_so(
    firewall: ShaperFirewall, tmp_path: Path, make: Callable[[], ShaperFirewall]
) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    forget_origin(tmp_path, snapshot_id)

    result = await restore(make(), snapshot_id)

    assert result["status"] == "success", result
    assert result["structured"]["snapshot_origin"] == "unknown"
    assert any(snapshot_id in hint for hint in result["hints"])


async def test_the_question_says_that_the_origin_is_unknown(
    firewall: ShaperFirewall, tmp_path: Path
) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    forget_origin(tmp_path, snapshot_id)
    await AddShaperPipeTool(firewall).execute(NEW_PIPE)

    plan = await restore(firewall, snapshot_id, remove_orphans=True)

    assert plan["status"] == "confirmation_required"
    assert plan["structured"]["snapshot_origin"] == "unknown"
    assert len(plan["hints"]) == 1


async def test_without_the_privilege_writes_and_restores_still_work(
    firewall: ShaperFirewall,
) -> None:
    known = await capture_pre_mutation_snapshot(firewall)
    firewall.http_errors["/api/interfaces/"] = 403
    added = await AddShaperPipeTool(firewall).execute(NEW_PIPE)
    assert added["status"] == "success"
    assert "firewall" not in (store.get_snapshot(added["snapshot_id"]) or {})

    for snapshot_id in (known, added["snapshot_id"]):
        result = await restore(firewall, snapshot_id)
        assert result["status"] == "success", result
        assert result["structured"]["snapshot_origin"] == "unknown"


@pytest.mark.parametrize("remove_orphans", [False, True])
async def test_one_lost_answer_does_not_let_another_firewall_through(
    firewall: ShaperFirewall, remove_orphans: bool
) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)

    class LosesOne(ShaperFirewall):
        lost = False

        async def _make_request(
            self, method: str, endpoint: str, call_class: str = "read", **kwargs: Any
        ) -> Any:
            if endpoint == INTERFACES and not self.lost:
                self.lost = True
                raise RequestError("Request timed out")
            return await super()._make_request(method, endpoint, call_class, **kwargs)

    other = LosesOne()
    other.interfaces = other_firewall().interfaces
    # An object that the snapshot lacks, so that a deletion plan is due.
    other.pipes["orphan"] = {**other.pipes[PIPE], "number": "10007"}
    stored = store.list_snapshots()

    result = await restore(other, snapshot_id, remove_orphans=remove_orphans)

    assert other.lost
    assert result["structured"]["error_code"] == "other_firewall"
    assert "confirm_token" not in result
    assert "deletion_plan" not in result["structured"]
    assert other.writes() == []
    # A new snapshot could push the oldest out of the store.
    assert store.list_snapshots() == stored


async def test_cards_that_stay_unreadable_do_not_stop_a_restore(
    firewall: ShaperFirewall,
) -> None:
    """By design also on another firewall: nothing there says that it is one."""
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    other = other_firewall()
    other.http_errors["/api/interfaces/"] = 403

    result = await restore(other, snapshot_id)

    assert result["status"] == "success", result
    assert result["structured"]["snapshot_origin"] == "unknown"
    assert any(snapshot_id in hint for hint in result["hints"])


async def test_a_restore_that_fails_still_says_that_the_origin_is_unknown(
    firewall: ShaperFirewall, tmp_path: Path
) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    forget_origin(tmp_path, snapshot_id)
    firewall.http_errors["/trafficshaper/settings/set_pipe"] = 500

    result = await restore(firewall, snapshot_id)

    assert result["status"] == "error"
    assert result["structured"]["snapshot_origin"] == "unknown"
    assert any(snapshot_id in hint for hint in result["hints"])


async def test_a_write_says_when_its_snapshot_has_no_origin(
    firewall: ShaperFirewall,
) -> None:
    known = await AddShaperPipeTool(firewall).execute(NEW_PIPE)
    firewall.http_errors["/api/interfaces/"] = 403
    unknown = await AddShaperPipeTool(firewall).execute(NEW_PIPE)

    assert not [hint for hint in known["hints"] if known["snapshot_id"] in hint]
    assert len([h for h in unknown["hints"] if unknown["snapshot_id"] in h]) == 1
    assert unknown["snapshot_persisted"] is True


@pytest.mark.parametrize(
    ("hardware", "origin"),
    [("52:54:00:e8:56:6a", "this_firewall"), ("02:00:00:00:00:01", "unknown")],
)
async def test_spoofing_turned_off_after_the_snapshot(
    firewall: ShaperFirewall, hardware: str, origin: str
) -> None:
    """With and without a driver that tells the address below the spoofed one."""
    del firewall.interfaces[1:]
    rows = copy.deepcopy(firewall.interfaces)
    firewall.interfaces[0].update(
        macaddr="02:00:00:00:00:01",
        macaddr_hw=hardware,
        config={"spoofmac": "02:00:00:00:00:01"},
    )
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    firewall.interfaces = rows

    result = await restore(firewall, snapshot_id)

    assert result["status"] == "success", result
    assert result["structured"]["snapshot_origin"] == origin


async def test_members_of_a_lagg_count_by_their_own_address(
    firewall: ShaperFirewall,
) -> None:
    """The members show the address of the LAGG, which is no card itself."""
    shared = "02:00:00:00:00:02"
    own = {row["macaddr_hw"] for row in firewall.interfaces[:2]}
    for row in firewall.interfaces[:2]:
        row["macaddr"] = shared
    firewall.interfaces.append(
        {
            "device": "lagg0",
            "is_physical": False,
            "macaddr": shared,
            "macaddr_hw": shared,
        }
    )

    assert await read_cards(firewall) == own


@pytest.mark.parametrize("device", ["ztabc123def", "epair0a"])
async def test_a_software_adapter_is_no_card(
    firewall: ShaperFirewall, device: str
) -> None:
    """OPNsense calls these physical, but their address can move or be drawn anew."""
    adapter = {**INTERFACE_ROWS[0], "device": device, "macaddr": "02:00:00:00:00:03"}
    adapter["macaddr_hw"] = adapter["macaddr"]
    firewall.interfaces.append(adapter)
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    other = other_firewall()
    other.interfaces.append(adapter)

    result = await restore(other, snapshot_id)

    assert result["structured"]["error_code"] == "other_firewall"


async def test_no_card_address_is_stored_or_answered(
    firewall: ShaperFirewall, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("DEBUG")
    first = await capture_pre_mutation_snapshot(firewall)
    second = await capture_pre_mutation_snapshot(firewall)
    answers = [await restore(firewall, first), await restore(other_firewall(), first)]
    cards = await read_cards(firewall)
    assert len(cards) == 2

    files = "".join(p.read_text() for p in tmp_path.rglob("*.json"))
    told = (json.dumps(answers) + caplog.text).lower()
    assert not [card for card in cards if card in files.lower() + told]
    marks = [set(store.get_snapshot(i)["firewall"]) for i in (first, second)]  # type: ignore[index]
    assert [len(m) for m in marks] == [2, 2]
    assert not [mark for mark in marks[0] | marks[1] if mark in told]
    # Salted: two files do not show that they are of one firewall.
    assert marks[0].isdisjoint(marks[1])


@pytest.mark.parametrize("firewall_field", ["abc", {"a": "b"}, [1], ["junk"], [], None])
async def test_a_damaged_origin_is_a_damaged_snapshot(
    firewall: ShaperFirewall, tmp_path: Path, firewall_field: object
) -> None:
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    path = tmp_path / store.SNAPSHOT_SUBDIR / f"{snapshot_id}.json"
    snapshot = {**json.loads(path.read_text()), "firewall": firewall_field}
    path.write_text(json.dumps(snapshot))
    store.clear_snapshots()

    result = await restore(firewall, snapshot_id)

    assert result["structured"]["error_code"] == "snapshot_damaged"


@pytest.mark.parametrize(
    "fields",
    [
        {"is_physical": False},
        {"macaddr": "00:00:00:00:00:00", "macaddr_hw": "00:00:00:00:00:00"},
        {"macaddr": "junk", "macaddr_hw": "junk"},
        {"macaddr": None, "macaddr_hw": None},
        # A spoofed address, and a driver that does not tell the real one.
        {"config": {"spoofmac": "52:54:00:e8:56:6a"}},
        {"config": {"spoofmac": "x"}, "macaddr_hw": "52:54:00:E8:56:6A"},
    ],
)
async def test_an_address_that_identifies_nothing_is_not_used(
    firewall: ShaperFirewall, fields: dict[str, Any]
) -> None:
    firewall.interfaces = [{**INTERFACE_ROWS[0], **fields}]

    assert await read_cards(firewall) == set()


@pytest.mark.parametrize(
    "answer",
    [
        [],
        None,
        {},
        {"total": 0, "rows": None},
        {"total": 1, "rows": ["x"]},
        # One page of two: the card that is still the same may be on the other.
        {"total": 2, "rows": INTERFACE_ROWS[:1]},
    ],
)
async def test_an_unexpected_answer_is_no_cards(answer: object) -> None:
    class Client:
        async def _make_request(self, _method: str, _endpoint: str) -> object:
            return answer

    assert await read_cards(Client()) == set()


async def test_a_card_that_hides_its_address_leaves_the_origin_open(
    firewall: ShaperFirewall,
) -> None:
    """One card replaced, and the other spoofed without telling its real address."""
    snapshot_id = await capture_pre_mutation_snapshot(firewall)
    _one_card_replaced(firewall.interfaces)
    spoofed = "02:00:00:00:00:01"
    firewall.interfaces[1].update(
        macaddr=spoofed, macaddr_hw=spoofed, config={"spoofmac": spoofed}
    )

    result = await restore(firewall, snapshot_id)

    assert result["status"] == "success", result
    assert result["structured"]["snapshot_origin"] == "unknown"
