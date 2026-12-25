"""Repairing a damaged achievements.json: keep what is intact, never invent an unlock, never lose the damaged file."""

from __future__ import annotations

import json
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List
from unittest import mock

import pytest

import main as app_main
from core.achievements_repair import move_misnamed, salvage_entries
from core.gse_writer import CorruptAchievementsError, GSESavesWriter

GOOD: Dict[str, Any] = {
    "ACH_1": {"earned": True, "earned_time": 1700000001, "displayName": "الأول", "description": 'says "earned": true, }'},
    "ACH_2": {"earned": False, "earned_time": 0, "description": "locked {not} earned"},
    "ACH_3": {"earned": True, "earned_time": 1700000003, "progress": {"now": 3, "max": 5}},
    "ACH_4": {"earned": False, "earned_time": 0},
    "ACH_5": {"earned": True, "earned_time": 1700000005, "description": "last \\ one \U0001f600"},
}
EARNED = {k for k, v in GOOD.items() if v["earned"]}


def _earned(entries: Dict[str, Any]) -> set[str]:
    return {k for k, v in entries.items() if v.get("earned") is True}


@pytest.mark.parametrize("indent", [None, 2])
def test_a_file_cut_off_anywhere_keeps_every_complete_entry(indent: Any) -> None:
    text = json.dumps(GOOD, ensure_ascii=False, indent=indent)
    ends = {key: text.index(json.dumps(value, ensure_ascii=False)) + len(json.dumps(value, ensure_ascii=False))
            for key, value in GOOD.items()} if indent is None else {}
    for cut in range(1, len(text)):
        damaged, entries = salvage_entries(text[:cut].encode("utf-8"))
        assert damaged and _earned(entries) <= EARNED, cut
        for key, end in ends.items():
            if cut >= end:
                assert entries[key] == GOOD[key], (cut, key)


@pytest.mark.parametrize("indent", [None, 2])
def test_any_single_missing_or_wrong_character_never_unlocks_anything(indent: Any) -> None:
    text = json.dumps(GOOD, ensure_ascii=False, indent=indent)
    worst = len(EARNED)
    for i in range(len(text)):
        for bad in (text[:i] + text[i + 1 :], text[:i] + '"' + text[i:], text[:i] + "}" + text[i:], text[:i] + "\x00" + text[i + 1 :]):
            _damaged, entries = salvage_entries(bad.encode("utf-8"))
            known = {k for k in _earned(entries) if k in GOOD}
            assert known <= EARNED, (i, bad[max(0, i - 20) : i + 20])
            worst = min(worst, len(known))
    assert worst >= len(EARNED) - 1, "one wrong character costs at most one unlock"


@pytest.mark.parametrize("raw, expected", [
    (b"", {}), (b"\x00" * 400, {}), (b"not json at all", {}), (b"[1, 2]", {}), (b'{"A": "x", "B": 5', {}),
    (b'{"A": {"earned": true,}, "B": {"earned": false},}', {"A": {"earned": True}, "B": {"earned": False}}),
    (json.dumps(GOOD).encode("utf-16"), GOOD),
    # Two values for one name, for example because a name lost a character: never unlock by mistake.
    (b'{"A": {"earned": false}, "A": {"earned": true, "earned_time": 5}, oops', {"A": {"earned": False}}),
    (b'{"A": {"earned": true}, "A": {"earned": false},}', {"A": {"earned": False}}),
    # Two entries that ran together because the text between them is gone: the first value belongs to the name.
    (b'{"A": {"earned": false, "description": "Buy al{ "earned": true, "earned_time": 9}, "C": {"earned": true}}', {"C": {"earned": True}}),
    (b'{"A": {"earned": false, "earned_time": 0 , "earned": true, "earned_time": 9},}', {"A": {"earned": False, "earned_time": 0}}),
    (b'{"A": {"earned": true, "earned_time": 7, "displayName": "Na', {"A": {"earned": True, "earned_time": 7}}),
    (b'{"A": {"earned": fal', {}),
    (b'{"list": {"A": {"earned": true}, "B": {"earned": fa', {"A": {"earned": True}}),
])
def test_typical_damage(raw: bytes, expected: Dict[str, Any]) -> None:
    assert salvage_entries(raw)[1] == expected


def test_an_entry_with_a_damaged_name_goes_back_to_its_own() -> None:
    titles = {"X_5": "Five", "X_54": "Fifty-four", "X_6": "Same", "X_7": "Same"}
    first = {"earned": True, "earned_time": 1, "displayName": "Fifty-four"}
    same = {"earned": True, "earned_time": 2, "displayName": "Same"}
    assert move_misnamed({"X_5": first, "X_7": same}, titles) == {"X_54": first, "X_7": same}
    assert move_misnamed({"X_54": {"earned": False}, "X_5": first}, titles) == {"X_54": {"earned": False}}
    plain = {"X_5": {"earned": True}, "Own": {"earned": True, "displayName": "Unknown"}}
    assert move_misnamed(plain, titles) == plain


def test_a_good_file_is_not_damaged() -> None:
    assert salvage_entries(json.dumps(GOOD).encode("utf-8-sig")) == (False, GOOD)
    assert salvage_entries(b" \r\n") == (False, {})


class Hub:
    def __init__(self, tmp: Path, *, dry: bool = False, mirror: bool = False) -> None:
        self.writer = GSESavesWriter(tmp / "gse", mirror_goldberg_steam=mirror, goldberg_steam_root=tmp / "gold", dry_run=dry)
        self.file = self.writer.target_path_for("4242")
        self.file.parent.mkdir(parents=True)
        self.boxes: List[str] = []
        self.answer = True
        self.app = object.__new__(app_main.UbisoftAchHubGUI)
        self.app._current_game = lambda: {
            "name": "V Game", "steam_appid": "4242", "achievements": {"1": {"api": "ACH_1", "name": "First Steps"}}}
        self.app._build_writer = lambda: self.writer
        self.app._log_threadsafe = lambda _m: None
        self.app._sync_existing = lambda: self.writer.record_unlock("4242", "FROM_JOURNAL", 1700000009)

    def damage(self) -> bytes:
        self.file.write_bytes(json.dumps(GOOD, ensure_ascii=False).encode("utf-8")[:-30])
        return self.file.read_bytes()

    def click(self) -> None:
        def show(_title: str, text: str, **_k: Any) -> None:
            self.boxes.append(text)

        def ask(_title: str, text: str, **_k: Any) -> bool:
            self.boxes.append(text)
            return self.answer

        with mock.patch.object(app_main, "messagebox", SimpleNamespace(showinfo=show, showerror=show, askyesno=ask)):
            self.app._repair_achievements_file()


def test_button_repairs_and_keeps_the_damaged_file(tmp_path: Path) -> None:
    hub = Hub(tmp_path)
    damaged = hub.damage()
    with pytest.raises(CorruptAchievementsError, match="Repair File"):
        hub.writer.record_unlock("4242", "NEW", 1)
    hub.click()
    now = hub.writer.read_achievements("4242")
    assert _earned(now) == EARNED | {"FROM_JOURNAL"} and now["ACH_1"] == GOOD["ACH_1"]
    assert "3 unlocked" in hub.boxes[0] and "- First Steps" in hub.boxes[0] and "4 unlocked" in hub.boxes[1]
    copies = list(hub.file.parent.glob("*.corrupt-*"))
    assert [c.read_bytes() for c in copies] == [damaged]
    hub.click()
    assert "Nothing to repair" in hub.boxes[-1]


@pytest.mark.parametrize("case", ["answer no", "dry run", "changed meanwhile", "no copy possible"])
def test_nothing_changes_without_a_clear_go(tmp_path: Path, case: str) -> None:
    hub = Hub(tmp_path, dry=case == "dry run")
    before = hub.damage()
    hub.answer = case != "answer no"
    if case == "changed meanwhile":
        real, before = hub.writer.apply_repair, b"{newer"
        hub.writer.apply_repair = lambda *a: (hub.file.write_bytes(before), real(*a))[1]  # type: ignore[method-assign]
    no_copy = mock.patch("core.gse_writer.quarantine_corrupt_file", return_value=None)
    with no_copy if case == "no copy possible" else nullcontext():
        hub.click()
    assert hub.file.read_bytes() == before


def test_a_lost_time_becomes_the_time_of_the_file(tmp_path: Path) -> None:
    hub = Hub(tmp_path)
    hub.file.write_bytes(b'{"A": {"earned": true, "earned_ti')
    written = int(hub.file.stat().st_mtime)
    hub.writer.apply_repair("4242", hub.writer.plan_repair("4242"))
    assert hub.writer.read_achievements("4242") == {"A": {"earned": True, "earned_time": written}}


def test_the_goldberg_copy_fills_the_gaps(tmp_path: Path) -> None:
    hub = Hub(tmp_path, mirror=True)
    hub.file.write_bytes(b'{"A": {"earned": true, "earned_time": 1700000001}, "B": {"ear')
    copy = hub.writer.mirror_path_for("4242")
    copy.parent.mkdir(parents=True)
    copy.write_text('{"B": {"earned": true, "earned_time": 1700000002}}', encoding="utf-8")
    assert _earned(hub.writer.plan_repair("4242").entries) == {"A", "B"}
