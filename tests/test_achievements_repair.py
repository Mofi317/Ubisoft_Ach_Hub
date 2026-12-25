"""Repairing a damaged achievements.json: keep what is intact, never invent an unlock, never lose the damaged file."""

from __future__ import annotations

import json
import threading
import time
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List
from unittest import mock

import pytest

import main as app_main
from core import atomic_io
from core.achievements_repair import MAX_REPAIR_BYTES, Salvage, is_earned, salvage_entries, without_foreign_titles
from core.config import RegisteredGameProfile
from core.gse_writer import CorruptAchievementsError, GSESavesWriter
from core.proxy_deployer import record_deployment_in_manifest

GOOD: Dict[str, Any] = {
    "ACH_1": {"earned": True, "earned_time": 1700000001, "displayName": "الأول", "description": 'says "earned": true, }'},
    "ACH_2": {"progress": {"now": 1, "max": 5}, "earned": False, "earned_time": 0, "description": "locked {not} earned"},
    "ACH_3": {"earned": True, "earned_time": 1700000003, "progress": {"now": 3, "max": 5}},
    "ACH_4": {"earned": True, "earned_time": 1700000004, "description": "in a row"},
    "ACH_5": {"progress": {"now": 5, "max": 5}, "earned": True, "earned_time": 1700000005, "description": "last \\ one \U0001f600"},
}
EARNED = {k for k, v in GOOD.items() if v["earned"]}
# The Hub sorts the keys ("description" before "earned"), ach_core writes "earned" first, other programs use one line.
LAYOUTS = [(indent, order) for indent in (None, 2) for order in (False, True)]


def _text(indent: Any, order: bool) -> str:
    return json.dumps(GOOD, ensure_ascii=False, indent=indent, sort_keys=order)


def _earned(entries: Dict[str, Any]) -> set[str]:
    return {k for k, v in entries.items() if is_earned(v)}


@pytest.mark.parametrize("indent, order", LAYOUTS)
def test_a_file_cut_off_anywhere_keeps_every_complete_entry(indent: Any, order: bool) -> None:
    text = _text(indent, order)
    ends = {}
    for name in GOOD:  # the entry ends where the next name starts, or at the end of the file
        following = [text.index(f'"{other}"') for other in GOOD if text.index(f'"{other}"') > text.index(f'"{name}"')]
        ends[name] = min(following, default=len(text) - 1)
    for cut in range(1, len(text)):
        found = salvage_entries(text[:cut].encode("utf-8"), GOOD)
        assert found.damaged and _earned(found.entries) <= EARNED and set(found.entries) <= set(GOOD), cut
        for name, end in ends.items():
            if cut >= end:
                assert found.entries[name] == GOOD[name], (cut, name)


@pytest.mark.parametrize("known", [GOOD, ()], ids=["names known", "names unknown"])
@pytest.mark.parametrize("indent, order", LAYOUTS)
def test_one_wrong_character_never_unlocks_anything_and_costs_at_most_one_unlock(indent: Any, order: bool, known: Any) -> None:
    text = _text(indent, order)
    fields = {"progress", "now", "max", "earned", "earned_time", "description", "displayName"}
    names = {i for name in GOOD for i in range(text.index(f'"{name}"'), text.index(f'"{name}"') + len(name) + 3)}
    for i in range(len(text)):
        for bad in (
            text[:i] + text[i + 1 :], text[:i] + "\x00" + text[i + 1 :], text[:i] + "\n" + text[i + 1 :],
            *(text[:i] + extra + text[i:] for extra in ('"', "{", "}", "\\", ",")),
        ):
            found = salvage_entries(bad.encode("utf-8"), known)
            if not found.damaged:
                continue  # still valid JSON: a repair does not touch it
            now, where = _earned(found.entries), (i, bad[max(0, i - 30) : i + 30])
            assert now & set(GOOD) <= EARNED and not now & fields, where
            assert len(EARNED - now) <= 1, where
            if known and i not in names:  # a damaged name cannot be recognised, everything else is reported
                assert now <= EARNED and EARNED - now <= set(found.doubtful), where


@pytest.mark.parametrize("gap", [b"\x00" * 40, b"\x07\xfe\x00\x91" * 20], ids=["zeros", "noise"])
@pytest.mark.parametrize("indent, order", LAYOUTS)
def test_entries_on_both_sides_of_a_damaged_block_are_not_mixed(indent: Any, order: bool, gap: bytes) -> None:
    raw = _text(indent, order).encode("utf-8")
    for start in range(1, len(raw) - 2, 3):
        for length in (2, 60, 150, 260):
            found = salvage_entries(raw[:start] + gap + raw[start + length :], GOOD)
            assert _earned(found.entries) <= EARNED, (start, length)


ON, OFF = {"earned": True}, {"earned": False}


@pytest.mark.parametrize("raw, expected, doubtful", [
    (b"\x00" * 400, {}, ()), (b"not json at all", {}, ()), (b"[1, 2]", {}, ()),
    (b'{"A": {"earned": true,}, "B": {"earned": false},}', {"A": ON, "B": OFF}, ()),
    (json.dumps(GOOD).encode("utf-16"), GOOD, ()),
    # Two values for one name, for example because a name lost a character: never unlock by mistake.
    (b'{"A": {"earned": false}, "A": {"earned": true, "earned_time": 5}, oops', {"A": OFF}, ()),
    (b'{"A": {"earned": 1}, "A": {"earned": false},}', {"A": OFF}, ()),
    # Two entries that ran together because the text between them is gone: the first value belongs to the name.
    (b'{"A": {"earned": false, "description": "Buy al{ "earned": true, "earned_time": 9}, "C": {"earned": true}}', {"A": OFF, "C": ON}, ()),
    (b'{"A": {"earned": 0, "description": "Buy al{"earned": true, "earned_time": 9}', {"A": {"earned": 0}}, ()),
    (b'{"A": {"earned": false, "earned_time": 0 , "earned": true, "earned_time": 9},}', {"A": {"earned": False, "earned_time": 0}}, ()),
    (b'{"A": {"description": "Complete mis{"earned": true, "earned_time": 9}}', {}, ("A",)),
    (b'{"A": {"displayName": "First", ' + b"\x00" * 32 + b'"earned": true, "earned_time": 9}}', {}, ("A",)),
    (b'{"A": {"description": "says "earned": true", "earned": false}}', {}, ("A",)),
    # Cut off: only what was read completely counts. Digits at the end may have had more digits behind them.
    (b'{"A": {"earned": true, "earned_time": 7, "displayName": "Na', {"A": {"earned": True, "earned_time": 7}}, ()),
    (b'{"A": {"earned": 1, "earned_time": 7, "displayName": "Na', {"A": {"earned": 1, "earned_time": 7}}, ()),
    (b'{"A": {"earned": true, "earned_time": 17000', {"A": ON}, ()),
    (b'{"A": {"progress": {"now": 3}, "earned": true, "displayName": "Ha', {"A": {"progress": {"now": 3}, "earned": True}}, ()),
    (b'{"A": {"earned": fal', {}, ("A",)), (b'{"A": {"earned": tr', {}, ("A",)), (b'{"A": {"ear', {}, ("A",)),
    # A missing quote moves the end of the text, a gap splits a number: neither is kept. The next entry is not lost.
    (b'{"A": {"earned": true, "displayName": "First, "earned_time": 7}, "B": {"earned": true}}', {"A": ON, "B": ON}, ()),
    (b'{"A": {"earned": true, "description": "cut}, "B": {"earned": true}}', {"A": ON, "B": ON}, ()),
    (b'{"A": {"earned": true, "earned_time": 17 00000001}, "B": {"earned": true}}', {"A": ON, "B": ON}, ()),
    # A missing } makes the next entries look like a part of this one.
    (b'{"A": {"earned": true, "B": {"earned": true, "C": {"earned": false}}', {"A": ON, "B": ON, "C": OFF}, ()),
    (b'{"A": {"earned": true, "progress": {"now": 3, "B": {"earned": true}}}, "C": {"earned": tr', {"A": ON, "B": ON}, ("C",)),
    # "progress" lost its } and now holds the state of A. It is not an achievement.
    (b'{"A": {"progress": {"now": 3, "earned": true, "earned_time": 9}, "B": {"earned": true}}', {"B": ON}, ("progress", "A")),
    (b'{"A": {"earned": false, "progress": {"now": 3, "B: {"earned": true, "earned_time": 9}}}', {"A": OFF}, ("B",)),
    (b'{"A": {"earned": false, "progress": {"now": 1, "earned": true}},}', {"A": OFF}, ("progress",)),
    (b'{"A": {"B": {"earned": true}, "progress": {"now": 3, "earned": true}},}', {"B": ON}, ("progress", "A")),
    (b'{"A": {"progress": {"step": {"now": 1, "earned": true}}}, "B": {"earned": tr', {}, ("step", "A", "B")),
    # A damaged value or key ends the entry: what follows may belong to another one that ran into it.
    (b'{"A": {"earned": fals, "earned_time": 0, "earned": true}}', {}, ("A",)), (b'{"A": {"earned": tru, "x": 1}}', {}, ("A",)),
    (b'{"A": {"earned\\_": false, "earned": true}, "B": {"earned": true}}', {"B": ON}, ("A",)),
    # Nothing disappears silently, also if the name cannot be reached any more.
    (b'{"A": {"earned": tr\\"B": {"earned": true}}}', {}, ("A", "B")), (b'{"": {"earned": true},}', {}, ()),
    # A damaged name costs only its own entry.
    (b'{"A": {"earned": true}, "B\\x": {"earned": true, "displayName": "Second", "C": {"earned": true}}', {"A": ON, "C": ON}, ("Second", "B")),
    (b'{"A: {"earned": true}, "B": {"earned": true}}', {"B": ON}, ("A",)),
    # Other programs cannot read these although Python can.
    (b'{"A": {"earned": true, "earned_time": NaN}}', {"A": ON}, ()), (b'{"A": {"earned": true, "x": 1e999},}', {"A": ON}, ()),
    (b'{"A": {"earned": true}, "version": 3, "note": "mine",}', {"A": ON, "version": 3, "note": "mine"}, ()),
])
def test_typical_damage(raw: bytes, expected: Dict[str, Any], doubtful: tuple) -> None:
    found = salvage_entries(raw, ("A", "B", "C"))
    assert (found.damaged, found.entries, found.doubtful) == (True, expected, doubtful)


def test_without_the_names_of_the_game_an_unclear_unlock_is_not_kept() -> None:
    found = salvage_entries(b'{"A": {"progress": {"now": 3, "earned": true}, "B": {"earned": true}, "C": {"earned": true}}')
    assert found == Salvage(True, {"B": ON, "C": ON}, ("progress", "A"))


@pytest.mark.parametrize("raw, entries", [
    (b"", {}), (b" \r\n", {}), (b"\xef\xbb\xbf\r\n", {}), (json.dumps(GOOD).encode("utf-8-sig"), GOOD),
    (b'{"list": {"A": {"earned": true}}}', {"list": {"A": ON}}),
])
def test_a_good_file_is_not_damaged(raw: bytes, entries: Dict[str, Any]) -> None:
    assert salvage_entries(raw) == Salvage(False, entries)


@pytest.mark.parametrize("raw", [
    b'{"a":{' * 15000, b'{"A": {"x": ' + b'\\"' * 100000, b'"' * 200000, b'"a":{' * 15000, b'{"a": ' + b" " * 200000 + b"x", b"x" * 400000,
    b'{"k":' + b'{"earned":false,"a":' * 5000 + b'{"earned":false}' + b"}" * 5001 + b"\x00", b"[" * 100000,
    b'{"A": {"earned": true, "earned_time": ' + b"9" * 5000 + b', "x',
], ids=["objects", "escapes", "quotes", "names", "spaces", "word", "deep", "lists", "digits"])
def test_garbage_neither_crashes_nor_freezes_the_window(raw: bytes) -> None:
    start = time.process_time()
    json.dumps(salvage_entries(raw, GOOD).entries)
    assert time.process_time() - start < 10  # a reader that starts again at every name needs minutes


def test_an_unlock_with_the_title_of_another_achievement_is_set_aside() -> None:
    titles = {"X_5": ["Five"], "X_54": ["Fifty-four"], "X_6": ["Same"], "X_7": ["Same"], "OWN": ["Five"]}
    foreign, same = {"earned": True, "displayName": "Fifty-four"}, {"earned": True, "displayName": "Same"}
    found = without_foreign_titles(Salvage(True, {"X_5": foreign, "X_7": same}, ("X_6",)), titles)
    assert found == Salvage(True, {"X_7": same}, ("X_6", "X_5"))
    fine = {
        "X_5": {"earned": False, "displayName": "Fifty-four"}, "OWN": {"earned": True, "displayName": "Five"}, "X_6": {"earned": True},
        "Unknown": foreign, "X_54": {"earned": True, "displayName": ["a"]}, "X_7": {"earned": True, "displayName": "Siebte"}, "n": 5}
    assert without_foreign_titles(Salvage(True, fine), titles).entries == fine
    assert without_foreign_titles(Salvage(False, {"X_5": foreign}), titles).entries == {"X_5": foreign}


@pytest.fixture(autouse=True)
def private_appdata(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    """The adapters look for saves of the emulators there."""
    for name in ("APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PUBLIC", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path_factory.mktemp(name)))


class Hub:
    def __init__(self, tmp: Path, *, dry: bool = False, mirror: bool = False) -> None:
        self.tmp = tmp
        self.writer = GSESavesWriter(
            tmp / "gse", mirror_goldberg_steam=mirror, goldberg_steam_root=tmp / "gold", dry_run=dry, relock_log=tmp / "relock.json")
        self.file, self.copy = self.writer.target_path_for("4242"), self.writer.mirror_path_for("4242")
        self.file.parent.mkdir(parents=True)
        self.copy.parent.mkdir(parents=True)
        self.boxes: List[str] = []
        self.answer = True
        self.game: Dict[str, Any] = {"name": "V Game", "slug": "v_game", "steam_appid": "4242", "uplay_ids": ["77"], "achievements": {
            "1": {"api": "ACH_1", "name": "First Steps"}, "2": {"api": "ACH_2", "name": "Second Wind"}, "": {"name": "Nobody"}}}
        self.app = object.__new__(app_main.UbisoftAchHubGUI)
        self.app.mappings_dir = tmp / "mappings"
        self.app.mappings_dir.mkdir()
        self.app.config = SimpleNamespace(registered_games=[])
        self.app.game_dir_var = SimpleNamespace(get=lambda: "")
        self.app._settings_lock = threading.Lock()
        self.app._runtime_settings = {"selected_adapter": app_main.ADAPTER_OPTIONS[0], "log_override": ""}
        self.app._current_game = lambda: self.game
        self.app._build_writer = lambda: self.writer
        self.app._log_threadsafe = lambda _m: None

        self.app._refresh_quick_play_status = mock.Mock()

    def damage(self) -> bytes:
        self.file.write_bytes(json.dumps(GOOD, ensure_ascii=False).encode("utf-8")[:-30])
        return self.file.read_bytes()

    def click(self) -> None:
        def show(_title: str, text: str, **_k: Any) -> None:
            self.boxes.append(text)

        def ask(_title: str, text: str, **_k: Any) -> bool:
            self.boxes.append(text)
            return self.answer

        with mock.patch.object(app_main, "messagebox", SimpleNamespace(showinfo=show, showerror=show, showwarning=show, askyesno=ask)):
            self.app._repair_achievements_file()

    def files(self) -> Dict[str, bytes]:
        return {str(p.relative_to(self.tmp)): p.read_bytes() for p in self.tmp.rglob("*") if p.is_file()}

    def journal(self, name: str, *unlocks: Any) -> Path:
        folder = self.tmp / name
        folder.mkdir()
        (folder / "ach_core_events.jsonl").write_text("".join(
            json.dumps({"event": "achievement_unlock", "gen": "R1", "source_fn": "UPLAY_ACH_EarnAchievement", "steam_appid": "4242",
                        "raw_id": raw_id, "mapped_id": raw_id, "api_key": key, "status": "written", "earned_time": when}) + "\n"
            for raw_id, key, when in unlocks), encoding="utf-8")
        return folder


def test_button_repairs_and_keeps_the_damaged_file(tmp_path: Path) -> None:
    hub = Hub(tmp_path)
    damaged = hub.damage()
    with pytest.raises(CorruptAchievementsError, match="Repair File"):
        hub.writer.record_unlock("4242", "NEW", 1)
    hub.click()
    now = hub.writer.read_achievements("4242")
    assert _earned(now) == EARNED and now["ACH_1"] == GOOD["ACH_1"]
    assert "4 unlocked" in hub.boxes[0] and "- First Steps" in hub.boxes[0] and "4 unlocked" in hub.boxes[1]
    copies = list(hub.file.parent.glob("*.corrupt-*"))
    assert [c.read_bytes() for c in copies] == [damaged]
    hub.app._refresh_quick_play_status.assert_called_once()  # the number of unlocks on the first page
    hub.click()
    assert "is fine" in hub.boxes[-1]
    hub.file.unlink()
    hub.click()
    assert "does not exist yet" in hub.boxes[-1]


@pytest.mark.parametrize("case", ["answer no", "dry run", "changed meanwhile", "no copy possible"])
def test_nothing_changes_without_a_clear_go(tmp_path: Path, case: str) -> None:
    hub = Hub(tmp_path, dry=case == "dry run", mirror=True)
    hub.damage()
    hub.copy.write_bytes(b'{"ACH_9": {"earned": tr')  # damaged as well: looking at it must not leave a copy behind
    hub.answer = case != "answer no"
    if case == "changed meanwhile":
        real = hub.writer.apply_repair

        def late(*args: Any) -> Any:
            hub.file.write_bytes(b"{newer")
            hub.copy.write_bytes(b"{newer")
            return real(*args)

        hub.writer.apply_repair = late  # type: ignore[method-assign]
    before = hub.files()
    no_copy = mock.patch("core.gse_writer.quarantine_corrupt_file", return_value=None)
    with no_copy if case == "no copy possible" else nullcontext():
        hub.click()
    after = hub.files()
    if case == "changed meanwhile":
        assert set(after) == set(before) and set(after.values()) == {b"{newer"}
    else:
        assert after == before
    if case == "dry run":
        plan = hub.writer.plan_repair("4242")[0]
        assert hub.writer.apply_repair("4242", plan) is None and hub.files() == before


def test_the_copy_of_the_damaged_file_is_on_the_disk_first(tmp_path: Path) -> None:
    hub = Hub(tmp_path)
    hub.damage()
    order: List[str] = []
    real_sync, real_replace = atomic_io.os.fsync, atomic_io.os.replace
    with mock.patch.object(atomic_io.os, "fsync", lambda fd: (order.append("flush"), real_sync(fd))[1]), \
         mock.patch.object(atomic_io.os, "replace", lambda a, b: (order.append(Path(b).name[:21]), real_replace(a, b))[1]):
        hub.click()
    assert order == ["flush", "achievements.json.cor", "flush", "achievements.json"]


@pytest.mark.parametrize("raw", [b'{"A": {"earned": true, "earned_ti', b'{"A": {"earned": true, "earned_time": 17000',
                                 b'{"A": {"earned": true, "earned_time": ' + b"9" * 400 + b"},}"])
def test_a_lost_time_becomes_the_time_of_the_file(tmp_path: Path, raw: bytes) -> None:
    hub = Hub(tmp_path)
    hub.file.write_bytes(raw)
    written = int(hub.file.stat().st_mtime)
    hub.writer.apply_repair("4242", hub.writer.plan_repair("4242")[0])
    assert hub.writer.read_achievements("4242") == {"A": {"earned": True, "earned_time": written}}


def test_the_goldberg_copy_fills_the_gaps_but_never_undoes_a_relock(tmp_path: Path) -> None:
    hub = Hub(tmp_path, mirror=True)
    for name in ("LOCKED", "GONE", "LOST", "AGAIN"):
        hub.writer.record_unlock("4242", name, 1700000001)
    hub.writer.mirror_goldberg_steam = False  # the copy misses these relocks
    hub.writer.relock_achievement("4242", "LOCKED")
    hub.writer.relock_achievement("4242", "GONE", remove_entry=True)
    hub.writer.relock_achievement("4242", "AGAIN", remove_entry=True)
    hub.writer.mirror_goldberg_steam = True
    copy = json.loads(hub.copy.read_text(encoding="utf-8"))
    copy["EDITED"] = {"earned": True, "earned_time": 1700000001}  # locked in an editor, so there is no relock time
    copy["AGAIN"]["earned_time"] = int(time.time()) + 60  # unlocked again after the relock
    hub.copy.write_text(json.dumps(copy), encoding="utf-8")
    hub.file.write_bytes(b'{"LOCKED": {"earned": false, "earned_time": 0}, "EDITED": {"earned": false}, "LOST": {"ear')
    (plan,) = hub.writer.plan_repair("4242")
    assert _earned(plan.entries) == {"LOST", "AGAIN"} and plan.entries["LOCKED"] == {"earned": False, "earned_time": 0}
    assert plan.entries["EDITED"] == OFF
    assert plan.doubtful == ()


def test_a_reset_of_the_game_counts_as_a_relock_too(tmp_path: Path) -> None:
    hub = Hub(tmp_path, mirror=True)
    hub.writer.record_unlock("4242", "OLD", 1700000001)
    hub.writer.mirror_goldberg_steam = False
    hub.writer.reset_game_achievements("4242")
    hub.writer.mirror_goldberg_steam = True
    hub.file.write_bytes(b'{"OLD": {"ear')
    (plan,) = hub.writer.plan_repair("4242")
    assert plan.entries == {} and plan.doubtful == ("OLD",)


@pytest.mark.parametrize("raw", [b'{"GONE": {"earned": true, "earned_ti', b'{"GONE": {"earned": true, "earned_time": 1700000001}, "B": {"ear',
                                 b'{"LOCKED": {"earned": true, "earned_time": 1700000001}, "B": {"ear'])
def test_a_repair_of_the_goldberg_copy_brings_no_relocked_achievement_back(tmp_path: Path, raw: bytes) -> None:
    hub = Hub(tmp_path, mirror=True)
    for name in ("LOCKED", "GONE"):
        hub.writer.record_unlock("4242", name, 1700000001)
    hub.writer.mirror_goldberg_steam = False
    hub.writer.relock_achievement("4242", "LOCKED")
    hub.writer.relock_achievement("4242", "GONE", remove_entry=True)
    hub.writer.mirror_goldberg_steam = True
    hub.copy.write_bytes(raw)
    (plan,) = hub.writer.plan_repair("4242")
    assert plan.path == hub.copy and plan.earned == [] and "LOCKED" in plan.entries and "GONE" not in plan.entries


def test_a_damaged_goldberg_copy_can_be_repaired_alone(tmp_path: Path) -> None:
    hub = Hub(tmp_path, mirror=True)
    hub.writer.record_unlock("4242", "ACH_1", 1700000001)
    hub.writer.record_unlock("4242", "ACH_2", 1700000002)
    main_file, damaged = hub.file.read_bytes(), hub.copy.read_bytes()[:-40]
    hub.copy.write_bytes(damaged)
    assert hub.writer.record_unlock("4242", "ACH_2", 1700000002).mirrored_path is None
    for old in hub.copy.parent.glob("*.corrupt-*"):
        old.unlink()
    hub.click()
    assert "Goldberg copy" in hub.boxes[0] and "Achievements file" not in hub.boxes[0]
    assert _earned(json.loads(hub.copy.read_text(encoding="utf-8"))) == {"ACH_1", "ACH_2"}
    assert "Goldberg copy repaired. 2 unlocked" in hub.boxes[1]
    assert hub.file.read_bytes() == main_file and [c.read_bytes() for c in hub.copy.parent.glob("*.corrupt-*")] == [damaged]


def test_only_the_goldberg_copy_exists(tmp_path: Path) -> None:
    hub = Hub(tmp_path, mirror=True)
    hub.copy.write_bytes(b'{"ACH_1": {"earned": true, "earned_time": 1700000001}, "ACH_2": {"ear')
    hub.click()
    assert "Goldberg copy repaired. 1 unlocked" in hub.boxes[1] and "Still left out:\n- Second Wind" in hub.boxes[1]
    assert not hub.file.exists()


@pytest.mark.parametrize("where", ["mappings folder", "ach_core.ini of the game", "ach_core.ini in a folder below"])
def test_custom_names_stay_as_they_are(tmp_path: Path, where: str) -> None:
    hub = Hub(tmp_path)
    if where == "mappings folder":
        ini = hub.app.mappings_dir / "v_game.ini"
    else:
        folder = hub.journal("game")
        hub.app.config.registered_games = [RegisteredGameProfile("v_game", "v.exe", str(folder), "x")]
        ini = folder / "bin" / "ach_core.ini" if "below" in where else folder / "ach_core.ini"
        ini.parent.mkdir(exist_ok=True)
    ini.write_text("[Map]\n1 = CUSTOM_1\n2 = ACH_1\n99 = BONUS\n", encoding="utf-8")
    # ACH_1 is the custom name of number 2 here, so the title of number 2 is right for it.
    entries = {"CUSTOM_1": {"earned": True, "earned_time": 1700000001, "displayName": "First Steps"},
               "ACH_1": {"earned": True, "earned_time": 1700000002, "displayName": "Second Wind"}}
    # The brace of ACH_1 is missing, so BONUS looks like a part of it. Its number is not in games_db.
    hub.file.write_text(json.dumps(entries)[:-2] + ', "BONUS": {"earned": true, "earned_time": 1700000003}, "ACH_7": {"ear', encoding="utf-8")
    hub.click()
    assert hub.writer.read_achievements("4242") == {**entries, "BONUS": {"earned": True, "earned_time": 1700000003}}


def test_a_name_that_the_game_does_not_have_is_shown(tmp_path: Path) -> None:
    hub = Hub(tmp_path)
    hub.file.write_bytes(b'{"ACH_": {"earned": true, "earned_time": 1700000001, "displayName": "First Steps"},}')
    hub.answer = False
    hub.click()
    assert "- First Steps (ACH_)" in hub.boxes[0]
    hub.file.write_bytes(b'{"ACH_2\\x": {"earned": true, "displayName": "Second Wind"}}')
    hub.click()
    assert hub.boxes[1].count("- Second Wind") == 1


@pytest.mark.parametrize("found_by", ["registration", "setup record", "Uplay id in the setup record", "selected folder"])
def test_the_journal_is_read_whatever_adapter_is_selected(tmp_path: Path, found_by: str) -> None:
    hub = Hub(tmp_path)
    folder = hub.journal("game", (1, "ACH_1", 1700000001), (2, "ACH_2", 1700000002))
    if found_by == "registration":
        hub.app.config.registered_games = [RegisteredGameProfile("v_game", "v.exe", str(folder), "Mini_Uplay_API_Emu (R1)")]
    elif found_by == "selected folder":
        hub.app.game_dir_var = SimpleNamespace(get=lambda: str(folder))
    else:
        record_deployment_in_manifest(
            game_dir=folder, exe_dir=folder, game_id="4242" if found_by == "setup record" else "77", mode="ach_core",
            deployed_files=[], renamed_originals=[], backups=[], created_files=[], backup_root=None)
    hub.writer.record_unlock("4242", "ACH_2", 1700000002)
    hub.writer.relock_achievement("4242", "ACH_2")
    hub.file.write_bytes(b'{"ACH_2": {"earned": false, "earned_time": 0}, "ACH_1": {"ear')
    hub.click()
    now = hub.writer.read_achievements("4242")
    assert _earned(now) == {"ACH_1"} and now["ACH_1"]["earned_time"] == 1700000001
    assert "left out" in hub.boxes[0] and "1 unlocked" in hub.boxes[1] and "Still left out" not in hub.boxes[1]


@pytest.mark.parametrize("known_by", ["setup record", "registration"])
@pytest.mark.parametrize("adapter", app_main.ADAPTER_OPTIONS[:2])
def test_the_folder_of_another_game_is_not_used(tmp_path: Path, known_by: str, adapter: str) -> None:
    hub = Hub(tmp_path)
    hub.app._runtime_settings["selected_adapter"] = adapter
    folder = hub.journal("other game")
    line = {"event": "achievement_unlock", "raw_id": 1, "api_key": "ACH_1", "earned_time": 1700000001}  # without an AppID
    (folder / "ach_core_events.jsonl").write_text(json.dumps(line) + "\n", encoding="utf-8")
    if known_by == "registration":
        hub.app.config.registered_games = [RegisteredGameProfile("other", "o.exe", str(folder), "x")]
    else:
        record_deployment_in_manifest(
            game_dir=folder, exe_dir=folder, game_id="999", mode="ach_core", deployed_files=[], renamed_originals=[], backups=[],
            created_files=[], backup_root=None)
    hub.app.game_dir_var = SimpleNamespace(get=lambda: str(folder))
    hub.file.write_bytes(b'{"ACH_1": {"ear')
    hub.click()
    assert hub.writer.read_achievements("4242") == {} and "Still left out:\n- First Steps" in hub.boxes[1]


@pytest.mark.parametrize("problem", ["no AppID", "too large", "locked relock times", "sync fails"])
def test_problems_are_shown_and_do_not_escape(tmp_path: Path, problem: str) -> None:
    hub = Hub(tmp_path)
    before = hub.damage()
    if problem == "no AppID":
        hub.game["steam_appid"] = None
    elif problem == "too large":
        before = b"{" * (MAX_REPAIR_BYTES + 1)
        hub.file.write_bytes(before)
    elif problem == "locked relock times":
        hub.writer.mirror_goldberg_steam = True
        hub.writer.relock_times = mock.Mock(side_effect=PermissionError("in use"))  # type: ignore[method-assign]
    else:
        hub.app._build_adapter = mock.Mock(side_effect=PermissionError("in use"))
    hub.click()
    if problem == "sync fails":
        hub.app._refresh_quick_play_status.assert_called_once()
        assert hub.boxes[-1].startswith("Repaired, but") and _earned(hub.writer.read_achievements("4242")) == EARNED
    else:
        assert len(hub.boxes) == 1 and hub.file.read_bytes() == before


@pytest.mark.parametrize("appid", ["4242", "../x"])
def test_the_json_editor_reports_a_file_that_it_cannot_load(tmp_path: Path, appid: str) -> None:
    hub = Hub(tmp_path)
    before = hub.damage()
    hub.game["steam_appid"] = appid
    shown = mock.Mock()
    with mock.patch.object(app_main, "messagebox", shown):
        hub.app._load_gse_json_into_editor()
    shown.showerror.assert_called_once()
    assert "_editor_gse_loaded" not in vars(hub.app) and hub.file.read_bytes() == before
