"""Bugs found in the review of 2026-12-26. Each test failed before its fix."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List
from unittest import mock

import pytest

import main as app_main
from adapters.base import BaseAdapter
from adapters.goldberg_r2 import GoldbergR2Adapter
from adapters.lumaplay import InMemoryRegistryBackend, LumaPlayAdapter
from adapters.mini_uplay_r1 import MiniUplayR1Adapter
from adapters.rune_uplay import RuneUplayAdapter
from adapters.ubisoft_spool import UbisoftSpoolAdapter
from core.gse_writer import GSESavesWriter
from core.mapper import map_achievement_id
from core.schema_fetcher import import_from_local_file, parse_steam_api_schema, save_profile_to_games_db

APPID = "298110"
KEY = "FarCry4_Ach_7"
GAME: Dict[str, Any] = {
    "slug": "far_cry_4", "name": "Far Cry 4", "steam_appid": APPID, "uplay_ids": ["420"], "exe": "FarCry4.exe",
    "key_prefix": "FarCry4_Ach_", "zero_pad": 0, "achievements": {},
}
OLD = int(time.time()) - 30 * 86400
REGISTRY_KEY = r"Software\LumaPlay\acc\420\Achievements"


def _varint(number: int) -> bytes:
    out = b""
    while True:
        part, number = number & 0x7F, number >> 7
        out += bytes([part | (0x80 if number else 0)])
        if not number:
            return out


def _rune_cfg(*ids: int) -> str:
    entries = "".join(f' "{i}"\n {{\n "earned" "1"\n "time" "{OLD}"\n }}\n' for i in ids)
    return f'"achievements"\n{{\n{entries}}}\n'


def _source(kind: str, root: Path) -> Callable[[], BaseAdapter]:
    """A source that says "7 is unlocked"; the result makes a new adapter for it, as every start of the Hub does."""
    if kind == "lumaplay":
        registry = InMemoryRegistryBackend({REGISTRY_KEY: {"ACH_7": 1}})
        return lambda: LumaPlayAdapter(backend=registry)
    if kind in ("goldberg_json", "mini_json", "goldberg_json_without_time"):
        entry = {"earned": True} if kind.endswith("time") else {"earned": True, "earned_time": OLD}
        (root / "420").mkdir()
        (root / "420" / "achievements.json").write_text(json.dumps({"7": entry}), encoding="utf-8")
        adapter = MiniUplayR1Adapter if kind == "mini_json" else GoldbergR2Adapter
        return lambda: adapter(saves_root=root)
    if kind == "goldberg_log":
        (root / "upc_r2.log").write_text("UPC_AchievementUnlock => inId (7)\n", encoding="utf-8")
        return lambda: GoldbergR2Adapter(saves_root=root / "none", log_path=root / "upc_r2.log")
    if kind == "mini_log":
        (root / "upc_r1.log").write_text("UPLAY_ACH_EarnAchievement => achievementId (7)\n", encoding="utf-8")
        return lambda: MiniUplayR1Adapter(saves_root=root / "none", log_path=root / "upc_r1.log")
    if kind == "rune":
        (root / "user" / "420").mkdir(parents=True)
        (root / "user" / "420" / "achievements.cfg").write_text(_rune_cfg(7), encoding="utf-8")
        return lambda: RuneUplayAdapter(rune_root=root, stability_check=False)
    inner = b"\x08" + _varint(7) + b"\x10" + _varint(OLD)
    (root / "acct").mkdir()
    (root / "acct" / "420.spool").write_bytes(b"\x0a" + _varint(len(inner)) + inner)
    return lambda: UbisoftSpoolAdapter(spool_root=root, stability_check=False)


def _writer(tmp_path: Path) -> GSESavesWriter:
    return GSESavesWriter(gse_saves_root=tmp_path / "gse", relock_log=tmp_path / "relock_times.json")


def _earned(writer: GSESavesWriter, key: str = KEY) -> bool:
    return bool(writer.read_achievements(APPID).get(key, {}).get("earned"))


KINDS = ["lumaplay", "goldberg_json", "goldberg_json_without_time", "goldberg_log", "mini_json", "mini_log", "rune", "spool"]


@pytest.mark.parametrize("reset_all", [False, True])
@pytest.mark.parametrize("kind", KINDS)
def test_a_relocked_achievement_stays_locked(tmp_path: Path, kind: str, reset_all: bool) -> None:
    root = tmp_path / "source"
    root.mkdir()
    make, writer = _source(kind, root), _writer(tmp_path)
    make().poll_once(GAME, writer)
    if not _earned(writer):
        make().sync_existing(GAME, writer)
    assert _earned(writer), "the source must be read at all"

    if reset_all:
        writer.reset_game_achievements(APPID)
    else:
        writer.relock_achievement(APPID, KEY)
    for again in (make().poll_once, make().sync_existing):
        again(GAME, writer)
        assert not _earned(writer)


def test_a_relocked_achievement_can_be_earned_again_while_the_hub_watches(tmp_path: Path) -> None:
    writer = _writer(tmp_path)
    registry = InMemoryRegistryBackend({REGISTRY_KEY: {"ACH_7": 0}})
    log = tmp_path / "upc_r2.log"
    log.write_text("start\n", encoding="utf-8")
    writer.record_unlock(APPID, KEY)
    for adapter, earn in (
        (LumaPlayAdapter(backend=registry), lambda: registry.set_key(REGISTRY_KEY, {"ACH_7": 1})),
        (GoldbergR2Adapter(saves_root=tmp_path / "none", log_path=log),
         lambda: log.write_text("start\nUPC_AchievementUnlock => inId (7)\n", encoding="utf-8")),
    ):
        writer.relock_achievement(APPID, KEY)
        adapter.poll_once(GAME, writer)
        assert not _earned(writer)
        earn()
        adapter.poll_once(GAME, writer)
        assert _earned(writer), adapter.display_name


@pytest.mark.parametrize("kind", ["lumaplay", "goldberg_json", "goldberg_log"])
def test_nothing_is_skipped_or_unlocked_while_the_relock_times_cannot_be_read(tmp_path: Path, kind: str) -> None:
    root = tmp_path / "source"
    root.mkdir()
    adapter, writer = _source(kind, root)(), _writer(tmp_path)
    with mock.patch.object(writer, "relock_times", side_effect=PermissionError("in use")):
        adapter.poll_once(GAME, writer)
    assert not _earned(writer)
    adapter.poll_once(GAME, writer)
    assert _earned(writer)


STEAM_LIST = [
    {"name": f"FarCry4_Ach_{number}", "displayName": f"Title {number}", "description": ""} for number in (1, 3, 7, 60)
]


def test_the_steam_api_uses_the_number_in_the_name_and_not_the_position(tmp_path: Path) -> None:
    payload = {"game": {"gameName": "Far Cry 4", "availableGameStats": {"achievements": STEAM_LIST}}}
    saved = tmp_path / "schema.json"
    saved.write_text(json.dumps(payload), encoding="utf-8")
    for schema in (parse_steam_api_schema(payload, APPID), import_from_local_file(saved)):
        assert {slot: entry["api"] for slot, entry in schema.achievements.items()} == {
            str(number): f"FarCry4_Ach_{number}" for number in (1, 3, 7, 60)
        }


def test_names_without_numbers_keep_the_position_and_say_so() -> None:
    names = [{"name": "ACH_START", "displayName": "Start"}, {"name": "ACH_END", "displayName": "End"}]
    schema = parse_steam_api_schema({"game": {"availableGameStats": {"achievements": names}}})
    assert [schema.achievements[slot]["api"] for slot in ("1", "2")] == ["ACH_START", "ACH_END"]
    assert any("position" in note for note in schema.notes)


@pytest.mark.parametrize(
    ("prefix", "zero_pad", "known", "expected"),
    [
        ("FarCry4_Ach_", 0, None, "FarCry4_Ach_7"),
        ("", 3, None, "007"),
        ("FarCry4_Ach_", 0, "SPECIAL_NAME", "SPECIAL_NAME"),  # the name that the list already has
        ("", 0, None, "7"),
    ],
)
def test_a_list_without_steam_names_does_not_replace_them(
    tmp_path: Path, prefix: str, zero_pad: int, known: Any, expected: str
) -> None:
    db = tmp_path / "games_db.json"
    profile = {k: v for k, v in GAME.items() if k != "achievements"} | {"key_prefix": prefix, "zero_pad": zero_pad}
    if known:
        first = {"7": {"api": known, "name": "Hat-Trick", "desc": ""}}
        db.write_text(json.dumps({"games": [profile | {"achievements": first}]}), encoding="utf-8")
    from_cache = {"7": {"api": "7", "name": "Hat-Trick", "desc": "from the Ubisoft cache"}}
    saved = save_profile_to_games_db(db, profile | {"achievements": from_cache})
    assert map_achievement_id(7, saved) == expected
    assert saved["achievements"]["7"]["desc"] == "from the Ubisoft cache"


def test_rune_reads_a_file_again_that_was_in_use(tmp_path: Path) -> None:
    root = tmp_path / "rune"
    root.mkdir()
    make, writer = _source("rune", root), _writer(tmp_path)
    cfg = root / "user" / "420" / "achievements.cfg"
    adapter = make()
    adapter.poll_once(GAME, writer)  # what is there at the start is only noted
    cfg.write_text(_rune_cfg(7, 8), encoding="utf-8")

    real_read = Path.read_text

    def _locked(self: Path, *args: Any, **kwargs: Any) -> str:
        if self == cfg:
            raise PermissionError("in use")
        return real_read(self, *args, **kwargs)

    with mock.patch.object(Path, "read_text", _locked):
        adapter.poll_once(GAME, writer)
    adapter.poll_once(GAME, writer)
    assert _earned(writer, "FarCry4_Ach_8")


@pytest.mark.parametrize(("exe", "answer", "asked", "used"), [
    ("FarCry4.exe", False, 0, True),
    ("scott.exe", False, 1, False),
    ("scott.exe", True, 1, True),
])
def test_the_watcher_does_not_credit_the_log_of_another_game(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exe: str, answer: bool, asked: int, used: bool
) -> None:
    from tests.test_v130_stage import _exe

    (tmp_path / exe).write_bytes(_exe({"KERNEL32.dll": ["ExitProcess"]}))
    (tmp_path / "upc_r2.log").write_text("UPC_AchievementUnlock => inId (7)\n", encoding="utf-8")
    ask = mock.Mock(return_value=answer)
    monkeypatch.setattr(app_main.messagebox, "askyesno", ask)
    folders: List[Any] = []
    done = threading.Event()

    class _Adapter(GoldbergR2Adapter):
        def watch_live(self, *_a: Any, game_dir: Any = None, **_k: Any) -> None:
            folders.append(game_dir)
            done.set()

    app = app_main.UbisoftAchHubGUI.__new__(app_main.UbisoftAchHubGUI)
    app.games = [GAME]
    app._watch_thread = None
    app._current_game = lambda: GAME
    app._build_adapter = lambda *_a, **_k: _Adapter(saves_root=tmp_path / "none")
    app._build_writer = lambda: _writer(tmp_path)
    app._set_status_threadsafe = app._log_threadsafe = lambda _msg: None
    app.game_dir_var = SimpleNamespace(get=lambda: str(tmp_path))
    app._start_watcher()
    assert done.wait(5)
    assert ask.call_count == asked
    assert folders == [tmp_path if used else None]
