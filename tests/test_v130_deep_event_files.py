"""The Hub must find `ach_core_events.jsonl` when the game EXE sits 2+ levels below the chosen folder."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

from adapters import ACH_CORE_EVENTS_FILENAME, AchCoreEventsAdapter
from adapters import ach_core_events as ace
from core.gse_writer import GSESavesWriter

GAME: Dict[str, Any] = {
    "name": "Splinter Cell: Blacklist",
    "slug": "splinter_cell_blacklist",
    "steam_appid": "235600",
    "key_prefix": "SCBL_Ach_",
    "uplay_ids": ["91"],
}


def _install(folder: Path, appid: str) -> Path:
    folder.mkdir(parents=True)
    (folder / "ach_core.ini").write_text(f"[Settings]\nSteamAppId = {appid}\n", encoding="utf-8")
    return folder


def _unlock(folder: Path, api_key: str, ach: int) -> None:
    rec = {
        "event": "achievement_unlock",
        "gen": "R1",
        "source_fn": "UPLAY_ACH_EarnAchievement",
        "raw_id": ach,
        "mapped_id": ach,
        "api_key": api_key,
        "earned_time": 1_797_988_099,
    }
    with (folder / ACH_CORE_EVENTS_FILENAME).open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(rec) + "\n")


def _keys(results: List[Any]) -> List[str]:
    return [r.api_key for r in results]


@pytest.fixture
def adapter(tmp_path: Path) -> AchCoreEventsAdapter:
    return AchCoreEventsAdapter(mappings_dir=tmp_path / "mappings")


@pytest.fixture
def writer(tmp_path: Path) -> GSESavesWriter:
    return GSESavesWriter(tmp_path / "GSE Saves")


@pytest.mark.parametrize("chosen", [".", "src", "src/SYSTEM"])
def test_live_and_final_sync_work_from_any_folder(tmp_path, adapter, writer, chosen: str) -> None:
    root = tmp_path / "game"
    exe_dir = _install(root / "src" / "SYSTEM", "235600")
    game_dir = root / chosen

    # The event file appears only after the watcher has started.
    assert adapter.poll_once(GAME, writer, game_dir=game_dir) == []
    _unlock(exe_dir, "SCBL_Ach_1", 1)
    assert _keys(adapter.poll_once(GAME, writer, game_dir=game_dir)) == ["SCBL_Ach_1"]
    assert adapter.poll_once(GAME, writer, game_dir=game_dir) == []

    other = GSESavesWriter(tmp_path / "second")
    assert _keys(adapter.sync_existing(GAME, other, game_dir=game_dir)) == ["SCBL_Ach_1"]


def test_other_games_in_the_same_folder_are_ignored(tmp_path, adapter, writer) -> None:
    root = tmp_path / "collection"
    _unlock(_install(root / "Far Cry 3" / "bin", "220240"), "FarCry3_Ach_16", 16)
    _unlock(_install(root / "Blacklist" / "SYSTEM", "235600"), "SCBL_Ach_1", 1)
    assert _keys(adapter.poll_once(GAME, writer, game_dir=root)) == ["SCBL_Ach_1"]


def test_search_depth_is_limited(tmp_path, adapter, writer) -> None:
    root = tmp_path / "game"
    _unlock(_install(root / "a" / "b" / "c" / "d" / "e", "235600"), "SCBL_Ach_1", 1)
    assert adapter.poll_once(GAME, writer, game_dir=root) == []


def test_folder_search_is_cached(tmp_path, adapter, writer, monkeypatch) -> None:
    root = tmp_path / "game"
    root.mkdir()
    clock = [100.0]
    walks: List[Path] = []
    real_walk = ace.os.walk
    monkeypatch.setattr(ace.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(ace.os, "walk", lambda top: walks.append(top) or real_walk(top))

    adapter.poll_once(GAME, writer, game_dir=root)
    adapter.poll_once(GAME, writer, game_dir=root)
    assert len(walks) == 1  # a miss is not searched again at once

    _install(root / "src" / "SYSTEM", "235600")
    clock[0] += ace._DEEP_SEARCH_RETRY_SEC
    adapter.poll_once(GAME, writer, game_dir=root)
    clock[0] += 1000
    adapter.poll_once(GAME, writer, game_dir=root)
    assert len(walks) == 2  # found once, then remembered
