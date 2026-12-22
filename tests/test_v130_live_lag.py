"""Late live `ach_core` unlocks must not reach AW Next with a stale `earned_time` ("Outatime")."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

from adapters import ACH_CORE_EVENTS_FILENAME, AchCoreEventsAdapter
from adapters import ach_core_events as ace
from core.gse_writer import GSESavesWriter

NOW = 1_797_901_881
GAME: Dict[str, Any] = {"name": "Watch Dogs", "slug": "watch_dogs", "steam_appid": "243470", "uplay_ids": ["274"]}


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Tuple[Path, GSESavesWriter, AchCoreEventsAdapter, List[str]]:
    monkeypatch.setattr(ace.time, "time", lambda: float(NOW))
    game_dir = tmp_path / "bin"
    game_dir.mkdir()
    logs: List[str] = []
    writer = GSESavesWriter(tmp_path / "GSE Saves")
    adapter = AchCoreEventsAdapter(mappings_dir=tmp_path / "mappings", on_log=logs.append)
    return game_dir, writer, adapter, logs


def _unlock(game_dir: Path, ts: int, ach: int = 1) -> None:
    rec = {
        "event": "achievement_unlock",
        "gen": "R1",
        "source_fn": "UPLAY_ACH_EarnAchievement",
        "raw_id": ach,
        "mapped_id": ach,
        "api_key": f"WatchDogs_Ach_{ach}",
        "earned_time": ts,
    }
    with (game_dir / ACH_CORE_EVENTS_FILENAME).open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(rec) + "\n")


def _saved_time(writer: GSESavesWriter, ach: int = 1) -> int:
    data = json.loads(writer.target_path_for("243470").read_text(encoding="utf-8"))
    return data[f"WatchDogs_Ach_{ach}"]["earned_time"]


@pytest.mark.parametrize(
    ("lag", "restamped"),
    [(-5, False), (0, False), (2, False), (3, True), (9, True), (60, True), (61, False), (86_400, False)],
)
def test_live_unlock_is_restamped_only_when_slightly_late(env, lag: int, restamped: bool) -> None:
    game_dir, writer, adapter, _logs = env
    _unlock(game_dir, NOW - lag)
    adapter.poll_once(GAME, writer, game_dir=game_dir)
    assert _saved_time(writer) == (NOW if restamped else NOW - lag)


def test_lag_is_logged(env) -> None:
    game_dir, writer, adapter, logs = env
    _unlock(game_dir, NOW - 9)
    adapter.poll_once(GAME, writer, game_dir=game_dir)
    assert any("9s after the game event; earned_time set to write time" in m for m in logs)


def test_sync_existing_keeps_original_time(env) -> None:
    game_dir, writer, adapter, _logs = env
    _unlock(game_dir, NOW - 9)
    adapter.sync_existing(GAME, writer, game_dir=game_dir)
    assert _saved_time(writer) == NOW - 9


def test_already_saved_unlock_keeps_its_time(env) -> None:
    game_dir, writer, adapter, logs = env
    writer.record_unlock("243470", "WatchDogs_Ach_1", earned_time=NOW - 5_000)
    _unlock(game_dir, NOW - 9)
    adapter.poll_once(GAME, writer, game_dir=game_dir)
    assert _saved_time(writer) == NOW - 5_000
    assert not any("after the game event" in m for m in logs)


@pytest.mark.parametrize(("retry_after", "restamped"), [(8, True), (300, False)])
def test_retried_write_is_judged_by_its_real_age(env, monkeypatch, retry_after: int, restamped: bool) -> None:
    game_dir, writer, adapter, _logs = env
    _unlock(game_dir, NOW)
    real = writer.record_unlock

    def _locked(*_a: Any, **_k: Any) -> None:
        raise OSError("locked")

    monkeypatch.setattr(writer, "record_unlock", _locked)
    assert adapter.poll_once(GAME, writer, game_dir=game_dir) == []

    monkeypatch.setattr(writer, "record_unlock", real)
    monkeypatch.setattr(ace.time, "time", lambda: float(NOW + retry_after))
    adapter.poll_once(GAME, writer, game_dir=game_dir)
    assert _saved_time(writer) == (NOW + retry_after if restamped else NOW)
