"""`ach_core` saves unlocks itself (WriteGSE=1) while the Hub writes to the same achievements.json."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from adapters import ACH_CORE_EVENTS_FILENAME, AchCoreEventsAdapter
from core.atomic_io import DIR_LOCK_FILENAME, interprocess_dir_lock
from core.gse_writer import GSESavesWriter

ROOT = Path(__file__).resolve().parents[1]
APPID = "235600"
windows_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows file lock")


@windows_only
def test_lock_excludes_others_and_leaves_no_file(tmp_path: Path) -> None:
    with interprocess_dir_lock(tmp_path):
        with pytest.raises(OSError), interprocess_dir_lock(tmp_path, timeout=0.05):
            pass
    with interprocess_dir_lock(tmp_path, timeout=0.05):
        pass
    assert not (tmp_path / DIR_LOCK_FILENAME).exists()


@windows_only
def test_hub_waits_for_the_game_to_finish_saving(tmp_path: Path) -> None:
    writer = GSESavesWriter(tmp_path)
    folder = tmp_path / APPID
    folder.mkdir()
    held, release = threading.Event(), threading.Event()

    def _game() -> None:
        with interprocess_dir_lock(folder):
            held.set()
            release.wait(5)

    game = threading.Thread(target=_game)
    game.start()
    assert held.wait(5)
    threading.Timer(0.2, release.set).start()
    start = time.monotonic()
    assert writer.record_unlock(APPID, "K", 1_797_988_099).status == "written"
    assert time.monotonic() - start >= 0.1
    game.join()


def test_dry_run_creates_nothing(tmp_path: Path) -> None:
    assert GSESavesWriter(tmp_path / "gse", dry_run=True).record_unlock(APPID, "K").status == "dry_run"
    assert not (tmp_path / "gse").exists()


def _event(status: str) -> str:
    return json.dumps(
        {
            "event": "achievement_unlock",
            "gen": "R1",
            "source_fn": "UPLAY_ACH_EarnAchievement",
            "raw_id": 1,
            "mapped_id": 1,
            "api_key": "SCBL_Ach_1",
            "status": status,
            "earned_time": 1_797_988_099,
        }
    ) + "\n"


@pytest.mark.parametrize(("dll_status", "saved_by_dll"), [("written", True), ("failed", False)])
def test_hub_is_the_backup(tmp_path: Path, dll_status: str, saved_by_dll: bool) -> None:
    game_dir = tmp_path / "game"
    game_dir.mkdir()
    (game_dir / ACH_CORE_EVENTS_FILENAME).write_text(_event(dll_status), encoding="utf-8")
    writer = GSESavesWriter(tmp_path / "gse")
    target = writer.target_path_for(APPID)
    if saved_by_dll:
        target.parent.mkdir(parents=True)
        target.write_text('{"SCBL_Ach_1": {"earned": true, "earned_time": 1797988099}}', encoding="utf-8")
    before = target.read_bytes() if saved_by_dll else b""

    logs: list[str] = []
    adapter = AchCoreEventsAdapter(mappings_dir=tmp_path / "mappings", on_log=logs.append)
    game = {"name": "Blacklist", "slug": "x", "steam_appid": APPID, "key_prefix": "SCBL_Ach_"}
    results = adapter.poll_once(game, writer, game_dir=game_dir)

    assert [r.status for r in results] == ["already_earned" if saved_by_dll else "written"]
    assert any("already saved by the game DLL" in line for line in logs) is saved_by_dll
    if saved_by_dll:
        assert target.read_bytes() == before  # no second write, so no second popup
    else:
        assert json.loads(target.read_text(encoding="utf-8"))["SCBL_Ach_1"]["earned"] is True


@pytest.mark.parametrize("arch", ["x86", "x64"])
def test_dll_and_hub_writing_together_lose_nothing(tmp_path: Path, arch: str) -> None:
    exe = ROOT / "build" / "ach_core_harness" / arch / "test_save_writer.exe"
    if not exe.is_file():
        pytest.skip("run ach_core/tests/build_and_run_harness.ps1 first")
    writer = GSESavesWriter(tmp_path)
    writer.record_unlock(APPID, "OLD", 1_700_000_000, display_name="الاسم", description="الوصف")
    folder = writer.target_path_for(APPID).parent
    count = 30
    games = [
        subprocess.Popen([str(exe), "--stress", str(folder), f"DLL{n}_", str(count)], stdout=subprocess.PIPE)
        for n in range(2)
    ]
    for i in range(count):
        assert writer.record_unlock(APPID, f"HUB_{i}", 1_700_000_000 + i, display_name="n").status == "written"
        time.sleep(0.01)
    left_to_hub: list[str] = []
    for game in games:
        out, _ = game.communicate(timeout=60)
        assert game.returncode == 0
        left_to_hub += out.decode().split()

    # The DLL gives up after a short wait so the game never hangs; only such unlocks may be missing.
    logs = "".join(p.read_text(encoding="utf-8") for p in folder.parent.glob("DLL*.log"))
    assert logs.count("is locked by another program") == len(left_to_hub)
    assert "ERROR" not in logs
    for key in left_to_hub:
        assert writer.record_unlock(APPID, key).status == "written"

    data = json.loads(writer.target_path_for(APPID).read_text(encoding="utf-8"))
    expected = {"OLD"} | {f"{p}{i}" for p in ("HUB_", "DLL0_", "DLL1_") for i in range(count)}
    assert set(data) == expected
    assert all(entry["earned"] is True for entry in data.values())
    assert (data["OLD"]["displayName"], data["OLD"]["description"]) == ("الاسم", "الوصف")
    assert [p.name for p in folder.iterdir()] == ["achievements.json"]


def test_damaged_file_stays_and_is_copied_only_once(tmp_path: Path) -> None:
    game_dir = tmp_path / "game"
    game_dir.mkdir()
    (game_dir / ACH_CORE_EVENTS_FILENAME).write_text(_event("failed"), encoding="utf-8")
    writer = GSESavesWriter(tmp_path / "gse")
    target = writer.target_path_for(APPID)
    target.parent.mkdir(parents=True)
    target.write_text('{"OLD": {"earned": true}, oops', encoding="utf-8")
    before = target.read_bytes()

    adapter = AchCoreEventsAdapter(mappings_dir=tmp_path / "mappings")
    game = {"name": "Blacklist", "slug": "x", "steam_appid": APPID, "key_prefix": "SCBL_Ach_"}
    for _ in range(3):  # the live watcher retries on every poll
        assert adapter.poll_once(game, writer, game_dir=game_dir) == []
    assert target.read_bytes() == before
    copies = list(target.parent.glob("achievements.json.corrupt-*"))
    assert [p.read_bytes() for p in copies] == [before]

    # Once the player repairs the file, the waiting unlock is added.
    target.write_text('{"OLD": {"earned": true}}', encoding="utf-8")
    assert [r.status for r in adapter.poll_once(game, writer, game_dir=game_dir)] == ["written"]
    assert set(json.loads(target.read_text(encoding="utf-8"))) == {"OLD", "SCBL_Ach_1"}
